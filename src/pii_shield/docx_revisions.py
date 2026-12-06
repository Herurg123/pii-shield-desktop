# -*- coding: utf-8 -*-
"""Reversibly quarantine *simple paragraph-level deletions* in a DOCX.

Only <w:del> directly under <w:p> is supported. All other revision constructs
are refused, not copied into a deliverable. The quarantined XML lives solely
inside the encrypted Vault. Non-PII-safe approval is NOT granted by this module.
"""
from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path
import re
import secrets
import tempfile
from zipfile import ZipFile, BadZipFile

from lxml import etree

from .docx_hyperlinks import _relationship_parts

W = '{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'
_MAX_XML = 16 * 1024 * 1024
_MAX_XML_TOTAL = 64 * 1024 * 1024
_MAX_SNAPSHOT = 16 * 1024 * 1024
_MAX_REVISIONS = 5000
_MAX_BKM_ID = 2100000000
_MARKER = 'PIIREV_'
_SUPPORTED_DELETE = W + 'del'
_UNSUPPORTED = {
    'ins', 'moveFrom', 'moveTo', 'moveFromRangeStart', 'moveFromRangeEnd',
    'moveToRangeStart', 'moveToRangeEnd', 'rPrChange', 'pPrChange',
    'sectPrChange', 'tblPrChange', 'tblGridChange', 'trPrChange',
    'tcPrChange', 'numberingChange', 'cellIns', 'cellDel', 'cellMerge',
    'customXmlInsRangeStart', 'customXmlInsRangeEnd',
    'customXmlDelRangeStart', 'customXmlDelRangeEnd',
    'customXmlMoveFromRangeStart', 'customXmlMoveFromRangeEnd',
    'customXmlMoveToRangeStart', 'customXmlMoveToRangeEnd',
}
_PARSER = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False)


def _parse(raw: bytes):
    if b'<!DOCTYPE' in raw.upper() or b'<!ENTITY' in raw.upper():
        raise ValueError('DOCTYPE/ENTITY не поддерживаются в XML правок DOCX')
    return etree.fromstring(raw, parser=_PARSER)


def _revision_parts(z: ZipFile) -> dict[str, tuple[str, etree._Element]]:
    # Applies Stage 10's duplicate, path, size and relationship checks.
    _relationship_parts(z)
    result = {}
    xml_size = 0
    for info in z.infolist():
        name = info.filename.lower()
        if not name.startswith('word/') or not name.endswith('.xml'):
            continue
        if info.file_size > _MAX_XML:
            raise ValueError('Слишком большой XML DOCX для проверки истории правок')
        xml_size += info.file_size
        if xml_size > _MAX_XML_TOTAL:
            raise ValueError('Слишком большой объём XML истории DOCX')
        result[name] = (info.filename, _parse(z.read(info)))
    return result


def _scan(root: etree._Element) -> list[etree._Element]:
    deleted = []
    for node in root.iter():
        if not isinstance(node.tag, str):
            continue
        if node.tag in {W + x for x in _UNSUPPORTED}:
            raise ValueError('DOCX содержит неподдерживаемую историю исправлений; экспорт заблокирован')
        if node.tag == W + 'delText':
            parent = node.getparent()
            while parent is not None and parent.tag != W + 'del':
                parent = parent.getparent()
            if parent is None:
                raise ValueError('Обнаружен текст удалённой правки вне w:del')
        if node.tag == _SUPPORTED_DELETE:
            if node.getparent() is None or node.getparent().tag != W + 'p':
                raise ValueError('Сложное удаление DOCX не поддерживается; экспорт заблокирован')
            if any(ancestor.tag == _SUPPORTED_DELETE for ancestor in node.iterancestors()):
                raise ValueError('Вложенные удаления DOCX не поддерживаются')
            deleted.append(node)
    return deleted


def _canonical(node: etree._Element) -> bytes:
    # Canonical form ignores unimportant namespace declaration positions.
    return etree.tostring(node, method='c14n')


def _record_map(snapshot: dict) -> dict[str, list[dict]]:
    if not isinstance(snapshot, dict) or snapshot.get('schema') != 1:
        raise ValueError('Снимок правок DOCX отсутствует или повреждён')
    records = snapshot.get('deletions')
    if not isinstance(records, list) or len(records) > _MAX_REVISIONS:
        raise ValueError('Повреждённый список удалений в Vault')
    by_part: dict[str, list[dict]] = {}
    keys = set()
    total = 0
    for item in records:
        if not isinstance(item, dict):
            raise ValueError('Некорректная запись удалённой правки')
        part, uid, name, raw64, digest = (item.get(k) for k in ('part', 'id', 'name', 'xml', 'sha256'))
        if (not isinstance(part, str) or not re.fullmatch(r'word/[a-z0-9_./-]+\.xml', part)
                or part != part.lower() or not isinstance(uid, int) or not 0 <= uid <= _MAX_BKM_ID
                or not isinstance(name, str) or not re.fullmatch(r'PIIREV_[a-f0-9]{24}', name)
                or not isinstance(raw64, str) or not isinstance(digest, str)
                or not re.fullmatch('[a-f0-9]{64}', digest)):
            raise ValueError('Недопустимая запись истории DOCX в Vault')
        if (part, uid, name) in keys:
            raise ValueError('Повторён маркер истории DOCX в Vault')
        keys.add((part, uid, name))
        if len(raw64) > (_MAX_SNAPSHOT * 4 // 3 + 32):
            raise ValueError('Слишком большой зашифрованный снимок правок DOCX')
        try:
            raw = base64.b64decode(raw64, validate=True)
        except Exception as exc:
            raise ValueError('Повреждённая кодировка правок DOCX') from exc
        total += len(raw)
        if total > _MAX_SNAPSHOT or hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError('Нарушена целостность зашифрованного снимка правок DOCX')
        original = _parse(raw)
        if original.tag != _SUPPORTED_DELETE or any(n.tag == W + 'del' for n in list(original.iter())[1:]):
            raise ValueError('Снимок истории содержит неподдерживаемое удаление')
        by_part.setdefault(part, []).append(dict(item, node=original))
    return by_part


def capture_docx_deletions(source: str | Path) -> dict:
    """Capture original deleted runs, document-wide, solely for encrypted Vault."""
    records=[]
    max_id=0
    existing_names=set()
    with ZipFile(source) as z:
        parts = _revision_parts(z)
        for part, (_, root) in parts.items():
            for node in root.iter():
                if node.tag in (W + 'bookmarkStart', W + 'bookmarkEnd'):
                    value=node.get(W+'id')
                    if value is not None:
                        try: max_id=max(max_id,int(value))
                        except ValueError: raise ValueError('Некорректный номер закладки DOCX')
                if node.tag==W+'bookmarkStart':
                    existing_names.add(node.get(W+'name',''))
            _scan(root)
        if max_id + sum(len(_scan(root)) for _,root in parts.values()) > _MAX_BKM_ID:
            raise ValueError('Исчерпан диапазон идентификаторов закладок DOCX')
        total=0
        for part in sorted(parts):
            root=parts[part][1]
            for node in _scan(root):
                raw=_canonical(node)
                total+=len(raw)
                if total>_MAX_SNAPSHOT or len(records)>=_MAX_REVISIONS:
                    raise ValueError('История правок DOCX слишком велика для защищённого Vault')
                max_id+=1
                marker=_MARKER+secrets.token_hex(12)
                while marker in existing_names:
                    marker=_MARKER+secrets.token_hex(12)
                existing_names.add(marker)
                records.append({'part':part, 'id':max_id, 'name':marker,
                                'xml':base64.b64encode(raw).decode('ascii'),
                                'sha256':hashlib.sha256(raw).hexdigest()})
    return {'schema':1, 'deletions':records}


def _scrub(root: etree._Element, expected: list[dict]) -> bool:
    removed=_scan(root)
    if len(removed)!=len(expected):
        raise ValueError('Количество удалённых правок DOCX не совпадает со снимком Vault')
    for node, record in zip(removed, expected):
        if hashlib.sha256(_canonical(node)).hexdigest()!=record['sha256']:
            raise ValueError('История DOCX изменилась до очистки; экспорт запрещён')
        parent=node.getparent()
        index=parent.index(node)
        start=etree.Element(W+'bookmarkStart')
        start.set(W+'id',str(record['id']))
        start.set(W+'name',record['name'])
        end=etree.Element(W+'bookmarkEnd')
        end.set(W+'id',str(record['id']))
        # Whitespace tail from source must not become visible content.
        end.tail=node.tail
        parent.remove(node)
        parent.insert(index,start)
        parent.insert(index+1,end)
    if any(n.tag == W+'delText' for n in root.iter()):
        raise ValueError('Удалённый текст DOCX остался после очистки')
    return bool(removed)


def _restore(root: etree._Element, expected: list[dict]) -> bool:
    # Re-imported files must not sneak fresh raw revisions into restored output.
    if _scan(root):
        raise ValueError('Неизвестная неочищенная история DOCX в файле восстановления')
    starts={}
    ends={}
    for node in root.iter():
        if node.tag == W+'bookmarkStart':
            name=node.get(W+'name','')
            if name.startswith(_MARKER):
                key=(node.get(W+'id'),name)
                if key in starts:
                    raise ValueError('Повторён маркер удалённого текста DOCX')
                starts[key]=node
        if node.tag == W+'bookmarkEnd':
            key=node.get(W+'id')
            if key in ends:
                ends[key].append(node)
            else:
                ends[key]=[node]
    expected_keys={(str(r['id']),r['name']) for r in expected}
    if set(starts)!=expected_keys:
        raise ValueError('Потерян, изменён или добавлен маркер удалённого текста DOCX')
    for item in expected:
        key=(str(item['id']),item['name'])
        start=starts[key]
        parent=start.getparent()
        endlist=ends.get(str(item['id']),[])
        if (parent is None or parent.tag!=W+'p' or len(endlist)!=1
                or endlist[0].getparent() is not parent
                or parent.index(endlist[0]) != parent.index(start)+1):
            raise ValueError('Разрушена структура обратимой правки DOCX')
        end=endlist[0]
        index=parent.index(start)
        original=item['node']
        original.tail=end.tail
        parent.remove(end)
        parent.replace(start,original)
    if any(node.tag == W+'bookmarkStart' and node.get(W+'name','').startswith(_MARKER)
           for node in root.iter()):
        raise ValueError('После восстановления остались маркеры истории DOCX')
    return bool(expected)


def _rewrite(source: str|Path, dest: str|Path, snapshot: dict, *, restore: bool) -> Path:
    source,dest=Path(source),Path(dest)
    if source.resolve()==dest.resolve():
        raise ValueError('Нельзя перезаписывать исходный DOCX при обработке правок')
    if not source.is_file() or not dest.parent.is_dir():
        raise ValueError('Файл DOCX или папка результата недоступны')
    expected=_record_map(snapshot)
    fd,name=tempfile.mkstemp(prefix='.docx_revisions_',suffix='.docx',dir=str(dest.parent))
    os.close(fd)
    temp=Path(name)
    try:
        with ZipFile(source) as zin, ZipFile(temp,'w') as zout:
            parts=_revision_parts(zin)
            missing=set(expected)-set(parts)
            if missing:
                raise ValueError('Компонент с историей DOCX потерян при обработке')
            for info in zin.infolist():
                raw=zin.read(info)
                key=info.filename.lower()
                if key in parts:
                    root=parts[key][1]
                    changed=(_restore(root,expected.get(key,[])) if restore
                             else _scrub(root,expected.get(key,[])))
                    if changed:
                        raw=etree.tostring(root,encoding='utf-8',xml_declaration=True)
                zout.writestr(info,raw)
        with ZipFile(temp) as check:
            if check.testzip() is not None:
                raise BadZipFile('DOCX повреждён при обработке истории правок')
            _revision_parts(check)
        from docx import Document
        Document(str(temp))
        os.replace(temp,dest)
        return dest
    finally:
        temp.unlink(missing_ok=True)


def scrub_docx_deletions(source: str|Path, dest: str|Path, snapshot: dict) -> Path:
    """Remove deleted content and revision authors from exported DOCX."""
    return _rewrite(source,dest,snapshot,restore=False)


def restore_docx_deletions(source: str|Path, dest: str|Path, snapshot: dict) -> Path:
    """Reinsert exact source deletion XML; reject missing/tampered markers."""
    return _rewrite(source,dest,snapshot,restore=True)

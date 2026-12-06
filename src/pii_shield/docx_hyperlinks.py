# -*- coding: utf-8 -*-
"""Reversible removal of external DOCX hyperlink relationship targets.

Original URLs are captured only in memory and in an *encrypted* Vault. The
export contains non-resolving .invalid placeholders, not user link targets.
This module never declares a DOCX safe for external release. The independent
fail-closed document audit remains authoritative.
"""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
from xml.etree import ElementTree as ET
from zipfile import ZipFile, BadZipFile

from .docx_metadata import _check_member_name

_NS = 'http://schemas.openxmlformats.org/package/2006/relationships'
_REL = '{' + _NS + '}Relationship'
_ROOT = '{' + _NS + '}Relationships'
_PREFIX = 'https://pii-redacted.invalid/link/'
_MAX_XML = 8 * 1024 * 1024
_MAX_XML_TOTAL = 64 * 1024 * 1024
_MAX_PACKAGE = 350 * 1024 * 1024
_MAX_RECORDS = 5000
_MAX_TARGET = 16384


def _relationship_parts(archive: ZipFile) -> dict[str, tuple[str, ET.Element]]:
    """Parse every OPC relationship part and reject suspicious packages."""
    seen = set()
    result = {}
    total = 0
    xml_total = 0
    for info in archive.infolist():
        part = _check_member_name(info.filename)
        if part in seen:
            raise ValueError('DOCX содержит повторяющиеся компоненты')
        seen.add(part)
        total += info.file_size
        if total > _MAX_PACKAGE or (info.flag_bits & 1):
            raise ValueError('DOCX превышает допустимые лимиты или содержит шифрованный компонент')
        if not part.endswith('.rels'):
            continue
        if info.file_size > _MAX_XML:
            raise ValueError('Слишком большой XML отношений DOCX')
        xml_total += info.file_size
        if xml_total > _MAX_XML_TOTAL:
            raise ValueError('Слишком много отношений DOCX')
        root = ET.fromstring(archive.read(info))
        if root.tag != _ROOT:
            raise ValueError('Некорректный XML отношений DOCX')
        ids = set()
        for child in root:
            if child.tag != _REL:
                raise ValueError('Неизвестный элемент XML отношений DOCX')
            rid = child.get('Id')
            if not rid or rid in ids:
                raise ValueError('Повторяющийся или пустой идентификатор отношения DOCX')
            ids.add(rid)
        result[part] = (info.filename, root)
    if not {'_rels/.rels', '[content_types].xml', 'word/document.xml'} <= seen:
        raise ValueError('DOCX не содержит обязательных компонентов')
    return result


def _is_external_hyperlink(rel: ET.Element) -> bool:
    return (rel.get('Type', '').rsplit('/', 1)[-1].lower() == 'hyperlink'
            and rel.get('TargetMode', '').lower() == 'external')


def _validate_snapshot(snapshot: dict) -> list[dict[str, str]]:
    if not isinstance(snapshot, dict) or snapshot.get('schema') != 1:
        raise ValueError('Нет корректного снимка ссылок DOCX в Vault')
    links = snapshot.get('links')
    if not isinstance(links, list) or len(links) > _MAX_RECORDS:
        raise ValueError('Некорректный список ссылок DOCX в Vault')
    seen: set[tuple[str, str]] = set()
    clean = []
    for link in links:
        if not isinstance(link, dict):
            raise ValueError('Повреждена запись ссылки DOCX')
        part, rid, original, pseudonym = (link.get(k) for k in ('part', 'rid', 'original', 'pseudonym'))
        if not all(isinstance(x, str) and x for x in (part, rid, original, pseudonym)):
            raise ValueError('Неполная запись ссылки DOCX')
        part = _check_member_name(part)
        if (not part.endswith('.rels') or len(original) > _MAX_TARGET
                or not pseudonym.startswith(_PREFIX) or len(pseudonym) > 100):
            raise ValueError('Некорректная запись ссылки DOCX')
        if (part, rid) in seen:
            raise ValueError('Повторена запись ссылки DOCX')
        seen.add((part, rid))
        clean.append({'part': part, 'rid': rid, 'original': original, 'pseudonym': pseudonym})
    return clean


def capture_docx_hyperlinks(source: str | Path) -> dict:
    """Capture all external hyperlink targets of source; never logs original values."""
    links = []
    by_target = {}
    with ZipFile(source) as archive:
        parts = _relationship_parts(archive)
        for part in sorted(parts):
            _, root = parts[part]
            for relation in root:
                if not _is_external_hyperlink(relation):
                    continue
                target = relation.get('Target', '')
                if not isinstance(target, str) or not target or len(target) > _MAX_TARGET:
                    raise ValueError('Пустая или слишком большая цель гиперссылки DOCX')
                if target not in by_target:
                    by_target[target] = _PREFIX + f'{len(by_target)+1:06d}'
                links.append({'part': part, 'rid': relation.get('Id'),
                              'original': target, 'pseudonym': by_target[target]})
                if len(links) > _MAX_RECORDS:
                    raise ValueError('Слишком много гиперссылок DOCX')
    return {'schema': 1, 'links': links}


def _rewrite(source: str | Path, destination: str | Path, snapshot: dict,
             *, restore: bool) -> Path:
    source, destination = Path(source), Path(destination)
    if source.resolve() == destination.resolve():
        raise ValueError('Нельзя переписывать исходный DOCX при обработке ссылок')
    if not source.is_file() or not destination.parent.is_dir():
        raise ValueError('Файл DOCX или папка результата недоступны')
    records = _validate_snapshot(snapshot)
    expected = {(item['part'], item['rid']): item for item in records}
    matched = set()
    fd, temp_name = tempfile.mkstemp(prefix='.docx_links_', suffix='.docx', dir=str(destination.parent))
    os.close(fd)
    temp = Path(temp_name)
    try:
        with ZipFile(source) as archive, ZipFile(temp, 'w') as output:
            parts = _relationship_parts(archive)
            for info in archive.infolist():
                data = archive.read(info)
                part = info.filename.lower()
                if part in parts:
                    root = parts[part][1]
                    changed = False
                    for relation in root:
                        if not _is_external_hyperlink(relation):
                            continue
                        key = (part, relation.get('Id'))
                        record = expected.get(key)
                        if record is None:
                            raise ValueError('В DOCX есть гиперссылка без записи в Vault')
                        if relation.get('Target') != (record['pseudonym'] if restore else record['original']):
                            raise ValueError('Цель гиперссылки DOCX изменилась, восстановление запрещено')
                        relation.set('Target', record['original'] if restore else record['pseudonym'])
                        changed = True
                        matched.add(key)
                    if changed:
                        data = ET.tostring(root, encoding='utf-8', xml_declaration=True)
                output.writestr(info, data)
            if matched != set(expected):
                raise ValueError('Часть гиперссылок DOCX потеряна при обработке')
        with ZipFile(temp) as check:
            if check.testzip() is not None:
                raise BadZipFile('DOCX повреждён при обработке ссылок')
            # No silent leak of an untracked URL in a new relationship.
            _relationship_parts(check)
        from docx import Document
        Document(str(temp))
        os.replace(temp, destination)
        return destination
    finally:
        temp.unlink(missing_ok=True)


def scrub_docx_hyperlinks(source: str | Path, destination: str | Path, snapshot: dict) -> Path:
    """Produce a DOCX whose external hyperlink targets are non-resolving tokens."""
    return _rewrite(source, destination, snapshot, restore=False)


def restore_docx_hyperlinks(source: str | Path, destination: str | Path, snapshot: dict) -> Path:
    """Restore exact original URL targets only for sequential document recovery."""
    return _rewrite(source, destination, snapshot, restore=True)

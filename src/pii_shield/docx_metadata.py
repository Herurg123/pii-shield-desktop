# -*- coding: utf-8 -*-
"""Remove OPC document-properties parts from a *masked DOCX export*.

The original source is never edited. This removes metadata but does NOT certify
that the remaining DOCX package is safe to send. Stage 8's fail-closed audit
remains authoritative. No external services, OCR, or new dependencies are used.
"""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
from urllib.parse import unquote, urlsplit
from xml.etree import ElementTree as ET
from zipfile import ZipFile, BadZipFile

_MAX_PACKAGE_BYTES = 350 * 1024 * 1024
_MAX_MANIFEST_BYTES = 8 * 1024 * 1024
_CORE_RELS = {
    'core-properties', 'extended-properties', 'custom-properties', 'thumbnail',
}


def _check_member_name(name: str) -> str:
    """Reject ambiguous OPC names, so metadata cannot hide behind aliases."""
    if (not name or '\\' in name or name.startswith('/') or
            any(p in ('', '.', '..') for p in name.split('/'))):
        raise ValueError('DOCX содержит неоднозначные имена компонентов')
    return name.lower()


def _is_properties_part(name: str) -> bool:
    return name.startswith('docprops/')


def _is_properties_relationship(elem: ET.Element) -> bool:
    kind = elem.get('Type', '').rsplit('/', 1)[-1].lower()
    target = unquote(elem.get('Target', '')).replace('\\', '/')
    if elem.get('TargetMode', '').lower() == 'external':
        return False
    target = urlsplit(target).path.lstrip('/').removeprefix('./').lower()
    return kind in _CORE_RELS or target.startswith('docprops/')


def _rewrite_relationships(raw: bytes) -> bytes:
    root = ET.fromstring(raw)
    if root.tag != '{http://schemas.openxmlformats.org/package/2006/relationships}Relationships':
        raise ValueError('Некорректный список отношений DOCX')
    for rel in list(root):
        if _is_properties_relationship(rel):
            root.remove(rel)
    return ET.tostring(root, encoding='utf-8', xml_declaration=True)


def _rewrite_content_types(raw: bytes) -> bytes:
    root = ET.fromstring(raw)
    if root.tag != '{http://schemas.openxmlformats.org/package/2006/content-types}Types':
        raise ValueError('Некорректные типы содержимого DOCX')
    for entry in list(root):
        if entry.get('PartName', '').lstrip('/').lower().startswith('docprops/'):
            root.remove(entry)
    return ET.tostring(root, encoding='utf-8', xml_declaration=True)


def remove_docx_properties(source: str | Path, destination: str | Path) -> Path:
    """Write a newly packaged DOCX without docProps, atomically.

    The destination, if already present, is preserved on validation/write error.
    The caller MUST use a separate file for the source DOCX.
    """
    source, destination = Path(source), Path(destination)
    if source.resolve() == destination.resolve():
        raise ValueError('Нельзя перезаписывать входной DOCX при очистке')
    if not source.is_file() or not destination.parent.is_dir():
        raise ValueError('Исходный DOCX или папка результата недоступны')

    handle, tmpname = tempfile.mkstemp(prefix='.masked_props_', suffix='.docx', dir=str(destination.parent))
    os.close(handle)
    tmp = Path(tmpname)
    try:
        with ZipFile(source, 'r') as zin, ZipFile(tmp, 'w') as zout:
            seen: set[str] = set()
            total = 0
            infos = zin.infolist()
            for entry in infos:
                normalized = _check_member_name(entry.filename)
                if normalized in seen:
                    raise ValueError('DOCX содержит повторяющиеся компоненты')
                seen.add(normalized)
                total += entry.file_size
                if total > _MAX_PACKAGE_BYTES:
                    raise ValueError('DOCX слишком большой для безопасной перепаковки')
                if entry.flag_bits & 0x1:
                    raise ValueError('Зашифрованный компонент DOCX не поддерживается')
            required = {'[content_types].xml', '_rels/.rels', 'word/document.xml'}
            if not required <= seen:
                raise ValueError('DOCX не содержит обязательных компонентов')

            for info in infos:
                name = info.filename.lower()
                if _is_properties_part(name):
                    continue
                data = zin.read(info)
                if name in ('_rels/.rels', '[content_types].xml'):
                    if len(data) > _MAX_MANIFEST_BYTES:
                        raise ValueError('Метаданные упаковки DOCX слишком велики')
                    data = (_rewrite_relationships(data) if name == '_rels/.rels'
                            else _rewrite_content_types(data))
                zout.writestr(info, data)

        with ZipFile(tmp) as check:
            contents = {name.lower() for name in check.namelist()}
            if any(_is_properties_part(p) for p in contents):
                raise ValueError('Часть свойств DOCX осталась после очистки')
            if check.testzip() is not None:
                raise BadZipFile('Ошибка целостности DOCX после очистки')
        # Verify the normal document model can reopen the rewritten package.
        from docx import Document
        Document(str(tmp))
        os.replace(tmp, destination)
        return destination
    finally:
        tmp.unlink(missing_ok=True)

# The private backup below is stored ONLY inside the encrypted Vault. Never put
# this snapshot into a report, masked document, or network payload.

def capture_docx_properties(source: str | Path) -> dict:
    """Capture OPC properties for sequential reversal in an encrypted Vault."""
    import base64
    source = Path(source)
    parts = {}
    extensions = set()
    with ZipFile(source) as z:
        names = {_check_member_name(n): n for n in z.namelist()}
        if len(names) != len(z.namelist()):
            raise ValueError('DOCX содержит повторяющиеся компоненты')
        for info in z.infolist():
            normalized = _check_member_name(info.filename)
            if _is_properties_part(normalized):
                if info.file_size > 8 * 1024 * 1024:
                    raise ValueError('Слишком большой компонент метаданных DOCX')
                raw = z.read(info)
                parts[info.filename] = base64.b64encode(raw).decode('ascii')
                if '.' in normalized.rsplit('/', 1)[-1]:
                    extensions.add(normalized.rsplit('.', 1)[-1])
        if sum(len(s) for s in parts.values()) > 20 * 1024 * 1024:
            raise ValueError('Слишком большой набор метаданных DOCX')
        rels = []
        for elt in ET.fromstring(z.read(names['_rels/.rels'])):
            if _is_properties_relationship(elt):
                rels.append(dict(elt.attrib))
        content = ET.fromstring(z.read(names['[content_types].xml']))
        rules = []
        for elt in content:
            typ = elt.tag.rsplit('}',1)[-1]
            if (typ == 'Override' and
                    elt.get('PartName','').lstrip('/').lower().startswith('docprops/')):
                rules.append({'tag': typ, 'attrib': dict(elt.attrib)})
            if typ == 'Default' and elt.get('Extension','').lower() in extensions:
                rules.append({'tag': typ, 'attrib': dict(elt.attrib)})
    return {'schema': 1, 'parts': parts, 'relationships': rels, 'content_types': rules}


def restore_docx_properties(source: str | Path, destination: str | Path, snapshot: dict) -> Path:
    """Reinsert original properties into a sequentially restored DOCX file."""
    import base64
    source, destination = Path(source), Path(destination)
    if source.resolve() == destination.resolve():
        raise ValueError('Файл-источник нельзя использовать как выход восстановления')
    if not isinstance(snapshot, dict) or snapshot.get('schema') != 1:
        raise ValueError('Повреждённая запись метаданных DOCX в Vault')
    parts = snapshot.get('parts')
    if not isinstance(parts, dict) or len(parts) > 1000:
        raise ValueError('Повреждённый список метаданных DOCX')
    saved = {}
    for name, encoded in parts.items():
        normalized = _check_member_name(name)
        if not _is_properties_part(normalized) or not isinstance(encoded, str):
            raise ValueError('Недопустимый компонент в резервной копии DOCX')
        data = base64.b64decode(encoded, validate=True)
        if len(data) > 8 * 1024 * 1024:
            raise ValueError('Метаданные DOCX слишком велики')
        saved[name] = data
    if sum(len(v) for v in saved.values()) > 20 * 1024 * 1024:
        raise ValueError('Превышен лимит метаданных DOCX')

    relationships = snapshot.get('relationships', [])
    content_rules = snapshot.get('content_types', [])
    if not isinstance(relationships, list) or not isinstance(content_rules, list):
        raise ValueError('Повреждённые связи DOCX в Vault')

    def merge_rels(raw: bytes) -> bytes:
        root = ET.fromstring(raw)
        namespace = '{http://schemas.openxmlformats.org/package/2006/relationships}'
        if root.tag != namespace+'Relationships':
            raise ValueError('Некорректный XML отношений DOCX')
        used = {r.get('Id') for r in root}
        for attrs in relationships:
            if not isinstance(attrs, dict) or not attrs.get('Target') or not attrs.get('Type'):
                raise ValueError('Некорректная запись отношений DOCX в Vault')
            tag = namespace+'Relationship'
            if not _is_properties_relationship(ET.Element(tag, attrs)):
                raise ValueError('Недопустимая связь метаданных DOCX')
            item = dict(attrs)
            rid = item.get('Id', '')
            if rid in used:
                idx = 1
                while f'rIdRestored{idx}' in used:
                    idx += 1
                rid = f'rIdRestored{idx}'
                item['Id'] = rid
            used.add(rid)
            ET.SubElement(root, tag, item)
        return ET.tostring(root, encoding='utf-8', xml_declaration=True)

    def merge_content_types(raw: bytes) -> bytes:
        root = ET.fromstring(raw)
        namespace = '{http://schemas.openxmlformats.org/package/2006/content-types}'
        if root.tag != namespace+'Types':
            raise ValueError('Некорректный XML типов DOCX')
        entries = {(e.tag, e.get('Extension') or e.get('PartName')) for e in root}
        for item in content_rules:
            if not isinstance(item, dict) or item.get('tag') not in ('Default','Override'):
                raise ValueError('Некорректные типы метаданных в Vault')
            attrs = item.get('attrib')
            if not isinstance(attrs, dict) or not attrs.get('ContentType'):
                raise ValueError('Некорректный ContentType в Vault')
            kind = item['tag']
            key = attrs.get('Extension') if kind=='Default' else attrs.get('PartName')
            if not isinstance(key, str):
                raise ValueError('Отсутствует ключ типа содержимого')
            if kind=='Override' and not key.lstrip('/').lower().startswith('docprops/'):
                raise ValueError('Недопустимый Override в Vault')
            elem_tag = namespace+kind
            sig=(elem_tag,key)
            if sig not in entries:
                ET.SubElement(root,elem_tag,attrs)
                entries.add(sig)
        return ET.tostring(root, encoding='utf-8', xml_declaration=True)

    # Build in destination directory, never damage an already present target.
    if not destination.parent.is_dir():
        raise ValueError('Папка для восстановленного DOCX недоступна')
    fd, tmpname = tempfile.mkstemp(prefix='.restored_props_', suffix='.docx', dir=str(destination.parent))
    os.close(fd)
    tmp = Path(tmpname)
    try:
        with ZipFile(source) as zin, ZipFile(tmp,'w') as zout:
            existing = {_check_member_name(name) for name in zin.namelist()}
            if any(_is_properties_part(name) for name in existing):
                raise ValueError('DOCX уже содержит метаданные: нельзя объединить без проверки')
            for info in zin.infolist():
                data = zin.read(info)
                if info.filename.lower() == '_rels/.rels':
                    data = merge_rels(data)
                elif info.filename.lower() == '[content_types].xml':
                    data = merge_content_types(data)
                zout.writestr(info,data)
            for name, data in saved.items():
                zout.writestr(name,data)
        with ZipFile(tmp) as check:
            if check.testzip() is not None:
                raise BadZipFile('DOCX повреждён после восстановления метаданных')
        from docx import Document
        Document(str(tmp))
        os.replace(tmp,destination)
        return destination
    finally:
        tmp.unlink(missing_ok=True)

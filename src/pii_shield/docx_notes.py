# -*- coding: utf-8 -*-
"""Reversibly quarantine standard DOCX footnote and endnote parts.

Every original XML note-part byte is retained only in the encrypted Vault;
export has ID-preserving neutral placeholders. Unsupported relationships,
non-standard parts, malformed XML and edited placeholders fail closed.
This module does NOT approve DOCX for external release.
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

W_NS = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'
W = '{' + W_NS + '}'
PARTS = {'footnotes': 'word/footnotes.xml', 'endnotes': 'word/endnotes.xml'}
MAX_XML = 8 * 1024 * 1024
MAX_NOTES = 5000
_FORBIDDEN_NODES = {W + x for x in ('ins', 'del', 'moveFrom', 'moveTo', 'altChunk', 'object', 'drawing')}
_PARSER = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False)


def _parse(data: bytes, kind: str) -> etree._Element:
    if not isinstance(data, bytes) or len(data) > MAX_XML or b'<!DOCTYPE' in data.upper() or b'<!ENTITY' in data.upper():
        raise ValueError('Слишком большой или небезопасный XML сносок DOCX')
    root = etree.fromstring(data, parser=_PARSER)
    if root.tag != W + kind or root.attrib or (root.text and root.text.strip()):
        raise ValueError('Неизвестный формат сносок DOCX')
    return root


def _notes(data: bytes, kind: str) -> list[tuple[str, str | None]]:
    root = _parse(data, kind)
    singular = 'footnote' if kind == 'footnotes' else 'endnote'
    if len(root) > MAX_NOTES:
        raise ValueError('Превышен лимит числа сносок DOCX')
    result = []
    seen = set()
    for note in root:
        if note.tag != W + singular or (note.tail and note.tail.strip()):
            raise ValueError('Неизвестный элемент в XML сносок DOCX')
        uid, note_type = note.get(W + 'id'), note.get(W + 'type')
        if (not isinstance(uid, str) or not re.fullmatch(r'-?\d{1,9}', uid) or
                uid in seen or (note_type is not None and note_type not in
                ('separator', 'continuationSeparator', 'continuationNotice')) or
                any(key not in (W + 'id', W + 'type') for key in note.attrib)):
            raise ValueError('Неверные идентификаторы или типы сносок DOCX')
        if any(el.tag in _FORBIDDEN_NODES for el in note.iter()):
            raise ValueError('Сложная или отслеживаемая разметка сносок DOCX не поддерживается')
        seen.add(uid)
        result.append((uid, note_type))
    return result


def _inspect(z: ZipFile) -> dict[str, bytes]:
    rels = _relationship_parts(z)
    names = {info.filename.lower() for info in z.infolist()}
    for name in names:
        if name.startswith('word/') and ('footnote' in name or 'endnote' in name):
            if name not in PARTS.values():
                raise ValueError('Неподдерживаемый дополнительный компонент сносок DOCX')
    found = {}
    for kind, path in PARTS.items():
        linked = []
        for part, (_, root) in rels.items():
            for rel in root:
                if rel.get('Type', '').rsplit('/', 1)[-1].lower() == kind:
                    linked.append((part, rel))
        if path in names:
            if len(linked) != 1 or linked[0][0] != 'word/_rels/document.xml.rels':
                raise ValueError('Неоднозначное отношение со сносками DOCX')
            link = linked[0][1]
            if link.get('Target') != kind + '.xml' or link.get('TargetMode'):
                raise ValueError('Неподдерживаемая цель сносок DOCX')
            data = z.read(path)
            _notes(data, kind)
            found[kind] = data
        elif linked:
            raise ValueError('Отношение указывает на отсутствующую часть сносок DOCX')
    return found


def _placeholder(kind: str, signature: list[list], token: str) -> bytes:
    singular = 'footnote' if kind == 'footnotes' else 'endnote'
    root = etree.Element(W + kind, nsmap={'w': W_NS})
    for uid, kind_type in signature:
        node = etree.SubElement(root, W + singular)
        node.set(W + 'id', uid)
        if kind_type is not None:
            node.set(W + 'type', kind_type)
        p = etree.SubElement(node, W + 'p')
        r = etree.SubElement(p, W + 'r')
        t = etree.SubElement(r, W + 't')
        t.text = ('Сноска обезличена' if kind == 'footnotes'
                  else 'Концевая сноска обезличена') + ' [N_' + token + ']'
    return etree.tostring(root, encoding='utf-8', xml_declaration=True)


def _validated(snapshot: dict) -> tuple[dict[str, bytes], dict[str, bytes]]:
    if not isinstance(snapshot, dict) or snapshot.get('schema') != 1:
        raise ValueError('Отсутствует корректный снимок сносок DOCX')
    records = snapshot.get('parts')
    if not isinstance(records, dict) or any(k not in PARTS for k in records):
        raise ValueError('Неизвестные части в снимке сносок DOCX')
    originals, placeholders = {}, {}
    for kind, entry in records.items():
        if not isinstance(entry, dict):
            raise ValueError('Повреждён снимок сносок DOCX')
        raw64, digest, token, ids = (entry.get(k) for k in ('xml', 'sha256', 'token', 'ids'))
        if (not isinstance(raw64, str) or len(raw64) > MAX_XML * 2 or
                not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest) or
                not isinstance(token, str) or not re.fullmatch('[0-9a-f]{32}', token) or
                not isinstance(ids, list) or len(ids) > MAX_NOTES):
            raise ValueError('Повреждённые метаданные сносок DOCX')
        try:
            raw = base64.b64decode(raw64, validate=True)
        except Exception as exc:
            raise ValueError('Повреждённая кодировка сносок DOCX') from exc
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError('Контрольная сумма сносок DOCX не совпала')
        actual = [list(x) for x in _notes(raw, kind)]
        if actual != ids:
            raise ValueError('Структура сносок в Vault повреждена')
        originals[kind] = raw
        placeholders[kind] = _placeholder(kind, ids, token)
    return originals, placeholders


def capture_docx_notes(source: str | Path) -> dict:
    with ZipFile(source) as z:
        found = _inspect(z)
    records = {}
    for kind, raw in found.items():
        records[kind] = {'xml': base64.b64encode(raw).decode('ascii'),
                         'sha256': hashlib.sha256(raw).hexdigest(),
                         'token': secrets.token_hex(16),
                         'ids': [list(x) for x in _notes(raw, kind)]}
    return {'schema': 1, 'parts': records}


def _canonical(data: bytes, kind: str) -> bytes:
    return etree.tostring(_parse(data, kind), method='c14n')


def _rewrite(source: str | Path, target: str | Path, snapshot: dict, *, restore: bool) -> Path:
    source, target = Path(source), Path(target)
    if (source.resolve() == target.resolve() or not source.is_file() or
            not target.parent.is_dir()):
        raise ValueError('Недопустимый путь обработки сносок DOCX')
    originals, neutral = _validated(snapshot)
    fd, tmp_name = tempfile.mkstemp(prefix='.docx_notes_', suffix='.docx', dir=str(target.parent))
    os.close(fd)
    tmp = Path(tmp_name)
    try:
        with ZipFile(source) as src, ZipFile(tmp, 'w') as dst:
            actual = _inspect(src)
            if actual.keys() != originals.keys():
                raise ValueError('Часть сносок появилась или исчезла при обработке DOCX')
            for kind, content in actual.items():
                if [list(x) for x in _notes(content, kind)] != [list(x) for x in _notes(originals[kind], kind)]:
                    raise ValueError('Изменены идентификаторы сносок DOCX')
                if restore and _canonical(content, kind) != _canonical(neutral[kind], kind):
                    raise ValueError('Сноски DOCX изменены; восстановление запрещено')
            for info in src.infolist():
                data = src.read(info)
                for kind, path in PARTS.items():
                    if info.filename.lower() == path and kind in actual:
                        data = originals[kind] if restore else neutral[kind]
                        break
                dst.writestr(info, data)
        with ZipFile(tmp) as check:
            if check.testzip() is not None:
                raise BadZipFile('Ошибка проверки DOCX после очистки сносок')
            _inspect(check)
        from docx import Document
        Document(str(tmp))
        os.replace(tmp, target)
        return target
    finally:
        tmp.unlink(missing_ok=True)


def scrub_docx_notes(source: str | Path, target: str | Path, snapshot: dict) -> Path:
    return _rewrite(source, target, snapshot, restore=False)


def restore_docx_notes(source: str | Path, target: str | Path, snapshot: dict) -> Path:
    return _rewrite(source, target, snapshot, restore=True)

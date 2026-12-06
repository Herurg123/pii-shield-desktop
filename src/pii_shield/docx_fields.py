# -*- coding: utf-8 -*-
"""Reversibly quarantine DOCX field instruction strings, not field results.

Only w:instrText and w:fldSimple/@w:instr in standard document, header,
and footer XML parts are supported. Original instruction strings live in the
encrypted Vault. Other field-containing parts and ambiguous ZIP/XML inputs
fail closed. This module does not release DOCX for external sharing.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import secrets
import tempfile
from zipfile import ZipFile, BadZipFile

from lxml import etree

W_NS = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'
W = '{' + W_NS + '}'
ATTR_INSTR = W + 'instr'
INSTR = W + 'instrText'
SIMPLE = W + 'fldSimple'
_WORD_XML = re.compile(r'word/(?:document|header[1-9]\d*|footer[1-9]\d*)\.xml\Z', re.I)
MAX_PART = 8 * 1024 * 1024
MAX_FIELDS = 5000
MAX_TEXT = 256 * 1024
TOKEN_RE = re.compile(r'[0-9a-f]{32}\Z')
SHA_RE = re.compile(r'[0-9a-f]{64}\Z')
_PARSER = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False, remove_blank_text=False)


def _parse(raw: bytes) -> etree._Element:
    if (not isinstance(raw, bytes) or len(raw) > MAX_PART or
            b'<!DOCTYPE' in raw.upper() or b'<!ENTITY' in raw.upper()):
        raise ValueError('Неизвестный или небезопасный XML полей DOCX')
    try:
        return etree.fromstring(raw, parser=_PARSER)
    except etree.XMLSyntaxError as exc:
        raise ValueError('Повреждён XML полей DOCX') from exc


def _fields(root: etree._Element):
    for el in root.iter():
        if el.tag == INSTR:
            if len(el) or set(el.attrib) - {'{http://www.w3.org/XML/1998/namespace}space'}:
                raise ValueError('Сложная структура instrText не поддерживается')
            yield ('instrText', el, el.text)
        elif el.tag == SIMPLE:
            value = el.get(ATTR_INSTR)
            if value is None:
                raise ValueError('Отсутствует инструкция в fldSimple')
            yield ('fldSimple', el, value)


def _inspect(z: ZipFile) -> dict[str, list[tuple[str, str | None]]]:
    names = set()
    fields = {}
    count, size = 0, 0
    for info in z.infolist():
        name = info.filename
        low = name.lower()
        if low in names:
            raise ValueError('Повторяющиеся имена компонентов DOCX')
        names.add(low)
        if not low.endswith('.xml') or not low.startswith('word/'):
            continue
        if info.file_size > MAX_PART:
            raise ValueError('Слишком большой XML-компонент Word')
        raw = z.read(info)
        if b'instrText' not in raw and b'fldSimple' not in raw:
            continue
        root = _parse(raw)
        found = [(kind, value) for kind, _, value in _fields(root)]
        if not found:
            continue
        if not _WORD_XML.fullmatch(name):
            raise ValueError('Поле Word в неподдерживаемом XML-компоненте: ' + name)
        count += len(found)
        size += sum(len((value or '').encode('utf-8')) for _, value in found)
        if count > MAX_FIELDS or size > MAX_TEXT:
            raise ValueError('Превышен лимит инструкций полей Word')
        fields[name] = found
    return fields


def _placeholder(token: str) -> str:
    return ' PII_REDACTED_FIELD_' + token + ' '


def _validated(snapshot: dict) -> dict[str, list[tuple[str, str | None, str]]]:
    if not isinstance(snapshot, dict) or snapshot.get('schema') != 1:
        raise ValueError('Не найден корректный снимок полей DOCX')
    parts = snapshot.get('parts')
    if not isinstance(parts, dict) or len(parts) > 128:
        raise ValueError('Повреждён список полей DOCX')
    result = {}
    count, size = 0, 0
    tokens = set()
    for name, rows in parts.items():
        if not isinstance(name, str) or not _WORD_XML.fullmatch(name) or not isinstance(rows, list):
            raise ValueError('Неизвестный XML-компонент полей DOCX')
        entries = []
        for row in rows:
            if (not isinstance(row, dict) or set(row) != {'kind','text','token','sha256'} or
                    row['kind'] not in ('instrText','fldSimple') or
                    not isinstance(row['token'], str) or not TOKEN_RE.fullmatch(row['token']) or
                    row['token'] in tokens or
                    not isinstance(row['sha256'],str) or not SHA_RE.fullmatch(row['sha256'])):
                raise ValueError('Повреждён снимок полей DOCX')
            val = row['text']
            if val is not None and not isinstance(val, str):
                raise ValueError('Повреждён исходный текст поля DOCX')
            size += len((val or '').encode('utf-8'))
            count += 1
            if size > MAX_TEXT or count > MAX_FIELDS or hashlib.sha256((val or '').encode('utf-8')).hexdigest() != row['sha256']:
                raise ValueError('Не совпала контрольная сумма инструкции Word')
            tokens.add(row['token'])
            entries.append((row['kind'], val, row['token']))
        if not entries:
            raise ValueError('Пустой компонент полей DOCX')
        result[name] = entries
    return result


def capture_docx_fields(source: str | Path) -> dict:
    with ZipFile(source) as z:
        found = _inspect(z)
    parts = {}
    for name, rows in found.items():
        parts[name] = [
            {'kind': kind, 'text': value,
             'sha256': hashlib.sha256((value or '').encode('utf-8')).hexdigest(),
             'token': secrets.token_hex(16)}
            for kind, value in rows
        ]
    return {'schema': 1, 'parts': parts}


def _rewrite(source: str | Path, target: str | Path, snapshot: dict, *, restore: bool) -> Path:
    source, target = Path(source), Path(target)
    if source.resolve() == target.resolve() or not source.is_file() or not target.parent.is_dir():
        raise ValueError('Недопустимые пути для обработки полей DOCX')
    expected = _validated(snapshot)
    fd, filename = tempfile.mkstemp(prefix='.docx_fields_', suffix='.docx', dir=str(target.parent))
    os.close(fd)
    staged = Path(filename)
    try:
        with ZipFile(source) as src, ZipFile(staged, 'w') as dst:
            actual = _inspect(src)
            if actual.keys() != expected.keys():
                raise ValueError('Добавлены либо удалены поля Word')
            for part, rows in actual.items():
                exp = expected[part]
                if len(rows) != len(exp) or any(rows[i][0] != exp[i][0] for i in range(len(rows))):
                    raise ValueError('Изменены количество или типы полей Word')
                if restore and any(rows[i][1] != _placeholder(exp[i][2]) for i in range(len(rows))):
                    raise ValueError('Поля Word были изменены или использован чужой Vault')
            for info in src.infolist():
                raw = src.read(info)
                if info.filename in expected:
                    root = _parse(raw)
                    tags = list(_fields(root))
                    for (kind, el, _), (_, original, token) in zip(tags, expected[info.filename], strict=True):
                        value = original if restore else _placeholder(token)
                        if kind == 'instrText':
                            el.text = value
                        else:
                            el.set(ATTR_INSTR, value)
                    raw = etree.tostring(root, encoding='utf-8', xml_declaration=True)
                dst.writestr(info, raw)
        with ZipFile(staged) as check:
            if check.testzip() is not None or _inspect(check).keys() != expected.keys():
                raise BadZipFile('Ошибка проверки очищенных полей DOCX')
        from docx import Document
        Document(str(staged))
        os.replace(staged, target)
        return target
    finally:
        staged.unlink(missing_ok=True)


def scrub_docx_fields(source: str | Path, target: str | Path, snapshot: dict) -> Path:
    return _rewrite(source, target, snapshot, restore=False)


def restore_docx_fields(source: str | Path, target: str | Path, snapshot: dict) -> Path:
    return _rewrite(source, target, snapshot, restore=True)

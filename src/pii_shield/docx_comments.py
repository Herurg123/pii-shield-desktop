# -*- coding: utf-8 -*-
"""Reversibly quarantine ordinary Word DOCX comments.

Scope: the standard `word/comments.xml` part, with no auxiliary comment
relationships or threaded/extended comment parts. All original comment XML,
including author, dates, text, and attributes, is stored in encrypted Vault.
Export retains comment anchors and a neutral placeholder comment to avoid
breaking Word document references. A structural audit still BLOCKS release.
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
COMMENT_PART = 'word/comments.xml'
PLACEHOLDER = 'Комментарий обезличен'
MAX_COMMENT_XML = 8 * 1024 * 1024
MAX_COMMENT_COUNT = 5000
_XML_PARSER = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False)
_FORBIDDEN_PARTS = ('word/people.xml', 'word/_rels/comments.xml.rels')


def _parse(raw: bytes) -> etree._Element:
    if len(raw) > MAX_COMMENT_XML or b'<!DOCTYPE' in raw.upper() or b'<!ENTITY' in raw.upper():
        raise ValueError('Слишком большой или небезопасный XML комментариев DOCX')
    root = etree.fromstring(raw, parser=_XML_PARSER)
    if root.tag != W + 'comments':
        raise ValueError('Неизвестный XML-формат комментариев DOCX')
    if root.attrib or root.text and root.text.strip():
        raise ValueError('Неподдерживаемые свойства XML комментариев DOCX')
    return root


def _check_package(z: ZipFile) -> tuple[bool, bytes | None]:
    # Validate members, rel structures, archive size, duplicate names, etc.
    parts = _relationship_parts(z)
    names = {x.filename.lower() for x in z.infolist()}
    for name in names:
        if (name in _FORBIDDEN_PARTS or
                (name.startswith('word/') and 'comment' in name and
                 name.endswith(('.xml', '.rels')) and name != COMMENT_PART)):
            raise ValueError('Неподдерживаемый дополнительный компонент комментариев DOCX')
    exists = COMMENT_PART in names
    # No relationship may point to a different comment part, an external target,
    # or an unexpected comments.xml in another package location.
    comment_rels = []
    for part, (_, root) in parts.items():
        for relation in root:
            if relation.get('Type', '').rsplit('/', 1)[-1].lower() == 'comments':
                comment_rels.append((part, relation))
    if exists:
        if len(comment_rels) != 1 or comment_rels[0][0] != 'word/_rels/document.xml.rels':
            raise ValueError('Неоднозначная связь с комментариями DOCX')
        r = comment_rels[0][1]
        if r.get('Target', '') != 'comments.xml' or r.get('TargetMode'):
            raise ValueError('Неподдерживаемая цель связи комментариев DOCX')
    elif comment_rels:
        raise ValueError('Связь комментариев DOCX указывает на отсутствующую часть')
    return exists, z.read(COMMENT_PART) if exists else None


def _comments(root: etree._Element) -> list[tuple[str, etree._Element]]:
    if len(root) > MAX_COMMENT_COUNT:
        raise ValueError('Слишком много комментариев DOCX')
    ids = set()
    items = []
    for child in root:
        if child.tag != W + 'comment' or child.tail and child.tail.strip():
            raise ValueError('Неподдерживаемый компонент комментариев DOCX')
        uid = child.get(W + 'id')
        if not isinstance(uid, str) or not re.fullmatch(r'\d{1,9}', uid) or uid in ids:
            raise ValueError('Повреждённые идентификаторы комментариев DOCX')
        ids.add(uid)
        # Stage 11 would otherwise expect deletion bookmarks in this part.
        if any(node.tag in (W + 'del', W + 'ins') for node in child.iter()):
            raise ValueError('Отслеживаемые правки внутри комментариев DOCX пока не поддерживаются')
        items.append((uid, child))
    return items


def _redacted_xml(ids: list[str], token: str) -> bytes:
    root = etree.Element(W + 'comments', nsmap={'w': W_NS})
    for uid in ids:
        child = etree.SubElement(root, W + 'comment')
        child.set(W + 'id', uid)
        para = etree.SubElement(child, W + 'p')
        run = etree.SubElement(para, W + 'r')
        text = etree.SubElement(run, W + 't')
        text.text = PLACEHOLDER + " [C_" + token + "]"
    return etree.tostring(root, encoding='utf-8', xml_declaration=True)


def _canonical(raw: bytes) -> bytes:
    return etree.tostring(_parse(raw), method='c14n')


def _validated_snapshot(snapshot: dict) -> tuple[bool, bytes | None, bytes | None, list[str]]:
    if not isinstance(snapshot, dict) or snapshot.get('schema') != 1:
        raise ValueError('Нет корректного снимка комментариев DOCX')
    if snapshot.get('present') is False:
        if set(snapshot) != {'schema', 'present'}:
            raise ValueError('Неожиданные поля пустого снимка комментариев DOCX')
        return False, None, None, []
    if snapshot.get('present') is not True:
        raise ValueError('Неизвестное состояние комментариев DOCX')
    raw64, digest, ids = (snapshot.get(k) for k in ('xml', 'sha256', 'ids'))
    token = snapshot.get("token")
    if not isinstance(token, str) or not re.fullmatch(r"[a-f0-9]{32}", token):
        raise ValueError("Нет идентификатора проекта комментариев DOCX")
    if not isinstance(raw64, str) or len(raw64) > 12 * 1024 * 1024:
        raise ValueError('Недопустимая длина снимка комментариев DOCX')
    if not isinstance(digest, str) or not re.fullmatch(r'[a-f0-9]{64}', digest):
        raise ValueError('Неверный хэш комментариев в Vault')
    if not isinstance(ids, list) or len(ids) > MAX_COMMENT_COUNT or not all(isinstance(i, str) for i in ids):
        raise ValueError('Некорректные идентификаторы комментариев в Vault')
    try:
        raw = base64.b64decode(raw64, validate=True)
    except Exception as e:
        raise ValueError('Повреждённая кодировка комментариев в Vault') from e
    parsed = _parse(raw)
    actual_ids = [uid for uid, _ in _comments(parsed)]
    if actual_ids != ids or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError('Нарушена целостность снимка комментариев DOCX')
    return True, raw, _redacted_xml(ids, token), ids


def capture_docx_comments(source: str | Path) -> dict:
    """Store original comment part only in encrypted Vault; reject unusual parts."""
    with ZipFile(source) as z:
        present, raw = _check_package(z)
        if not present:
            return {'schema': 1, 'present': False}
        ids = [uid for uid, _ in _comments(_parse(raw))]
    return {'schema': 1, 'present': True,
            'token': secrets.token_hex(16),
            'xml': base64.b64encode(raw).decode('ascii'),
            'sha256': hashlib.sha256(raw).hexdigest(), 'ids': ids}


def _rewrite(source: str | Path, destination: str | Path, snapshot: dict, restore: bool) -> Path:
    source, destination = Path(source), Path(destination)
    if source.resolve() == destination.resolve() or not destination.parent.is_dir():
        raise ValueError('Нельзя перезаписать исходный DOCX при обработке комментариев')
    exists, original, placeholder, ids = _validated_snapshot(snapshot)
    fd, tempname = tempfile.mkstemp(prefix='.docx_comments_', suffix='.docx', dir=str(destination.parent))
    os.close(fd)
    temp = Path(tempname)
    try:
        with ZipFile(source) as src, ZipFile(temp, 'w') as dst:
            present, current = _check_package(src)
            if present != exists:
                raise ValueError('Часть комментариев DOCX потеряна или появилась неожиданно')
            if present:
                current_ids = [uid for uid, _ in _comments(_parse(current))]
                if current_ids != ids:
                    raise ValueError('Идентификаторы комментариев DOCX изменены')
                if restore:
                    if _canonical(current) != _canonical(placeholder):
                        raise ValueError('Псевдокомментарии DOCX повреждены; восстановление запрещено')
                else:
                    # Document adapter may reserialize the original XML; semantic
                    # checks constrain IDs, but content is discarded regardless.
                    pass
            for info in src.infolist():
                data = src.read(info)
                if info.filename.lower() == COMMENT_PART and present:
                    data = original if restore else placeholder
                dst.writestr(info, data)
        with ZipFile(temp) as verify:
            if verify.testzip() is not None:
                raise BadZipFile('DOCX повреждён при обработке комментариев')
            _check_package(verify)
        from docx import Document
        Document(str(temp))
        os.replace(temp, destination)
        return destination
    finally:
        temp.unlink(missing_ok=True)


def scrub_docx_comments(source: str | Path, destination: str | Path, snapshot: dict) -> Path:
    return _rewrite(source, destination, snapshot, restore=False)


def restore_docx_comments(source: str | Path, destination: str | Path, snapshot: dict) -> Path:
    return _rewrite(source, destination, snapshot, restore=True)

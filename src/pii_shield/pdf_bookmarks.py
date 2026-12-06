# -*- coding: utf-8 -*-
"""Conservative PDF outline title quarantine and unsupported-active-content guard.

Stage 21 supports only GoTo bookmarks with valid hierarchy and page targets.
The exported PDF retains navigation with neutral, randomised labels. Original
labels/hierarchy live only in the encrypted Vault. Restoration of bookmarks
is a dedicated helper; no claim of page-content or binary PDF restoration.
"""
from __future__ import annotations

import hashlib
import math
import os
from pathlib import Path
import re
import secrets
import tempfile
from typing import Any

VERSION = 1
MAX_BOOKMARKS = 2048
MAX_TITLE_CHARS = 2048
MAX_PAGES = 10000
SHA_RE = re.compile(r'[0-9a-f]{64}\Z')
_NONCE = re.compile(r'[0-9a-f]{24}\Z')


def _check_title(value: Any) -> str:
    if (not isinstance(value, str) or not value.strip() or len(value) > MAX_TITLE_CHARS
            or '\x00' in value or any(ord(c) < 32 for c in value)):
        raise ValueError('Неподдерживаемый заголовок закладки PDF')
    return value


def _preflight(pdf: Any) -> None:
    """Refuse active content, forms, hidden text BEFORE writing an exported PDF.

    This is a conservative gate, not a complete PDF content/security audit.
    """
    if (not pdf.is_pdf or pdf.needs_pass or pdf.page_count < 1
            or pdf.page_count > MAX_PAGES):
        raise ValueError('Неподдерживаемый или зашифрованный PDF')
    cat = pdf.pdf_catalog()
    for name in ('OpenAction', 'AA', 'AcroForm'):
        if pdf.xref_get_key(cat, name)[0] != 'null':
            raise ValueError('PDF содержит неподдерживаемые действия или форму: ' + name)
    for xref in range(1, pdf.xref_length()):
        keys = set(pdf.xref_get_keys(xref))
        if {'AA', 'JS', 'JavaScript'} & keys:
            raise ValueError('PDF содержит JavaScript или дополнительные действия')
    if pdf.is_form_pdf:
        raise ValueError('Интерактивная форма PDF не поддерживается')
    for page in pdf:
        if page.first_widget is not None:
            raise ValueError('PDF содержит поля формы')
        for span in page.get_texttrace():
            # PyMuPDF type 3 is invisible render mode (3 Tr).
            if span.get('type') == 3 or span.get('opacity', 1.0) < 0.999:
                raise ValueError('PDF содержит скрытый или полупрозрачный текстовый слой')


def _read(pdf: Any, *, preflight: bool = False) -> list[dict[str, Any]]:
    import fitz
    if preflight:
        _preflight(pdf)
    if not pdf.is_pdf or pdf.needs_pass or not (1 <= pdf.page_count <= MAX_PAGES):
        raise ValueError('Неподдерживаемый PDF')
    toc = pdf.get_toc(simple=False)
    if len(toc) > MAX_BOOKMARKS:
        raise ValueError('Слишком много закладок PDF')
    if not toc and pdf.xref_get_key(pdf.pdf_catalog(), 'Outlines')[0] != 'null':
        raise ValueError('Неподдерживаемая структура закладок PDF')
    result = []
    previous = 0
    for row in toc:
        if len(row) != 4 or type(row[0]) is not int or type(row[2]) is not int:
            raise ValueError('Повреждена закладка PDF')
        level, title, page, target = row
        if not (1 <= level <= previous + 1 and 1 <= page <= pdf.page_count):
            raise ValueError('Неподдерживаемая иерархия или цель закладки PDF')
        if (not isinstance(target, dict) or target.get('kind') != fitz.LINK_GOTO
                or target.get('page') != page - 1):
            raise ValueError('Внешние и нестандартные действия закладок запрещены')
        if 'zoom' in target and (not isinstance(target['zoom'], (int,float))
                                 or not math.isfinite(float(target['zoom']))):
            raise ValueError('Некорректный масштаб закладки PDF')
        result.append({'level': level, 'title': _check_title(title), 'page': page})
        previous = level
    return result


def _neutral(rows: list[dict[str, Any]], nonce: str) -> list[list[Any]]:
    return [[r['level'], 'Раздел %04d (%s)' % (n, nonce), r['page']]
            for n, r in enumerate(rows, 1)]


def _validate(snapshot: Any, require_binding: bool = False) -> dict[str, Any]:
    if (not isinstance(snapshot, dict) or set(snapshot) != {'version','page_count','bookmarks','nonce','binding'}
            or snapshot['version'] != VERSION or type(snapshot.get('page_count')) is not int
            or not 1 <= snapshot['page_count'] <= MAX_PAGES
            or not isinstance(snapshot.get('bookmarks'), list)
            or len(snapshot['bookmarks']) > MAX_BOOKMARKS):
        raise ValueError('Повреждён снимок PDF-закладок в Vault')
    nonce = snapshot['nonce']
    if not isinstance(nonce, str) or not _NONCE.fullmatch(nonce):
        raise ValueError('Повреждён идентификатор PDF-закладок')
    previous = 0
    for row in snapshot['bookmarks']:
        if not isinstance(row, dict) or set(row) != {'level','title','page'}:
            raise ValueError('Повреждена запись PDF-закладки')
        if (type(row['level']) is not int or type(row['page']) is not int
                or not 1 <= row['level'] <= previous + 1
                or not 1 <= row['page'] <= snapshot['page_count']):
            raise ValueError('Некорректная иерархия PDF-закладок')
        _check_title(row['title'])
        previous = row['level']
    binding = snapshot['binding']
    if require_binding and (not isinstance(binding, str) or not SHA_RE.fullmatch(binding)):
        raise ValueError('Не задана связь PDF-закладок с файлом экспорта')
    if binding is not None and (not isinstance(binding,str) or not SHA_RE.fullmatch(binding)):
        raise ValueError('Повреждена связь PDF-закладок с экспортом')
    return snapshot


def capture_pdf_bookmarks(path: str | Path) -> dict[str, Any]:
    import fitz
    with fitz.open(str(path)) as pdf:
        rows = _read(pdf, preflight=True)
        return _validate({'version': VERSION, 'page_count': pdf.page_count,
                          'bookmarks': rows, 'nonce': secrets.token_hex(12), 'binding': None})


def scrub_pdf_bookmarks_export(path: str | Path, snapshot: dict[str, Any]) -> None:
    """Rewrite only bookmark titles; close every PDF before replacing the export.

    On Windows, os.replace() fails with WinError 5 when the destination PDF
    is still opened by PyMuPDF.  Never rename while any of our PDF handles
    are alive, including the handle used to verify the staged output.
    """
    import fitz
    _validate(snapshot)
    if snapshot['binding'] is not None:
        raise ValueError('PDF-закладки уже привязаны к экспорту')
    path = Path(path)
    with tempfile.TemporaryDirectory(prefix='.pdf_bookmarks_', dir=str(path.parent)) as tmp:
        staged = Path(tmp) / 'scrubbed.pdf'
        with fitz.open(str(path)) as pdf:
            if pdf.page_count != snapshot['page_count']:
                raise ValueError('После экспорта изменилось число страниц')
            _preflight(pdf)
            # Preserve hierarchy + page targets, refuse changed bookmarks.
            if _read(pdf) != snapshot['bookmarks']:
                raise ValueError('Закладки PDF изменились после обезличивания страниц')
            pdf.set_toc(_neutral(snapshot['bookmarks'],snapshot['nonce']))
            pdf.save(str(staged), garbage=4, deflate=True, clean=True)
        # pdf is closed before opening the output for verification.
        with fitz.open(str(staged)) as check:
            clean_rows = [[r['level'], r['title'], r['page']] for r in _read(check,preflight=True)]
            if clean_rows != _neutral(snapshot['bookmarks'], snapshot['nonce']):
                raise ValueError('Заголовки PDF-закладок не обезличены')
            # No old titled outline objects should remain after garbage collect.
            expected = {r[1] for r in clean_rows}
            for xref in range(1,check.xref_length()):
                if 'Title' in check.xref_get_keys(xref):
                    if check.xref_get_key(xref,'Title')[0] == 'string':
                        title=check.xref_get_key(xref,'Title')[1]
                        if title not in expected:
                            raise ValueError('После экспорта остался неизвестный /Title')
        # Both the source *and* the verifier are closed before rename.
        os.replace(staged,path)
    snapshot['binding'] = hashlib.sha256(path.read_bytes()).hexdigest()


def restore_pdf_bookmarks_only(source: str | Path, destination: str | Path,
                               snapshot: dict[str, Any]) -> Path:
    """Restore bookmark titles/hierarchy/pages only, NOT page text or original PDF bytes."""
    import fitz
    _validate(snapshot, require_binding=True)
    src,dest = Path(source),Path(destination)
    if src.resolve()==dest.resolve() or not dest.parent.is_dir():
        raise ValueError('Недопустимый путь восстановления PDF-закладок')
    if hashlib.sha256(src.read_bytes()).hexdigest()!=snapshot['binding']:
        raise ValueError('Этот PDF не принадлежит снимку закладок Vault')
    with tempfile.TemporaryDirectory(prefix='.pdf_bookmark_restore_',dir=str(dest.parent)) as temp:
        staged = Path(temp)/'restored.pdf'
        with fitz.open(str(src)) as pdf:
            if pdf.page_count != snapshot['page_count']:
                raise ValueError('Изменилось число страниц PDF')
            actual = [[r['level'],r['title'],r['page']] for r in _read(pdf,preflight=True)]
            if actual != _neutral(snapshot['bookmarks'],snapshot['nonce']):
                raise ValueError('Псевдозакладки изменены или выбран чужой Vault')
            pdf.set_toc([[r['level'],r['title'],r['page']] for r in snapshot['bookmarks']])
            pdf.save(str(staged),garbage=4,deflate=True,clean=True)
        with fitz.open(str(staged)) as check:
            rows=[[r['level'],r['title'],r['page']] for r in _read(check)]
            if rows != [[r['level'],r['title'],r['page']] for r in snapshot['bookmarks']]:
                raise ValueError('PDF-закладки восстановились не полностью')
        # Keep the Windows destination unlocked at os.replace().
        os.replace(staged,dest)
    return dest

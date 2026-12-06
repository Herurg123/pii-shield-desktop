# -*- coding: utf-8 -*-
"""Conservative, local PDF URI-link removal and URI-only restoration.

URI link annotations are removed (not replaced with clickable placeholders).
Other remote / executable link kinds are unsupported and fail closed. This
module does not certify other PDF data or restore redacted page content.
"""
from __future__ import annotations

from collections import Counter
import math
import os
from pathlib import Path
import tempfile
from typing import Any

_VERSION = 1
_MAX_LINKS = 10000
_MAX_URI = 16384
_ALLOWED_KEYS = {'A', 'Rect', 'BS', 'Border', 'Subtype', 'NM', 'Type', 'P', 'F', 'C', 'H'}


def _rect(values: Any) -> list[float]:
    try:
        vals = [float(v) for v in values]
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError('Некорректный прямоугольник PDF-ссылки') from exc
    if (len(vals) != 4 or any(not math.isfinite(v) for v in vals)
            or vals[0] >= vals[2] or vals[1] >= vals[3]):
        raise ValueError('Некорректная геометрия PDF-ссылки')
    return vals


def _validate_uri(pdf: Any, link: dict[str, Any]) -> dict[str, Any]:
    import fitz
    if link.get('kind') != fitz.LINK_URI:
        raise ValueError('Ожидалась URI-ссылка PDF')
    xref = link.get('xref')
    if not isinstance(xref, int) or xref < 1:
        raise ValueError('URI-ссылка без корректного PDF-объекта')
    fields = set(pdf.xref_get_keys(xref))
    if not fields <= _ALLOWED_KEYS or not {'Rect', 'Subtype', 'A'} <= fields:
        raise ValueError('Неподдерживаемые свойства PDF URI-аннотации')
    if pdf.xref_get_key(xref, 'Subtype') != ('name', '/Link'):
        raise ValueError('Неподдерживаемый тип PDF-аннотации')
    # Reject chained actions or extra PDF action fields, e.g. /Next, /JS.
    # PyMuPDF normalizes this compact dictionary representation.
    a_kind, a_value = pdf.xref_get_key(xref, 'A')
    if a_kind != 'dict' or not a_value.startswith('<</S/URI/URI') or not a_value.endswith('>>'):
        raise ValueError('Неподдерживаемая структура действия PDF-ссылки')
    if any(pdf.xref_get_key(xref, 'A/' + key)[0] != 'null'
           for key in ('Next', 'JS', 'F', 'Launch', 'IsMap')):
        raise ValueError('Дополнительные действия PDF-ссылки запрещены')
    if pdf.xref_get_key(xref, 'A/S') != ('name', '/URI'):
        raise ValueError('Неподдерживаемый тип действия PDF-ссылки')
    uri_kind, uri_raw = pdf.xref_get_key(xref, 'A/URI')
    uri = link.get('uri')
    if (uri_kind != 'string' or not isinstance(uri, str) or uri != uri_raw
            or not uri or len(uri.encode('utf-8')) > _MAX_URI
            or any(ord(c) < 32 for c in uri)):
        raise ValueError('URI PDF-ссылки не может быть безопасно восстановлен')
    return {'uri': uri, 'from': _rect(link['from'])}


def _links(pdf: Any) -> list[dict[str, Any]]:
    import fitz
    output: list[dict[str, Any]] = []
    for number in range(pdf.page_count):
        page = pdf[number]
        parsed_links = page.get_links()
        parsed_xrefs = {link.get('xref') for link in parsed_links}
        # get_links() silently omits malformed or unsupported actions (e.g.
        # /Launch combined with /URI). Enumerate the actual annotation xrefs
        # as well, otherwise dangerous raw actions would escape inspection.
        for xref, _type, _id in page.annot_xrefs():
            subtype = pdf.xref_get_key(xref, 'Subtype')
            if subtype == ('name', '/Link'):
                if xref not in parsed_xrefs:
                    raise ValueError('Нераспознанная ссылка PDF: обработка запрещена')
            elif (pdf.xref_get_key(xref, 'A')[0] != 'null'
                  or pdf.xref_get_key(xref, 'AA')[0] != 'null'):
                raise ValueError('Неподдерживаемое действие в PDF-аннотации')
        for link in parsed_links:
            kind = link.get('kind')
            if kind == fitz.LINK_GOTO:
                # A local page jump is not an external URI.
                continue
            if kind != fitz.LINK_URI:
                # GOTOR, LAUNCH, NAMED and unknown actions may hold paths,
                # remote targets or executable content. Do not guess.
                raise ValueError('Неподдерживаемая внешняя ссылка PDF: безопасная обработка запрещена')
            entry = _validate_uri(pdf, link)
            entry['page'] = number
            output.append(entry)
            if len(output) > _MAX_LINKS:
                raise ValueError('Слишком много ссылок PDF')
    return output


def _validate_snapshot(snapshot: Any) -> dict[str, Any]:
    if (not isinstance(snapshot, dict) or snapshot.get('version') != _VERSION
            or type(snapshot.get('page_count')) is not int or snapshot['page_count'] < 0
            or not isinstance(snapshot.get('links'), list)
            or len(snapshot['links']) > _MAX_LINKS):
        raise ValueError('Повреждён снимок PDF-ссылок в Vault')
    for item in snapshot['links']:
        if not isinstance(item, dict) or set(item) != {'page', 'from', 'uri'}:
            raise ValueError('Повреждена запись PDF-ссылки')
        if (type(item['page']) is not int or item['page'] < 0
                or item['page'] >= snapshot['page_count']):
            raise ValueError('Повреждён номер страницы PDF-ссылки')
        _rect(item['from'])
        uri = item['uri']
        if (not isinstance(uri, str) or not uri or len(uri.encode('utf-8')) > _MAX_URI
                or any(ord(c) < 32 for c in uri)):
            raise ValueError('Повреждён URI PDF-ссылки')
    return snapshot


def capture_pdf_links(source: str | Path) -> dict[str, Any]:
    """Capture supported URI targets and rectangles for an encrypted Vault."""
    import fitz
    with fitz.open(str(source)) as pdf:
        if not pdf.is_pdf or pdf.needs_pass:
            raise ValueError('Поддерживается только открытый PDF без пароля')
        result = {'version': _VERSION, 'page_count': pdf.page_count,
                  'links': _links(pdf)}
        return _validate_snapshot(result)


def _key(item: dict[str, Any]) -> tuple[Any, ...]:
    # Round-trip tolerance for decimal PDF coordinates after save/reload.
    return (item['page'], *(round(float(v), 2) for v in item['from']), item['uri'])


def scrub_pdf_uri_links(pdf: Any, snapshot: dict[str, Any]) -> None:
    """Physically delete external URI annotations from an in-memory PDF."""
    import fitz
    _validate_snapshot(snapshot)
    if not pdf.is_pdf or pdf.needs_pass or pdf.page_count != snapshot['page_count']:
        raise ValueError('Страницы PDF не совпадают со снимком ссылок')
    original = Counter(_key(item) for item in snapshot['links'])
    current = _links(pdf)  # also rejects unsupported link kinds
    for item in current:
        if original[_key(item)] <= 0:
            raise ValueError('После обработки PDF появилась неизвестная внешняя ссылка')
        original[_key(item)] -= 1
    # Missing links may have been removed by page redaction, which is safe.
    for number in range(pdf.page_count):
        page = pdf[number]
        for link in list(page.get_links()):
            if link.get('kind') == fitz.LINK_URI:
                page.delete_link(link)
    if _links(pdf):
        raise ValueError('Не удалось удалить URI-аннотации PDF')


def verify_no_pdf_uri_links(path: str | Path) -> None:
    import fitz
    with fitz.open(str(path)) as pdf:
        if not pdf.is_pdf or pdf.needs_pass or _links(pdf):
            raise ValueError('Экспортированный PDF содержит внешние URI-ссылки')


def save_redacted_pdf_without_links(pdf: Any, destination: str | Path,
                                    snapshot: dict[str, Any]) -> Path:
    """Atomic final export with both PDF metadata and URI links removed."""
    from .pdf_metadata import save_pdf_without_metadata
    dest = Path(destination)
    if not dest.parent.is_dir():
        raise ValueError('Папка результата PDF недоступна')
    if pdf.name and Path(pdf.name).resolve() == dest.resolve():
        raise ValueError('Нельзя перезаписывать исходный PDF')
    scrub_pdf_uri_links(pdf, snapshot)
    with tempfile.TemporaryDirectory(prefix='.pdf_uri_scrub_', dir=str(dest.parent)) as temp:
        interim = Path(temp) / 'redacted.pdf'
        save_pdf_without_metadata(pdf, interim)
        verify_no_pdf_uri_links(interim)
        os.replace(interim, dest)
    return dest


def restore_pdf_links_only(masked_pdf: str | Path, destination: str | Path,
                           snapshot: dict[str, Any]) -> Path:
    """Restore URI annotations only. Does NOT restore redacted page content."""
    import fitz
    _validate_snapshot(snapshot)
    source = Path(masked_pdf)
    dest = Path(destination)
    if source.resolve() == dest.resolve():
        raise ValueError('Нельзя перезаписывать обезличенный PDF')
    if not dest.parent.is_dir():
        raise ValueError('Папка результата PDF недоступна')
    with fitz.open(str(source)) as pdf:
        if not pdf.is_pdf or pdf.needs_pass or pdf.page_count != snapshot['page_count']:
            raise ValueError('Неверное число страниц при восстановлении PDF-ссылок')
        if _links(pdf):
            raise ValueError('PDF уже содержит внешние ссылки: восстановление заблокировано')
        for item in snapshot['links']:
            page = pdf[item['page']]
            page.insert_link({'kind': fitz.LINK_URI, 'from': fitz.Rect(item['from']),
                              'uri': item['uri']})
        with tempfile.TemporaryDirectory(prefix='.pdf_uri_restore_', dir=str(dest.parent)) as temp:
            interim = Path(temp) / 'restored.pdf'
            pdf.save(str(interim), garbage=4, deflate=True, clean=True)
            restored = capture_pdf_links(interim)
            if (restored['page_count'] != snapshot['page_count']
                    or Counter(_key(i) for i in restored['links'])
                    != Counter(_key(i) for i in snapshot['links'])):
                raise ValueError('Не удалось восстановить адреса PDF-ссылок')
            os.replace(interim, dest)
    return dest

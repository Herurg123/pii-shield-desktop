# -*- coding: utf-8 -*-
"""Conservative handling of PDF EmbeddedFiles name-tree attachments.

Only named document-level EmbeddedFiles are supported. Unsupported FileAttachment,
associated files (/AF), portfolios and RichMedia fail closed. The snapshot lives
only in an encrypted Vault. This does NOT restore redacted PDF page contents.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import os
from pathlib import Path
import tempfile
from typing import Any

_VERSION = 1
_MAX_FILES = 32
_MAX_FILE_BYTES = 2 * 1024 * 1024
_MAX_TOTAL_BYTES = 8 * 1024 * 1024
_MAX_FIELD_CHARS = 4096
_FORBIDDEN_KEYS = {'AF', 'Collection', 'RichMediaContent', 'RichMediaSettings', 'FS'}
_FORBIDDEN_SUBTYPES = {'/FileAttachment', '/RichMedia', '/Screen', '/Movie', '/Sound'}


def _decode_name(value: str) -> str:
    """Work around PyMuPDF 1.26's UTF-8 mojibake in embfile_info strings.

    If the conversion is ambiguous, preserve the reported string instead of
    fabricating original characters. Actual byte reconstruction is exact.
    """
    if not isinstance(value, str) or not value or len(value) > _MAX_FIELD_CHARS:
        raise ValueError('Неподдерживаемое имя PDF-вложения')
    if '\x00' in value or any(ord(c) < 32 for c in value):
        raise ValueError('Управляющие символы в имени PDF-вложения')
    try:
        fixed = value.encode('latin1').decode('utf-8')
    except (UnicodeEncodeError, UnicodeDecodeError):
        fixed = value
    if len(fixed) > _MAX_FIELD_CHARS:
        raise ValueError('Слишком длинное имя PDF-вложения')
    return fixed


def _supported(pdf: Any) -> None:
    if not pdf.is_pdf or pdf.needs_pass:
        raise ValueError('Вложения: необходим обычный PDF без пароля')
    if pdf.embfile_count() > _MAX_FILES:
        raise ValueError('Слишком много вложений: нужен отдельный режим обработки')
    embedded_streams = 0
    for xref in range(1, pdf.xref_length()):
        keys = set(pdf.xref_get_keys(xref))
        if keys & _FORBIDDEN_KEYS:
            raise ValueError('PDF содержит файловые действия или связанные вложения: обработка запрещена')
        subtype = pdf.xref_get_key(xref, 'Subtype')
        if subtype[0] == 'name' and subtype[1] in _FORBIDDEN_SUBTYPES:
            raise ValueError('Неподдерживаемая аннотация PDF, возможны скрытые файлы')
        typ = pdf.xref_get_key(xref, 'Type')
        if typ == ('name', '/Filespec'):
            # Named files built by PyMuPDF have inline Filespec dictionaries.
            # Indirect Filespec objects may be referenced from /AF or elsewhere.
            raise ValueError('Неподдерживаемый внешний Filespec PDF')
        if typ == ('name', '/EmbeddedFile'):
            embedded_streams += 1
    if embedded_streams != pdf.embfile_count():
        raise ValueError('Количество PDF-потоков EmbeddedFile не совпадает с каталогом')


def _capture(pdf: Any) -> dict[str, Any]:
    _supported(pdf)
    items: list[dict[str, str]] = []
    total = 0
    names: set[str] = set()
    for index in range(pdf.embfile_count()):
        info = pdf.embfile_info(index)
        name = _decode_name(info['name'])
        if name in names:
            raise ValueError('Повторяющееся имя вложения PDF')
        names.add(name)
        filename = _decode_name(info.get('filename') or name)
        ufilename = _decode_name(info.get('ufilename') or filename)
        description = info.get('description') or ''
        if (not isinstance(description, str) or len(description) > _MAX_FIELD_CHARS
                or '\x00' in description):
            raise ValueError('Неподдерживаемое описание PDF-вложения')
        data = pdf.embfile_get(index)
        total += len(data)
        if len(data) > _MAX_FILE_BYTES or total > _MAX_TOTAL_BYTES:
            raise ValueError('Вложения слишком велики для безопасного хранения в Vault')
        items.append({'name': name, 'filename': filename, 'ufilename': ufilename,
                      'description': description, 'data_b64': base64.b64encode(data).decode('ascii'),
                      'sha256': hashlib.sha256(data).hexdigest()})
    return {'version': _VERSION, 'items': items}


def capture_pdf_embedded(source: str | Path) -> dict[str, Any]:
    """Capture small, supported document-level attachments for encrypted Vault."""
    import fitz
    with fitz.open(str(source)) as pdf:
        return _capture(pdf)


def _validate_snapshot(snapshot: Any) -> dict[str, Any]:
    if not isinstance(snapshot, dict) or set(snapshot) != {'version', 'items'}:
        raise ValueError('Повреждён снимок вложений PDF')
    if snapshot['version'] != _VERSION or not isinstance(snapshot['items'], list):
        raise ValueError('Неподдерживаемая версия снимка вложений PDF')
    if len(snapshot['items']) > _MAX_FILES:
        raise ValueError('Слишком много вложений в снимке PDF')
    names: set[str] = set()
    total = 0
    for item in snapshot['items']:
        if not isinstance(item, dict) or set(item) != {
                'name','filename','ufilename','description','data_b64','sha256'}:
            raise ValueError('Некорректная запись вложения в Vault')
        for name in ('name', 'filename', 'ufilename'):
            value = item[name]
            if (not isinstance(value, str) or not value or len(value) > _MAX_FIELD_CHARS
                    or '\x00' in value or any(ord(c) < 32 for c in value)):
                raise ValueError('Некорректное имя в снимке PDF-вложений')
        if item['name'] in names:
            raise ValueError('Дублирующееся имя вложения в Vault')
        names.add(item['name'])
        if (not isinstance(item['description'], str)
                or len(item['description']) > _MAX_FIELD_CHARS
                or '\x00' in item['description']):
            raise ValueError('Некорректное описание PDF-вложения')
        encoded = item['data_b64']
        if not isinstance(encoded, str) or len(encoded) > 4 * ((_MAX_FILE_BYTES + 2) // 3):
            raise ValueError('Некорректный размер PDF-вложения')
        try:
            data = base64.b64decode(encoded.encode('ascii'), validate=True)
        except (UnicodeError, ValueError, binascii.Error) as exc:
            raise ValueError('Повреждены байты PDF-вложения') from exc
        total += len(data)
        if (len(data) > _MAX_FILE_BYTES or total > _MAX_TOTAL_BYTES
                or hashlib.sha256(data).hexdigest() != item['sha256']):
            raise ValueError('Ошибка целостности вложения в Vault')
    return snapshot


def _normalized(items: list[dict[str, Any]]) -> list[tuple[str, ...]]:
    return sorted((i['name'], i['filename'], i['ufilename'],
                   i['description'], i['sha256']) for i in items)


def scrub_pdf_embedded(pdf: Any, snapshot: dict[str, Any]) -> None:
    """Remove name-tree EmbeddedFiles, refusing changed or unsupported inputs."""
    _validate_snapshot(snapshot)
    current = _capture(pdf)
    if _normalized(current['items']) != _normalized(snapshot['items']):
        raise ValueError('PDF-вложения изменились после создания Vault')
    for idx in range(pdf.embfile_count() - 1, -1, -1):
        pdf.embfile_del(idx)
    if pdf.embfile_count():
        raise ValueError('Не удалось удалить PDF-вложения')


def verify_no_pdf_embedded(path: str | Path) -> None:
    """Inspect saved PDF, including unused streams after garbage collection."""
    import fitz
    with fitz.open(str(path)) as pdf:
        if pdf.embfile_count() or pdf.embfile_names():
            raise ValueError('Экспортированный PDF всё ещё содержит вложения')
        _supported(pdf)
        # _supported() also ensures no remaining /EmbeddedFile streams.


def save_redacted_pdf_without_attachments(
        pdf: Any, destination: str | Path, links_snapshot: dict[str, Any],
        files_snapshot: dict[str, Any], notes_snapshot: dict[str, Any] | None = None) -> Path:
    """After visible redaction: remove attachments, URI links, Info and XMP.

    Export is atomic; temporary PDF contains no original attachment payload.
    """
    from .pdf_links import save_redacted_pdf_without_links, verify_no_pdf_uri_links
    from .pdf_metadata import _verify_no_metadata
    dest = Path(destination)
    if not dest.parent.is_dir():
        raise ValueError('Папка результата PDF недоступна')
    if pdf.name and Path(pdf.name).resolve() == dest.resolve():
        raise ValueError('Нельзя перезаписать исходный PDF')
    # Check support and snapshot before destructive modification in memory.
    if notes_snapshot is None:
        raise ValueError('Нет снимка PDF-аннотаций: экспорт запрещён')
    _validate_snapshot(files_snapshot)
    if _normalized(_capture(pdf)['items']) != _normalized(files_snapshot['items']):
        raise ValueError('Снимок вложений PDF не совпадает с документом')
    scrub_pdf_embedded(pdf, files_snapshot)
    from .pdf_annotations import scrub_pdf_text_notes
    scrub_pdf_text_notes(pdf, notes_snapshot)
    with tempfile.TemporaryDirectory(prefix='.pdf_no_embedded_', dir=str(dest.parent)) as temp:
        interim = Path(temp) / 'redacted.pdf'
        save_redacted_pdf_without_links(pdf, interim, links_snapshot)
        verify_no_pdf_uri_links(interim)
        verify_no_pdf_embedded(interim)
        _verify_no_metadata(interim)
        from .pdf_annotations import verify_pdf_text_notes_removed
        verify_pdf_text_notes_removed(interim)
        os.replace(interim, dest)
    return dest


def restore_pdf_embedded_only(masked_pdf: str | Path, destination: str | Path,
                              snapshot: dict[str, Any]) -> Path:
    """Restore attachment bytes and filenames only; NOT page text/redactions."""
    import fitz
    _validate_snapshot(snapshot)
    src, dest = Path(masked_pdf), Path(destination)
    if src.resolve() == dest.resolve():
        raise ValueError('Нельзя перезаписать обезличенный PDF')
    if not dest.parent.is_dir():
        raise ValueError('Папка результата PDF недоступна')
    with fitz.open(str(src)) as pdf:
        if _capture(pdf)['items']:
            raise ValueError('PDF уже содержит вложения')
        for item in snapshot['items']:
            pdf.embfile_add(item['name'], base64.b64decode(item['data_b64']),
                            filename=item['filename'], ufilename=item['ufilename'],
                            desc=item['description'])
        with tempfile.TemporaryDirectory(prefix='.pdf_restore_embedded_', dir=str(dest.parent)) as temp:
            interim = Path(temp) / 'restored.pdf'
            pdf.save(str(interim), garbage=4, deflate=True, clean=True)
            with fitz.open(str(interim)) as restored:
                current = _capture(restored)
            if _normalized(current['items']) != _normalized(snapshot['items']):
                raise ValueError('Вложения PDF не удалось точно восстановить')
            os.replace(interim, dest)
    return dest

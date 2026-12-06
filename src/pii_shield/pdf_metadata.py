# -*- coding: utf-8 -*-
"""Conservative PDF Info / XMP removal and metadata-only restoration.

Only standard PDF Info fields + an XMP document metadata stream are supported.
Non-standard PDF Info keys cause fail-closed: silently losing custom metadata
would violate reversible masking. Other PDF structures remain unverified.

This module never contacts external services and never writes plaintext Vaults.
"""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
from typing import Any

_INFO_NAMES = {
    'Title': 'title', 'Author': 'author', 'Subject': 'subject',
    'Keywords': 'keywords', 'Creator': 'creator', 'Producer': 'producer',
    'CreationDate': 'creationDate', 'ModDate': 'modDate', 'Trapped': 'trapped',
}
_MAX_XMP_BYTES = 4 * 1024 * 1024
_MAX_INFO_BYTES = 256 * 1024
_VERSION = 1


def _supported(document: Any) -> None:
    if not document.is_pdf or document.needs_pass:
        raise ValueError('Поддерживается только открытый PDF без пароля')
    info_type, info_val = document.xref_get_key(-1, 'Info')
    if info_type not in ('null', 'xref'):
        raise ValueError('Нестандартный тип словаря PDF Info не поддерживается')
    if info_type == 'xref':
        xref = int(info_val.split()[0])
        unknown = set(document.xref_get_keys(xref)) - set(_INFO_NAMES)
        if unknown:
            raise ValueError('Нестандартные ключи PDF Info: требуется отдельная обработка')
        if len(document.xref_object(xref).encode('utf-8')) > _MAX_INFO_BYTES:
            raise ValueError('Слишком большой словарь PDF Info')


def capture_pdf_metadata(source: str | Path) -> dict[str, Any]:
    """Return a JSON-serializable snapshot for an encrypted Vault only."""
    import fitz
    with fitz.open(str(source)) as pdf:
        _supported(pdf)
        fields = pdf.metadata or {}
        info_type, info_val = pdf.xref_get_key(-1, 'Info')
        keys = (list(pdf.xref_get_keys(int(info_val.split()[0])))
                if info_type == 'xref' else [])
        xml = pdf.get_xml_metadata() if pdf.xref_xml_metadata() else ''
        if len(xml.encode('utf-8')) > _MAX_XMP_BYTES:
            raise ValueError('Слишком большой поток XMP-метаданных')
        return {
            'version': _VERSION,
            'info_keys': keys,
            'info': {pdf_name: str(fields.get(key) or '')
                     for pdf_name, key in _INFO_NAMES.items() if pdf_name in keys},
            'xmp': xml,
        }


def _validate_snapshot(snapshot: Any) -> dict[str, Any]:
    if (not isinstance(snapshot, dict) or snapshot.get('version') != _VERSION
            or not isinstance(snapshot.get('info_keys'), list)
            or not isinstance(snapshot.get('info'), dict)
            or not isinstance(snapshot.get('xmp'), str)):
        raise ValueError('Повреждён снимок метаданных PDF в Vault')
    keys = snapshot['info_keys']
    if (len(keys) != len(set(keys)) or any(not isinstance(k, str) or k not in _INFO_NAMES for k in keys)
            or set(snapshot['info']) != set(keys)
            or any(not isinstance(v, str) for v in snapshot['info'].values())):
        raise ValueError('Некорректный набор полей PDF Info в Vault')
    if len(snapshot['xmp'].encode('utf-8')) > _MAX_XMP_BYTES:
        raise ValueError('Снимок XMP превышает допустимый размер')
    return snapshot


def _verify_no_metadata(path: Path) -> None:
    import fitz
    with fitz.open(str(path)) as pdf:
        info_type, _ = pdf.xref_get_key(-1, 'Info')
        if info_type != 'null' or pdf.xref_xml_metadata() or pdf.get_xml_metadata():
            raise ValueError('PDF всё ещё содержит Info или XMP после очистки')
        if any(str(pdf.metadata.get(k) or '').strip() for k in _INFO_NAMES.values()):
            raise ValueError('В экспортном PDF сохранились поля метаданных')


def save_pdf_without_metadata(pdf: Any, destination: str | Path) -> Path:
    """Remove Info+XMP in memory and atomically save sanitized PDF.

    The given document must already have its visible content redacted.
    A temporary file contains no source Info / XMP, even if interrupted.
    """
    import fitz
    dest = Path(destination)
    if not dest.parent.is_dir():
        raise ValueError('Папка результата PDF недоступна')
    if pdf.name and dest.resolve() == Path(pdf.name).resolve():
        raise ValueError('Нельзя перезаписывать исходный PDF')
    _supported(pdf)
    pdf.set_metadata({})
    if pdf.xref_xml_metadata():
        pdf.del_xml_metadata()
    fd, name = tempfile.mkstemp(prefix='.pdf_scrubbed_', suffix='.pdf', dir=str(dest.parent))
    os.close(fd)
    staging = Path(name)
    try:
        pdf.save(str(staging), garbage=4, deflate=True, clean=True)
        _verify_no_metadata(staging)
        os.replace(staging, dest)
        return dest
    finally:
        staging.unlink(missing_ok=True)


def restore_pdf_metadata_only(masked_pdf: str | Path, destination: str | Path,
                              snapshot: dict[str, Any]) -> Path:
    """Restore PDF Info/XMP only. This DOES NOT restore redacted page content.

    Not wired to unmask_document because its PDF restoration currently writes
    TXT; presenting metadata-only restoration as a full PDF restore is unsafe.
    """
    import fitz
    source, dest = Path(masked_pdf), Path(destination)
    _validate_snapshot(snapshot)
    if source.resolve() == dest.resolve():
        raise ValueError('Нельзя перезаписывать обезличенный PDF')
    if not dest.parent.is_dir():
        raise ValueError('Папка результата PDF недоступна')
    with fitz.open(str(source)) as pdf:
        if not pdf.is_pdf or pdf.needs_pass:
            raise ValueError('Нельзя восстановить метаданные защищённого PDF')
        # Restore explicitly present Info keys only. No source page contents.
        if snapshot['info_keys']:
            pdf.set_metadata({_INFO_NAMES[k]: snapshot['info'][k]
                              for k in snapshot['info_keys']})
        else:
            pdf.set_metadata({})
        if snapshot['xmp']:
            pdf.set_xml_metadata(snapshot['xmp'])
        elif pdf.xref_xml_metadata():
            pdf.del_xml_metadata()
        fd, name = tempfile.mkstemp(prefix='.pdf_restore_meta_', suffix='.pdf', dir=str(dest.parent))
        os.close(fd)
        staging = Path(name)
        try:
            pdf.save(str(staging), garbage=4, deflate=True, clean=True)
            actual = capture_pdf_metadata(staging)
            # PyMuPDF may canonicalize PDF string field encodings; check their
            # decoded values and the XML payload, not PDF object binary bytes.
            if actual['info'] != snapshot['info'] or actual['xmp'] != snapshot['xmp']:
                raise ValueError('Не удалось точно восстановить значения метаданных')
            os.replace(staging, dest)
            return dest
        finally:
            staging.unlink(missing_ok=True)

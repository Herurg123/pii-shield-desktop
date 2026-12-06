# -*- coding: utf-8 -*-
"""Stage 20: conservative reversible quarantine of ordinary PDF Text notes.

Only simple /Text annotations generated in standard PDF structure are supported.
Delete them from exported PDF, retaining content / limited metadata in encrypted
Vault. Restoration is a limited helper; never claims to restore page redactions,
annotation object identity, or binary PDF fidelity.
"""
from __future__ import annotations

import hashlib
import math
import os
from pathlib import Path
import re
import tempfile
from typing import Any

VERSION = 1
MAX_NOTES = 500
MAX_CHARS = 16384
MAX_PAGES = 10000
_ALLOWED_TEXT = {'Type','Subtype','Rect','C','Popup','P','F','Contents','Name','AP','NM',
                 'T','CreationDate','M','Subj'}
_ALLOWED_POPUP = {'Type','Subtype','Parent','Rect','F','Open'}
_STRING_FIELDS = ('content','title','subject','creationDate','modDate')
_HEX_RE = re.compile(r'[0-9a-f]{64}\Z')


def _safe_string(value: Any, field: str) -> str:
    if (not isinstance(value, str) or len(value) > MAX_CHARS
            or '\x00' in value or any(ord(c) < 32 and c not in '\n\r\t' for c in value)):
        raise ValueError('Неподдерживаемое текстовое поле PDF-аннотации: ' + field)
    return value


def _rect(values: Any) -> list[float]:
    try:
        coords = [float(x) for x in values]
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError('Повреждены координаты PDF-аннотации') from exc
    if len(coords) != 4 or any(not math.isfinite(x) for x in coords):
        raise ValueError('Повреждены координаты PDF-аннотации')
    if not (coords[0] < coords[2] and coords[1] < coords[3]):
        raise ValueError('Некорректная область PDF-аннотации')
    return coords


def _read(pdf: Any) -> list[dict[str, Any]]:
    import fitz
    if not pdf.is_pdf or pdf.needs_pass or pdf.page_count < 1 or pdf.page_count > MAX_PAGES:
        raise ValueError('Поддерживается только обычный незашифрованный PDF')
    output: list[dict[str, Any]] = []
    for page_num in range(pdf.page_count):
        page = pdf[page_num]
        entries = page.annot_xrefs()
        note_xrefs = {x for x, _kind, _id in entries
                      if pdf.xref_get_key(x, 'Subtype') == ('name','/Text')}
        for xref, _kind, _id in entries:
            subtype = pdf.xref_get_key(xref, 'Subtype')
            if subtype == ('name','/Popup'):
                if not set(pdf.xref_get_keys(xref)) <= _ALLOWED_POPUP:
                    raise ValueError('Нестандартный Popup PDF: очистка заблокирована')
                parent_type, parent = pdf.xref_get_key(xref, 'Parent')
                if parent_type != 'xref' or not parent.endswith(' 0 R'):
                    raise ValueError('Нестандартная связь Popup PDF')
                if int(parent.split()[0]) not in note_xrefs:
                    # Other popups may contain unknown metadata; forbid them.
                    raise ValueError('Popup связан с неподдерживаемой аннотацией')
                continue
            if subtype in (('name','/Link'),('name','/Widget')):
                # Links and forms have their own separate safety policies.
                continue
            if subtype != ('name','/Text'):
                raise ValueError('Неподдерживаемый тип PDF-аннотации: ' + str(subtype))
            keys = set(pdf.xref_get_keys(xref))
            if (not keys <= _ALLOWED_TEXT or not {'Type','Subtype','Rect','Contents'} <= keys
                    or pdf.xref_get_key(xref,'Type') != ('name','/Annot')
                    or pdf.xref_get_key(xref,'Name') not in [('name','/Note'),('null','null')]):
                raise ValueError('Неизвестное содержимое текстовой PDF-аннотации')
            note = page.load_annot(xref)
            if note is None or note.type[1] != 'Text' or note.info.get('name') != 'Note':
                raise ValueError('Неподдерживаемая текстовая PDF-аннотация')
            inf = note.info
            entry = {'page': page_num, 'rect': _rect(note.rect)}
            for key in _STRING_FIELDS:
                entry[key] = _safe_string(inf.get(key,''),key)
            output.append(entry)
            if len(output) > MAX_NOTES:
                raise ValueError('Слишком много текстовых PDF-аннотаций')
    return output


def _validate(snapshot: Any, *, require_binding: bool = False) -> dict[str, Any]:
    if (not isinstance(snapshot, dict) or set(snapshot) != {'version','page_count','notes','binding'}
            or snapshot.get('version') != VERSION or type(snapshot.get('page_count')) is not int
            or not 1 <= snapshot['page_count'] <= MAX_PAGES or not isinstance(snapshot.get('notes'),list)
            or len(snapshot['notes']) > MAX_NOTES):
        raise ValueError('Повреждён снимок PDF-аннотаций в Vault')
    for note in snapshot['notes']:
        if not isinstance(note,dict) or set(note) != {'page','rect',*_STRING_FIELDS}:
            raise ValueError('Повреждена запись PDF-аннотации в Vault')
        if type(note['page']) is not int or not 0 <= note['page'] < snapshot['page_count']:
            raise ValueError('Повреждён номер страницы PDF-аннотации')
        _rect(note['rect'])
        for field in _STRING_FIELDS:
            _safe_string(note[field],field)
    binding = snapshot['binding']
    if require_binding and (not isinstance(binding,str) or not _HEX_RE.fullmatch(binding)):
        raise ValueError('У снимка PDF-аннотаций нет проверяемой связи с экспортом')
    if binding is not None and (not isinstance(binding,str) or not _HEX_RE.fullmatch(binding)):
        raise ValueError('Неверный идентификатор PDF-экспорта')
    return snapshot


def capture_pdf_text_notes(path: str | Path) -> dict[str, Any]:
    import fitz
    with fitz.open(str(path)) as pdf:
        return _validate({'version':VERSION,'page_count':pdf.page_count,
                          'notes':_read(pdf),'binding':None})


def scrub_pdf_text_notes(pdf: Any, snapshot: dict[str, Any]) -> None:
    _validate(snapshot)
    if pdf.page_count != snapshot['page_count']:
        raise ValueError('Номер страниц PDF изменился после снимка')
    original = snapshot['notes']
    actual = _read(pdf)
    # Redaction may eliminate notes; never tolerate new or changed notes.
    remaining = list(original)
    for item in actual:
        if item not in remaining:
            raise ValueError('Неизвестная PDF-аннотация после редактирования')
        remaining.remove(item)
    for page_num in range(pdf.page_count):
        page = pdf[page_num]
        for annot in list(page.annots() or []):
            if annot.type[1] == 'Text':
                page.delete_annot(annot)
    if _read(pdf):
        raise ValueError('PDF-аннотации не удалось удалить из экспорта')


def verify_pdf_text_notes_removed(path: str | Path) -> None:
    import fitz
    with fitz.open(str(path)) as pdf:
        if _read(pdf):
            raise ValueError('В экспортном PDF остались текстовые аннотации')
        for xref in range(1,pdf.xref_length()):
            if pdf.xref_get_key(xref,'Subtype') == ('name','/Text'):
                raise ValueError('Старый объект текстовой аннотации остался в PDF')


def bind_pdf_text_notes_export(snapshot: dict[str, Any], path: str | Path) -> None:
    _validate(snapshot)
    verify_pdf_text_notes_removed(path)
    if snapshot['binding'] is not None:
        raise ValueError('PDF-аннотации уже привязаны к файлу')
    snapshot['binding'] = hashlib.sha256(Path(path).read_bytes()).hexdigest()


def restore_pdf_text_notes_only(masked_pdf: str | Path, destination: str | Path,
                                snapshot: dict[str, Any]) -> Path:
    """Restore note content and supported fields, not PDF page text or binary identity."""
    import fitz
    _validate(snapshot, require_binding=True)
    src, dest = Path(masked_pdf), Path(destination)
    if src.resolve() == dest.resolve() or not dest.parent.is_dir():
        raise ValueError('Нельзя перезаписывать маскированный PDF или недоступна папка')
    if hashlib.sha256(src.read_bytes()).hexdigest() != snapshot['binding']:
        raise ValueError('PDF не совпадает со снимком аннотаций в Vault')
    with fitz.open(str(src)) as pdf:
        if pdf.page_count != snapshot['page_count'] or _read(pdf):
            raise ValueError('Невозможно восстановить аннотации в изменённый PDF')
        for item in snapshot['notes']:
            rect = item['rect']
            annot = pdf[item['page']].add_text_annot((rect[0]-1, rect[1]-1),item['content'])
            annot.set_info({k:item[k] for k in ('content','title','subject','creationDate','modDate')})
            annot.update()
        with tempfile.TemporaryDirectory(prefix='.pdf_notes_restore_',dir=str(dest.parent)) as temp:
            staged = Path(temp)/'restored.pdf'
            pdf.save(str(staged), garbage=4, deflate=True, clean=True)
            with fitz.open(str(staged)) as checked:
                rows = _read(checked)
            if len(rows) != len(snapshot['notes']):
                raise ValueError('Неполное восстановление PDF-аннотаций')
            for old,new in zip(snapshot['notes'],rows):
                if old['page'] != new['page'] or any(old[k] != new[k] for k in _STRING_FIELDS):
                    raise ValueError('Несовпадение содержимого восстановленной PDF-аннотации')
            os.replace(staged,dest)
    return dest

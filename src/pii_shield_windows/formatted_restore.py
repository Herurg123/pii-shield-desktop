"""Локальное восстановление ответа в его исходном формате (первый этап MVP).

Внешний обезличенный экспорт этим модулем не разрешается. Оригинальный
файл ответа не изменяется. Результат выпускается только после повторного
чтения и проверки всех текстовых единиц, с сохранением базовой структуры.
"""
from __future__ import annotations

import csv
import io
import os
import tempfile
from collections import Counter
from pathlib import Path

from pii_shield import Vault
from pii_shield.documents import open_document, DocxAdapter, CsvAdapter

from .engine import (EngineIssue, fingerprint, read_document_bytes,
                     parse_document_snapshot, open_office_snapshot)
from .manual_review import effective_analysis
from .restoration_draft import checked_restored_text
from .token_restore import restore_exact, WARNING_MARKER, NO_TOKENS_WARNING

FORMATS = frozenset({".docx", ".xlsx", ".csv", ".md", ".txt"})
RESTORE_FORMATS = FORMATS | {".pdf"}


def _restored_units(units, vault, *, warnings=False, no_tokens=False, edits=None, allow_unresolved=False):
    result, total = [], Counter()
    for unit in units:
        plan=[] if edits is not None else None
        value, counts, unknown, altered = restore_exact(unit, vault, warnings=warnings, edits=plan)
        if edits is not None:
            edits.append(plan)
        if (unknown or altered) and not (warnings or allow_unresolved):
            raise EngineIssue("В одной из текстовых единиц есть неизвестный или изменённый тег.")
        result.append(value)
        total.update(counts)
    if no_tokens and result:
        result[0] = NO_TOKENS_WARNING + result[0]
        if edits is not None:
            edits[0].insert(0,(0,0,NO_TOKENS_WARNING))
    return result, total


def _csv_rows(text, delimiter):
    return list(csv.reader(io.StringIO(text, newline=""), delimiter=delimiter, strict=True))


def _write_and_check(source_path, raw, output, answer, vault, report, *, content_only=False):
    warnings = bool(report.get("partial_result"))
    no_tokens = report["restored"].startswith(NO_TOKENS_WARNING)
    def restored_units(units, *, edits=None):
        expected, counts = _restored_units(
            units, vault, warnings=warnings, no_tokens=no_tokens,
            edits=None if content_only else edits)
        if sum(x.count(WARNING_MARKER) for x in expected) != report["restored"].count(WARNING_MARKER):
            raise EngineIssue("Предупреждения не совпали с отчётом. Сохраните локальный TXT.")
        if content_only:
            body, clean_counts = _restored_units(
                units, vault, allow_unresolved=warnings, edits=edits)
            if clean_counts != counts:
                raise EngineIssue("Не совпало число подстановок без служебных пометок.")
            return body, clean_counts
        return expected, counts
    fmt = answer["format"]
    if fmt in {".md", ".txt"}:
        expected, counts = restored_units([answer["text"]])
        encoding = "utf-8-sig" if raw.startswith(b"\xef\xbb\xbf") else "utf-8"
        output.write_bytes(expected[0].encode(encoding))
        if output.read_bytes().decode(encoding) != expected[0]:
            raise EngineIssue("Не удалось подтвердить сохранение текста.")
        return counts

    if fmt == ".csv":
        delimiter = CsvAdapter._sniff(answer["text"])
        rows = _csv_rows(answer["text"], delimiter)
        shape = [len(row) for row in rows]
        old = [cell for row in rows for cell in row]
        expected, counts = restored_units(old)
        # Не создавать формулы Excel из восстановленных строк.
        # Телефон с + допустим как данные CSV, но формулы с = и @ — нет.
        for before, after in zip(old, expected):
            if before != after and after.lstrip().startswith(("=", "@")):
                raise EngineIssue("Восстановление создаёт потенциальную формулу CSV.")
        iterator = iter(expected)
        with output.open("w", encoding="utf-8-sig", newline="") as stream:
            csv.writer(stream, delimiter=delimiter).writerows(
                [[next(iterator) for _ in range(n)] for n in shape]
            )
        reread = _csv_rows(output.read_bytes().decode("utf-8-sig"), delimiter)
        if [len(row) for row in reread] != shape or [c for row in reread for c in row] != expected:
            raise EngineIssue("После записи CSV изменилась структура ячеек.")
        return counts

    if fmt == ".pdf":
        from .pdf_text import write_local_pdf
        expected, counts = restored_units(answer["units"])
        write_local_pdf(expected, output)
        return counts

    doc = open_office_snapshot(source_path, raw)
    units = doc.read_units()
    if units != answer.get("units"):
        raise EngineIssue("Структура файла ответа изменилась.")
    plans=[] if isinstance(doc,DocxAdapter) else None
    expected, counts = restored_units(units,edits=plans)
    if len(expected) != len(units):
        raise EngineIssue("Не совпало число текстовых единиц.")
    if fmt == ".xlsx":
        # Адаптер сохраняет исходные типы неизменённых ячеек. Не позволяем
        # превращать строки в формулы/ошибки или редактировать формулы.
        for cell, before, after in zip(doc._cells, units, expected):
            if before != after and (cell.data_type == "f" or after.startswith("=")):
                raise EngineIssue("Тег в формуле Excel или новая формула: требуется ручная обработка.")
        original_shape = [(c.parent.title, c.coordinate, c.data_type) for c in doc._cells]
    if isinstance(doc, DocxAdapter):
        if report.get("partial_result") is not None and vault.meta.get("tag_scope_v1"):
            from .docx_format import write_docx_units
            written = write_docx_units(doc, expected, output, scrub_properties=False,edits=plans)
        else:
            written = doc.write_units(expected, output, scrub_properties=False)
    else:
        written = doc.write_units(expected, output)
    if Path(written).resolve() != output.resolve():
        raise EngineIssue("Адаптер вернул неожиданный выходной файл.")
    reread = open_office_snapshot(output, read_document_bytes(output))
    if reread.read_units() != expected:
        raise EngineIssue("После записи документа часть текста потеряна или изменилась.")
    if fmt == ".xlsx":
        shape = [(c.parent.title, c.coordinate, c.data_type) for c in reread._cells]
        if original_shape != shape:
            raise EngineIssue("После записи XLSX изменились адреса или типы ячеек.")
    return counts


def save_formatted_restoration(project, engine, target, store_root, *, content_only=False):
    """Выдать новый файл в формате ответа, не подменяя исходный файл/Vault.

    Требуется сохранённый результат предыдущей проверки. Неизвестный тег,
    несоответствие счётчиков, повреждение структуры или ошибка записи
    блокируют выпуск. Для старых Vault допустим только локальный тест.
    """
    checked_restored_text(project, engine, content_only=content_only)
    answer = project["answer"]
    fmt = answer.get("format")
    target = Path(target)
    if fmt not in RESTORE_FORMATS or target.suffix.lower() != fmt:
        raise EngineIssue("Выберите формат исходного файла ответа (DOCX, XLSX, CSV, MD, TXT, PDF).")
    if not target.parent.is_dir():
        raise EngineIssue("Каталог назначения не существует.")
    resolved = target.resolve()
    if resolved.is_relative_to(Path(store_root).resolve()):
        raise EngineIssue("Нельзя записывать документ внутрь локального хранилища.")
    for record in (project["source"], answer):
        if record.get("path") and resolved == Path(record["path"]).resolve():
            raise EngineIssue("Нельзя перезаписывать оригинал или файл ответа.")
    if target.exists():
        raise EngineIssue("Выходной файл уже существует. Выберите новое имя.")
    analysis, _ = effective_analysis(project)
    vault = Vault.from_dict(analysis["vault"])
    report = engine.restore(project["id"], analysis, answer["text"])
    with tempfile.TemporaryDirectory(prefix=".pii-restore-", dir=target.parent) as folder:
        root = Path(folder)
        source_path = Path(answer["path"])
        raw = read_document_bytes(source_path)
        if fingerprint(raw) != answer["sha256"]:
            raise EngineIssue("Ответ изменился после проверки.")
        fresh = parse_document_snapshot(source_path, raw, answer=True)
        for key in ("text", "units", "contexts", "sha256"):
            if fresh.get(key) != answer.get(key):
                raise EngineIssue("Ответ не соответствует сохранённой проверке.")
        output = root / ("result" + fmt)
        counts = _write_and_check(source_path, raw, output, fresh, vault, report,
                                  content_only=content_only)
        if dict(counts) != report["token_counts"]:
            raise EngineIssue("Число подстановок в файле не совпадает с отчётом.")
        if fingerprint(read_document_bytes(source_path)) != answer["sha256"]:
            raise EngineIssue("Ответ изменился до публикации результата.")
        if os.name == "nt":
            os.rename(output, target)
        else:
            os.link(output, target)
    return target

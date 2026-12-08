"""Базовый локальный аудит контейнера. Не сертификат безопасности.

В отчёте только категории и статические причины, без значений из метаданных,
адресов ссылок, имён листов и другого конфиденциального содержимого.
"""
from __future__ import annotations

import csv
import hashlib
import io
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from zipfile import ZipFile

from pii_shield.security_audit import _docx as _audit_docx, _finding, MAX_XML_BYTES, MAX_XML_TOTAL
from .token_restore import WARNING_MARKER

AUDIT_VERSION = 1
MAX_MEMBERS = 4096
MAX_ZIP_TOTAL = 128 * 1024 * 1024


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _report(fmt, digest, issues):
    return {
        "version": AUDIT_VERSION, "format": fmt, "source_sha256": digest,
        "status": "FAILED" if "audit:failed" in issues else
                  "REVIEW" if issues else "LIMITED",
        "findings": [{"kind": k, "message": WARNING_MARKER + v}
                     for k, v in sorted(issues.items())],
        "full_audit_complete": False,
    }


def _failed(fmt, digest):
    return _report(fmt, digest, {"audit:failed": "Не удалось выполнить базовую проверку документа."})


def preflight_office(data):
    """Проверяем размеры до передачи ZIP в Word/Excel-адаптеры."""
    with ZipFile(io.BytesIO(data)) as archive:
        members = archive.infolist()
        names = [x.filename.replace("\\", "/").casefold() for x in members]
        if (len(members) > MAX_MEMBERS or len(set(names)) != len(names)
                or sum(x.file_size for x in members) > MAX_ZIP_TOTAL):
            raise ValueError("Office archive exceeds supported limits")
        xml = [x for x in members if x.filename.lower().endswith((".xml", ".rels"))]
        if (sum(x.file_size for x in xml) > MAX_XML_TOTAL
                or any(x.file_size > MAX_XML_BYTES for x in xml)):
            raise ValueError("Office XML exceeds supported limits")
        if any(x.flag_bits & 1 for x in members):
            raise ValueError("Encrypted Office archive member")


def _office_additional(data, fmt, issues):
    def mark(kind, reason):
        issues.setdefault("audit:" + kind, reason)

    preflight_office(data)
    with ZipFile(io.BytesIO(data)) as archive:
        for info in archive.infolist():
            name = info.filename.replace("\\", "/").lower()
            if fmt == ".xlsx":
                if name.startswith(("xl/externallinks/", "xl/querytables/", "xl/connections")):
                    mark("xlsx-external", "В XLSX есть внешние связи или подключения.")
                if name.startswith(("xl/comments", "xl/threadedcomments", "xl/persons/")):
                    mark("xlsx-comments", "В XLSX есть комментарии или сведения об авторах.")
                if name.startswith(("xl/drawings/", "xl/media/", "xl/embeddings/", "xl/charts/",
                                    "xl/activex/", "xl/pivot", "customxml/")) or "vbaproject" in name:
                    mark("xlsx-objects", "В XLSX есть встроенные или непроверенные объекты.")
                if name == "docprops/custom.xml":
                    mark("xlsx-custom-properties", "В XLSX есть пользовательские свойства.")
            if not name.endswith((".xml", ".rels")):
                continue
            raw = archive.read(info)
            # XML DTD/entity declarations не нужны в обычном OOXML.
            if re.search(br"<!\s*(?:DOCTYPE|ENTITY)\b", raw, re.I):
                raise ValueError("Unsupported XML declaration")
            root = ET.fromstring(raw)
            for elt in root.iter():
                local = _local(elt.tag)
                if name.endswith(".rels") and local == "Relationship" and elt.get("TargetMode", "").lower() == "external":
                    mark("office-external", "В контейнере есть внешние ссылки.")
                if fmt != ".xlsx":
                    continue
                if name.startswith("docprops/") and local in {
                    "creator", "lastModifiedBy", "title", "subject", "description",
                    "keywords", "category", "identifier", "contentStatus", "Company",
                    "Manager", "created", "modified", "lastPrinted",
                } and (elt.text or "").strip():
                    mark("xlsx-metadata", "В XLSX есть непроверенные метаданные.")
                if name == "xl/workbook.xml":
                    if local == "sheet":
                        if elt.get("state", "visible") != "visible":
                            mark("xlsx-hidden-sheet", "В XLSX есть скрытые или veryHidden листы.")
                        # Названия листов не входят в mask_units.
                        mark("xlsx-sheet-names", "Названия листов XLSX требуют отдельной проверки.")
                    if local == "definedName":
                        mark("xlsx-defined-names", "В XLSX есть именованные диапазоны или формулы.")
                if name.startswith("xl/worksheets/"):
                    if local in {"row", "col"} and elt.get("hidden", "").lower() in {"1", "true"}:
                        mark("xlsx-hidden-cells", "В XLSX есть скрытые строки или столбцы.")
                    if local == "f":
                        mark("xlsx-formulas", "В XLSX есть формулы.")
                    if local == "hyperlink":
                        mark("xlsx-links", "В XLSX есть гиперссылки.")
                    if local in {"headerFooter", "dataValidation", "conditionalFormatting"}:
                        # Пустые стандартные колонтитулы openpyxl не считаем находкой.
                        if local != "headerFooter" or any((x.text or "").strip() for x in elt.iter()):
                            mark("xlsx-other-content", "В XLSX есть колонтитулы или дополнительные правила.")
    if fmt == ".xlsx":
        mark("deep-audit-required", "Полная проверка контейнера XLSX ещё не реализована.")


def audit_text(text, fmt, digest):
    issues = {}
    try:
        if fmt in {".md", ".paste"}:
            # Намеренно консервативная диагностика, не Markdown-парсер.
            # Не извлекаем и не сохраняем адреса ссылок в отчёте.
            if re.search(r"\]\s*\(|\]\s*\[|^\s{0,3}\[[^\]\n]+\]:", text, re.M):
                issues["audit:markdown-links"] = "В Markdown есть ссылки, изображения или определения ссылок."
            if re.search(r"<!--|<\s*/?\s*[A-Za-z][^>\n]*>|<\s*[A-Za-z][^>\n]*://", text):
                issues["audit:markdown-html"] = "В Markdown есть HTML, скрытые комментарии или угловые ссылки."
        if fmt == ".csv":
            from pii_shield.documents import CsvAdapter
            rows = csv.reader(io.StringIO(text, newline=""), delimiter=CsvAdapter._sniff(text), strict=True)
            if any(cell.lstrip().startswith(("=", "+", "-", "@"))
                   for row in rows for cell in row):
                issues["audit:csv-formulas"] = "В CSV есть значения, которые Excel может принять за формулы."
        if fmt not in {".txt", ".md", ".csv", ".paste"}:
            return _failed(fmt, digest)
        return _report(fmt, digest, issues)
    except Exception:
        return _failed(fmt, digest)


def audit_file(path, data):
    """Аудит того же снимка, без открытия изменяемого исходного пути."""
    fmt = Path(path).suffix.lower()
    if fmt == ".docx":
        return _audit_docx(io.BytesIO(data)) + [_finding("deep-audit-required", "Полная проверка DOCX ещё не реализована")]
    if fmt != ".pdf":
        raise ValueError("Unsupported audit format")
    import fitz
    issues = {}
    def mark(kind, message):
        issues.setdefault(kind, message)
    with fitz.open(stream=data, filetype="pdf") as document:
        metadata = document.metadata or {}
        if any(str(metadata.get(k) or "").strip() for k in
               ("title", "author", "subject", "keywords", "creator", "modDate", "creationDate")):
            mark("pdf-metadata", "В PDF есть непроверенные метаданные")
        if document.embfile_count():
            mark("pdf-attachments", "В PDF есть вложенные файлы")
        if document.xref_xml_metadata():
            mark("pdf-xmp", "В PDF присутствуют XMP-метаданные")
        if len(document) == 0:
            mark("pdf-empty", "В PDF отсутствуют доступные для проверки страницы")
        for page in document:
            if not page.get_text("text").strip():
                mark("pdf-nontext-page", "В PDF есть страница без доступного текстового слоя")
            if page.get_images(full=True):
                mark("pdf-images", "В PDF есть изображения, не проверенные OCR")
            if page.get_links():
                mark("pdf-links", "В PDF есть аннотации ссылок")
            if any(True for _ in page.annots() or ()):
                mark("pdf-annotations", "В PDF есть непроверенные аннотации")
            if any(True for _ in page.widgets() or ()):
                mark("pdf-forms", "В PDF есть непроверенные поля форм")
            if page.get_drawings():
                mark("pdf-vectors", "В PDF есть непроверенные векторные элементы")
    return [_finding(k, v) for k, v in sorted(issues.items())] + [
        _finding("deep-audit-required", "Полная проверка PDF ещё не реализована")]


def audit_document(path, data, text):
    """Аудит того же содержимого, которое было загружено в GUI."""
    path = Path(path)
    fmt = path.suffix.lower()
    digest = _digest(data)
    if fmt in {".txt", ".md", ".csv"}:
        return audit_text(text, fmt, digest)
    issues = {}
    try:
        if fmt in {".docx", ".xlsx"}:
            _office_additional(data, fmt, issues)
        if fmt in {".docx", ".pdf"}:
            for item in audit_file(path, data):
                issues[item.kind] = item.value
        if fmt == ".pdf":
            import fitz
            with fitz.open(stream=data, filetype="pdf") as doc:
                if doc.get_toc():
                    issues["audit:pdf-bookmarks"] = "В PDF есть закладки с непроверенным содержимым."
                if doc.get_ocgs():
                    issues["audit:pdf-layers"] = "В PDF есть необязательные слои."
        if fmt not in {".docx", ".xlsx", ".pdf"}:
            return _failed(fmt, digest)
        return _report(fmt, digest, issues)
    except Exception:
        return _failed(fmt, digest)


def audit_messages(record):
    """Старые проекты без отчёта не считаются проверенными."""
    if not record:
        return []
    report = record.get("document_audit")
    if (not isinstance(report, dict) or report.get("version") != AUDIT_VERSION
            or report.get("format") != record.get("format")
            or report.get("source_sha256") != record.get("sha256")
            or report.get("status") not in {"LIMITED", "REVIEW", "FAILED"}
            or report.get("full_audit_complete") is not False):
        return [WARNING_MARKER + "Базовая проверка документа отсутствует или устарела. Повторно загрузите файл."]
    findings = report.get("findings")
    if not isinstance(findings, list) or any(
        not isinstance(x, dict) or not isinstance(x.get("message"), str)
        or not x["message"].startswith(WARNING_MARKER) for x in findings
    ) or (report["status"] in {"REVIEW", "FAILED"} and not findings):
        return [WARNING_MARKER + "Отчёт проверки документа повреждён."]
    return [x["message"] for x in findings]


def attach_paste_audit(record):
    if record.get("format") != ".paste":
        return record
    result = dict(record)
    text = result["text"]
    digest = _digest(text.encode("utf-8"))
    result["document_audit"] = (audit_text(text, ".paste", digest)
                                if digest == result.get("sha256") else _failed(".paste", digest))
    if result.get("clipboard_text_only") is True:
        report = result["document_audit"]
        report["findings"].append({"kind": "audit:clipboard-text-only", "message": WARNING_MARKER +
            "Вставлен только текст: объединения ячеек и оформление таблицы не перенесены."})
        if report["status"] == "LIMITED":
            report["status"] = "REVIEW"
    return result

# -*- coding: utf-8 -*-
"""Conservative, local audit of document components not covered by text masking.

This is a safety gate, NOT a metadata sanitizer or a proof of document safety.
Every finding is a non-sensitive category, never an extracted original value.
"""
from __future__ import annotations

from pathlib import Path
from zipfile import ZipFile
import xml.etree.ElementTree as ET

from .masker import Finding


# Do not inspect unbounded ZIP members. A failure to inspect blocks approval.
MAX_XML_BYTES = 8 * 1024 * 1024
MAX_XML_TOTAL = 80 * 1024 * 1024


def _finding(kind: str, description: str) -> Finding:
    return Finding(f"audit:{kind}", description, 0)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _docx(path: Path) -> list[Finding]:
    issues: dict[str, str] = {}

    def mark(kind: str, reason: str) -> None:
        issues.setdefault(kind, reason)

    with ZipFile(path) as archive:
        members = archive.infolist()
        total = 0
        for info in members:
            name = info.filename.replace("\\", "/").lower()
            if name.startswith(("word/embeddings/", "word/media/", "word/activex/",
                                "word/charts/", "customxml/", "word/customxml/")):
                mark("docx-object", "В DOCX есть встроенные или непроверенные объекты")
            if name.startswith(("word/comments", "word/footnotes", "word/endnotes",
                                "word/people", "word/glossary/", "word/diagrams/")):
                mark("docx-other-parts", "В DOCX есть непроверенные дополнительные разделы")
            if name == "docprops/custom.xml":
                mark("docx-custom-properties", "В DOCX есть пользовательские свойства")
            if name.endswith((".xml", ".rels")):
                total += info.file_size
                if info.file_size > MAX_XML_BYTES or total > MAX_XML_TOTAL:
                    mark("docx-large-xml", "Слишком большой компонент DOCX для проверки")
                    continue
                root = ET.fromstring(archive.read(info))
                if name == "docprops/core.xml":
                    for elt in root.iter():
                        if _local(elt.tag) in {"creator", "lastModifiedBy", "title", "subject",
                                               "description", "keywords", "category", "identifier",
                                               "contentStatus", "created", "modified", "lastPrinted"} and (elt.text or "").strip():
                            mark("docx-metadata", "В DOCX есть непроверенные метаданные")
                            break
                if name == "docprops/app.xml":
                    for elt in root.iter():
                        if _local(elt.tag) in {"Company", "Manager", "HyperlinkBase"} and (elt.text or "").strip():
                            mark("docx-metadata", "В DOCX есть непроверенные метаданные")
                if name.endswith(".rels"):
                    for rel in root.iter():
                        if _local(rel.tag) == "Relationship" and rel.attrib.get("TargetMode", "").lower() == "external":
                            mark("docx-external-rel", "В DOCX есть внешние ссылки")
                            break
                if name.startswith("word/"):
                    special_tags = {"del", "delText", "ins", "instrText", "fldSimple", "altChunk",
                                    "hyperlink", "vanish", "webHidden", "object", "pict", "drawing"}
                    for elt in root.iter():
                        local = _local(elt.tag)
                        if local in special_tags:
                            mark("docx-unreviewed-markup", "В DOCX есть скрытая разметка или содержимое для проверки")
                            break
    return [_finding(kind, value) for kind, value in sorted(issues.items())]


def _pdf(path: Path) -> list[Finding]:
    import fitz

    issues: dict[str, str] = {}

    def mark(kind: str, reason: str) -> None:
        issues.setdefault(kind, reason)

    with fitz.open(str(path)) as document:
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
            if page.annots() is not None and any(True for _ in page.annots()):
                mark("pdf-annotations", "В PDF есть непроверенные аннотации")
            if page.widgets() is not None and any(True for _ in page.widgets()):
                mark("pdf-forms", "В PDF есть непроверенные поля форм")
            if page.get_drawings():
                mark("pdf-vectors", "В PDF есть непроверенные векторные элементы")
    return [_finding(kind, value) for kind, value in sorted(issues.items())]


def audit_file(path: str | Path) -> list[Finding]:
    """Return conservative review findings. Never report clean after audit errors."""
    source = Path(path)
    try:
        if source.suffix.lower() == ".docx":
            return _docx(source) + [_finding("deep-audit-required", "Полная проверка DOCX ещё не реализована")]
        if source.suffix.lower() == ".pdf":
            return _pdf(source) + [_finding("deep-audit-required", "Полная проверка PDF ещё не реализована")]
        if source.suffix.lower() == ".txt":
            return []
        return [_finding("not-yet-audited", "Для этого формата нет полной проверки скрытого содержимого")]
    except Exception:
        return [_finding("failed", "Не удалось полностью проверить скрытое содержимое документа")]

"""НОВАЯ тестовая текстовая копия DOCX/PDF, без исходного контейнера.

Не используется ни один байт DOCX/PDF источника при создании документа,
кроме уже извлечённого и обезличенного текста. Форматирование, таблицы,
картинки и ссылки не переносятся. Результат НЕПРОВЕРЕННЫЙ, не для внешних ИИ.
"""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

from .engine import EngineIssue
from .review import DRAFT_WARNING

MAX_DRAFT_CHARS = 350_000
MAX_LINES = 10_000


def _normalized_lines(masked: str) -> list[str]:
    if not isinstance(masked, str) or not masked or len(masked) > MAX_DRAFT_CHARS:
        raise EngineIssue("Некорректный размер текста для тестового DOCX/PDF.")
    lines = masked.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if len(lines) > MAX_LINES:
        raise EngineIssue("Слишком много строк: документ не сформирован.")
    return lines


def _docx_text_draft(masked: str, temporary: Path) -> None:
    from docx import Document
    doc = Document()  # НОВЫЙ файл, ни одного исходного XML/attachment.
    properties = doc.core_properties
    for key in ("author", "last_modified_by", "title", "subject",
                "keywords", "comments", "category", "identifier"):
        setattr(properties, key, "")
    doc.add_heading("НЕПРОВЕРЕННЫЙ ЧЕРНОВИК", 0)
    doc.add_paragraph(
        "Только для локальной проверки. Возможны остаточные идентифицирующие "
        "данные. Не отправлять во внешние нейросети. Структура и оформление "
        "исходного документа здесь не сохранены."
    )
    for line in _normalized_lines(masked):
        doc.add_paragraph(line)
    doc.save(str(temporary))
    # Повторное открытие нового DOCX: проверяем, что архив не повреждён,
    # контрольный заголовок присутствует и исходные строки не потеряны.
    checked = Document(str(temporary))
    actual = [p.text for p in checked.paragraphs[2:]]
    if actual != _normalized_lines(masked):
        raise EngineIssue("DOCX не прошёл проверку сохранения текста.")


def _pdf_wrapped_lines(masked: str, font, width: float, fontsize: float):
    """Только вывод. Разбиение строки не подменяет исходные значения Vault."""
    max_chars = 5000  # ограничение длины одной строки для Qt/PDF
    for line in _normalized_lines(masked):
        line = line.replace("\t", "    ")
        if not line:
            yield ""
            continue
        current = ""
        for chunk_start in range(0, len(line), max_chars):
            chunk = line[chunk_start:chunk_start + max_chars]
            for char in chunk:
                proposed = current + char
                if current and font.text_length(proposed, fontsize=fontsize) > width:
                    yield current
                    current = char
                else:
                    current = proposed
        yield current


def _pdf_text_draft(masked: str, temporary: Path) -> None:
    import fitz

    doc = fitz.open()  # НОВЫЙ PDF: старые слои, аннотации, вложения не копируются.
    try:
        font = fitz.Font(fontname="cjk")  # Встроенный универсальный шрифт с кириллицей.
        width, height = 595, 842  # A4 приблизительно, пункты PDF
        left, right, top, bottom = 44, 44, 42, 46
        fontsize, line_height = 10.2, 14.0
        lines = [
            "НЕПРОВЕРЕННЫЙ ЧЕРНОВИК — ТОЛЬКО ЛОКАЛЬНЫЙ ТЕСТ",
            "НЕ ПЕРЕДАВАТЬ ВО ВНЕШНИЕ НЕЙРОСЕТИ",
            "Оформление и таблицы исходного файла НЕ сохранены.",
            "",
            *_pdf_wrapped_lines(masked, font, width - left - right, fontsize)
        ]
        page = None
        writer = None
        y = top
        for line in lines:
            if page is None or y + line_height > height - bottom:
                if writer is not None:
                    writer.write_text(page)
                page = doc.new_page(width=width, height=height)
                writer = fitz.TextWriter(page.rect)
                y = top + fontsize
            if line:
                writer.append((left, y), line, font=font, fontsize=fontsize)
            y += line_height
        if writer is not None:
            writer.write_text(page)
        doc.set_metadata({})
        doc.save(str(temporary), garbage=4, deflate=True)
    finally:
        doc.close()

    # PDF-текст может автоматически переноситься. Проверяем хотя бы
    # присутствие маркера и каждого выделенного псевдонима; отсутствие
    # текстового слоя, например при сбое шрифта, запрещает выдачу.
    with fitz.open(str(temporary)) as check:
        extracted = "\n".join(page.get_text() for page in check)
        if "НЕПРОВЕРЕННЫЙ" not in extracted or not check.page_count:
            raise EngineIssue("Не удалось проверить текстовый слой PDF.")
        from pii_shield.tags import TAG_RE
        compact = "".join(extracted.split())
        for tag in set(m.group(0) for m in TAG_RE.finditer(masked)):
            if tag not in compact:
                raise EngineIssue("PDF потерял псевдоним при создании, выпуск запрещён.")


def create_unverified_document(masked: str, target: Path, *, source_path: str,
                               store_root: Path) -> Path:
    """Создать только DOCX/PDF c предупреждением, атомарно, без перезаписи.

    Вызывающий обязан ПЕРЕД каждым вызовом проверить источник, Vault и
    явно получить согласие на риск. Эта функция не присваивает статус SAFE.
    """
    target = Path(target)
    if target.suffix.lower() not in {".docx", ".pdf"}:
        raise EngineIssue("Для тестовых документов доступны только DOCX и PDF.")
    if not target.parent.is_dir():
        raise EngineIssue("Каталог назначения не существует.")
    resolved = target.resolve()
    if (source_path and resolved == Path(source_path).resolve()) or (
        resolved.is_relative_to(Path(store_root).resolve())
    ):
        raise EngineIssue("Запрещено перезаписывать исходник или файлы хранилища.")
    if target.exists():
        raise EngineIssue(
            "Такой файл уже существует. Выберите новое имя, чтобы не перезаписать документ."
        )
    name = None
    descriptor, temp = tempfile.mkstemp(
        prefix=".pii-unverified-", suffix=target.suffix, dir=target.parent
    )
    os.close(descriptor)
    name = Path(temp)
    try:
        if target.suffix.lower() == ".docx":
            _docx_text_draft(masked, name)
        else:
            _pdf_text_draft(masked, name)
        # На Windows os.rename() атомарен на том же томе и отказывает,
        # если целевой файл уже существует. В отличие от os.link он
        # подходит и для USB-носителей / сетевых каталогов без hard links.
        # На POSIX используем link() с режимом exclusive create.
        if os.name == "nt":
            os.rename(str(name), str(target))
        else:
            os.link(str(name), str(target))
        return target
    finally:
        if name is not None and name.exists():
            name.unlink()

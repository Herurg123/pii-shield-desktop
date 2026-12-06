"""Ограниченный PDF MVP: текстовые страницы, новый локальный PDF без исходного контейнера."""
from __future__ import annotations

import os
from pathlib import Path

from .engine import EngineIssue

MAX_PAGES = 500


def read_pdf_units(data: bytes, *, max_chars: int = 350_000) -> list[str]:
    """Снимок входных байтов; не считаем скан или неполный текст обработанным."""
    import fitz

    try:
        with fitz.open(stream=data, filetype="pdf") as doc:
            if not doc.is_pdf or doc.needs_pass or doc.is_encrypted or doc.is_repaired:
                raise EngineIssue("PDF повреждён или защищён паролем.")
            if not 0 < doc.page_count <= MAX_PAGES:
                raise EngineIssue("PDF пуст или превышает ограничение 500 страниц.")
            units = []
            size = 0
            for number, page in enumerate(doc, 1):
                if page.get_image_info():
                    raise EngineIssue(
                        f"PDF: страница {number} содержит изображения. OCR и смешанные PDF пока не поддерживаются."
                    )
                unit = page.get_text("text")
                if not unit.strip():
                    raise EngineIssue(f"PDF: на странице {number} отсутствует читаемый текстовый слой.")
                if "\ufffd" in unit or any(ord(c) < 32 and c not in "\r\n\t" for c in unit):
                    raise EngineIssue(f"PDF: повреждённый текстовый слой на странице {number}.")
                size += len(unit) + bool(units)
                if size > max_chars:
                    raise EngineIssue("Извлечённый текст превышает допустимый объём.")
                units.append(unit)
            return units
    except EngineIssue:
        raise
    except Exception as exc:
        raise EngineIssue("Не удалось проверить текстовый слой PDF.") from exc


def _system_font_paths():
    # Только известные локальные системные шрифты. Не используем имена,
    # пути или URL из входного документа и ничего не скачиваем.
    if os.name == "nt":
        fonts = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Fonts"
        return [fonts / name for name in ("segoeui.ttf", "arial.ttf", "calibri.ttf", "tahoma.ttf", "verdana.ttf", "times.ttf")]
    return [Path(name) for name in (
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
        "/System/Library/Fonts/Supplemental/Arial.ttf",
    )]


def _pdf_fonts(units):
    """Покрытие символов необходимо, но недостаточно для верного ToUnicode."""
    import fitz
    required = {ord(c) for unit in units
                for line in unit.replace("\r\n", "\n").replace("\r", "\n").split("\n")
                for c in line.replace("\t", "    ").strip()}
    best_missing = required
    found = False
    for path in [None] + _system_font_paths():
        try:
            if path is not None and not path.is_file():
                continue
            font = fitz.Font(fontname="cjk") if path is None else fitz.Font(fontfile=str(path))
            missing = {c for c in required if not font.has_glyph(c)}
        except (RuntimeError, ValueError, OSError):
            continue
        if not missing:
            found = True
            yield font
        elif len(missing) < len(best_missing):
            best_missing = missing
    if not found:
        codes = ", ".join(f"U+{c:04X}" for c in sorted(best_missing)[:8])
        raise EngineIssue("Ни один доступный локальный шрифт PDF не поддерживает все символы"
                          + (": " + codes if codes else "") + ". Исходный текст не изменён.")


def _lines(unit, font, width, fontsize):
    """Переносим по обычным пробелам, не делим токены или слова."""
    for raw in unit.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = raw.replace("\t", "    ").strip()
        if not line:
            yield "", fontsize
            continue
        while font.text_length(line, fontsize=fontsize) > width:
            lo, hi = 0, len(line)
            while lo < hi:
                mid = (lo + hi + 1) // 2
                if font.text_length(line[:mid], fontsize=fontsize) <= width:
                    lo = mid
                else:
                    hi = mid - 1
            cut = line.rfind(" ", 0, lo + 1)
            if cut <= 0:
                cut = line.find(" ")
                if cut < 0:
                    cut = len(line)
                word = line[:cut]
                # Разделитель, длинный идентификатор или слово остаётся
                # цельным, меняется только кегль. Не используем невидимый текст.
                size = fontsize * (width - 1) / font.text_length(word, fontsize=fontsize)
                if size < 6:
                    raise EngineIssue("Слишком длинная неразрывная строка для текстового PDF.")
                yield word, min(size, fontsize)
            else:
                yield line[:cut].rstrip(), fontsize
            line = line[cut:].lstrip()
        if line:
            yield line, fontsize


def _render_pdf_textwriter(units, font, *, spacious):
    """Сформировать PDF в памяти и проверить обычное извлечение текста."""
    import fitz
    width, height, margin, fontsize = 595, 842, 44, 10.2
    # Реальные метрики шрифта различаются. Запас исключает наложение строк
    # и выход крайних символов за допустимую область.
    lineheight = max(17, fontsize * (font.ascender - font.descender) + 4)
    if spacious:
        lineheight += 4
    available = width - 2 * margin - (24 if spacious else 8)
    expected = []
    with fitz.open() as doc:
        page = writer = None
        y = height
        for unit in units:
            for line, size in _lines(unit, font, available, fontsize):
                if not line:
                    y += lineheight
                    continue
                if page is None or y + lineheight > height - margin:
                    if writer is not None:
                        writer.write_text(page)
                    if doc.page_count >= MAX_PAGES:
                        raise EngineIssue("Результат PDF превышает ограничение 500 страниц.")
                    page = doc.new_page(width=width, height=height)
                    writer = fitz.TextWriter(page.rect)
                    y = margin + fontsize * max(1, font.ascender)
                writer.append((margin, y), line, font=font, fontsize=size)
                expected.append(line)
                y += lineheight
        if not expected:
            raise EngineIssue("Восстановленный PDF не содержит текста.")
        writer.write_text(page)
        doc.set_metadata({})
        data = doc.tobytes(garbage=4, deflate=True)
    actual = [line.strip() for unit in read_pdf_units(data, max_chars=400_000)
              for line in unit.splitlines() if line.strip()]
    if actual != expected:
        # Не записываем в диагностику ни псевдонимы, ни исходные значения.
        # Только номер строки и длина; проверку не ослабляем.
        index = next((i for i, (a, b) in enumerate(zip(expected, actual))
                      if a != b), min(len(expected), len(actual)))
        raise EngineIssue(f"После записи PDF текст не совпал (строка {index + 1}; "
                          f"ожидалось строк: {len(expected)}, извлечено: {len(actual)}).")
    return data


def _render_pdf_explicit(units, font, *, spacious):
    """Точное Unicode-кодирование. Сверяем тем же обычным PDF-экстрактором."""
    from .pdf_unicode import explicit_pdf
    width, height, margin, fontsize = 595, 842, 44, 10.2
    lineheight = max(17, fontsize * (font.ascender - font.descender) + 4)
    if spacious:
        lineheight += 4
    available = width - 2 * margin - (24 if spacious else 8)
    pages = []
    expected = []
    y = height
    for unit in units:
        for line, size in _lines(unit, font, available, fontsize):
            if not line:
                y += lineheight
                continue
            if not pages or y + lineheight > height - margin:
                if len(pages) >= MAX_PAGES:
                    raise EngineIssue("Результат PDF превышает ограничение 500 страниц.")
                pages.append([])
                y = margin + fontsize * max(1, font.ascender)
            pages[-1].append((line, size, y))
            expected.append(line)
            y += lineheight
    if not expected:
        raise EngineIssue("Восстановленный PDF не содержит текста.")
    data = explicit_pdf(pages, font, width, height, margin)
    actual = [line.strip() for unit in read_pdf_units(data, max_chars=400_000)
              for line in unit.splitlines() if line.strip()]
    if actual != expected:
        index = next((i for i,(a,b) in enumerate(zip(expected,actual)) if a != b),
                     min(len(expected),len(actual)))
        raise EngineIssue(f"Unicode PDF: расхождение в строке {index+1}; "
                          f"ожидалось строк: {len(expected)}, извлечено: {len(actual)}.")
    return data


def _render_pdf(units, font, *, spacious):
    # Для TrueType используем явное отображение CID→глиф и CID→Unicode.
    # Старый способ остаётся для неподдерживаемых шрифтов и сам проверяется.
    try:
        return _render_pdf_explicit(units, font, spacious=spacious)
    except (EngineIssue, RuntimeError, ValueError, TypeError, AttributeError):
        return _render_pdf_textwriter(units, font, spacious=spacious)


def write_local_pdf(units, output):
    """Выдать только проверенный текстовый PDF, не перезаписывая файлы."""
    import tempfile
    if not units or sum(map(len, units)) > 350_000:
        raise EngineIssue("Некорректный объём результата PDF.")
    output = Path(output)
    if output.exists():
        raise EngineIssue("Файл PDF уже существует.")
    errors = []
    # Шрифт с нужными глифами может возвращать иной Unicode или добавлять
    # пробелы при извлечении. Проверяем всю выдачу, а не только пробную строку.
    for font in _pdf_fonts(units):
        for spacious in (False, True):
            try:
                data = _render_pdf(units, font, spacious=spacious)
            except (EngineIssue, RuntimeError, ValueError) as exc:
                detail = str(exc) if isinstance(exc, EngineIssue) else "Ошибка создания PDF."
                errors.append(font.name + ": " + detail)
                continue
            # Временный файл проверяется до исключающей публикации.
            with tempfile.TemporaryDirectory(prefix=".pii-pdf-", dir=output.parent) as folder:
                stage = Path(folder) / "checked.pdf"
                stage.write_bytes(data)
                if stage.read_bytes() != data:
                    raise EngineIssue("Не удалось подтвердить запись PDF.")
                try:
                    if os.name == "nt":
                        os.rename(stage, output)
                    else:
                        os.link(stage, output)
                except FileExistsError as exc:
                    raise EngineIssue("Файл PDF уже существует.") from exc
            return
    raise EngineIssue("Ни один локальный шрифт не прошёл проверку текста PDF. "
                      + "; ".join(dict.fromkeys(errors))[:700]
                      + " Исходный текст не изменён.")

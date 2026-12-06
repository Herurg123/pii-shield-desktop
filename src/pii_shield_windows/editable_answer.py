"""Проверенный переход от DOCX к редактируемому Markdown, только локально."""
from collections import Counter
import re
from bs4 import BeautifulSoup
from PySide6.QtCore import QMimeData
from pii_shield.tags import STRICT_TAG_RE
from .engine import EngineIssue
from .docx_preview import docx_html
from .rich_clipboard import from_mime, _render, _LocalDocument
from .token_restore import WARNING_MARKER


def _visible(html):
    doc = _LocalDocument()
    doc.setHtml(html)
    return doc.toPlainText()


def _norm(text):
    # Сопоставляем видимый текст, без пробелов вёрстки.
    return " ".join(text.split())


def _tokens(text):
    return Counter(m.group() for m in STRICT_TAG_RE.finditer(text))


def _structure(html):
    soup = BeautifulSoup(html, "html.parser")
    headings = [int(x.name[1]) for x in soup.find_all(re.compile(r"^h[1-6]$"))]
    tables = [tuple(len(row.find_all(["td","th"],recursive=False))
                    for row in table.find_all("tr"))
              for table in soup.find_all("table")]
    # Qt объединяет смежные однотипные списки; сравниваем пункты, а не
    # количество контейнеров. Не допускаем потерю или замену типа списка.
    lists = [node.find_parent(["ul","ol"]).name
             for node in soup.find_all("li") if node.find_parent(["ul","ol"])]
    return headings, tables, lists


def _emphasis(html):
    """Сравниваем стиль в каждой позиции видимого непробельного символа.

    HTML→Markdown переносит граничные пробелы за ** / *. Это допустимая
    разница вёрстки. Прежняя склейка только выделенных фрагментов давала
    ложный отказ, а также не различала перенос выделения между одинаковыми
    словами. Здесь проверяются символы, их порядок и четыре признака стиля.
    """
    doc = _LocalDocument()
    doc.setHtml(html)
    result = []
    block = doc.begin()
    while block.isValid():
        it = block.begin()
        while not it.atEnd():
            fragment = it.fragment()
            if fragment.isValid():
                fmt = fragment.charFormat()
                flags = (int(fmt.fontWeight() >= 600)
                         | (int(fmt.fontItalic()) << 1)
                         | (int(fmt.fontUnderline()) << 2)
                         | (int(fmt.fontStrikeOut()) << 3))
                result.extend((ch, flags) for ch in fragment.text() if not ch.isspace())
            it += 1
        block = block.next()
    return result


def checked_html_markdown(html, original):
    """Общая проверка семантического DOCX→Markdown без изменения данных."""
    before = _visible(html)
    if _norm(before) != _norm(original):
        raise EngineIssue("Видимый текст DOCX не соответствует исходным текстовым единицам.")
    # Защитить служебные маркеры и от Markdownify, и от Markdown-рендера.
    from .rich_clipboard import _Protect
    protect = _Protect()
    safe = re.sub(
        re.escape(WARNING_MARKER), lambda m: protect.add(m.group()), html)
    mime = QMimeData()
    mime.setHtml(safe)
    md, links = from_mime(mime)
    md = protect.finish(md)
    if links:
        raise EngineIssue("Неподдерживаемые ссылки в редактируемом представлении.")
    after_html = _render(md)
    after = _visible(after_html)
    if _norm(after) != _norm(before) or _tokens(original) != _tokens(md) or _tokens(original) != _tokens(after):
        raise EngineIssue("Текст или псевдонимы изменились при подготовке редактирования.")
    if original.count(WARNING_MARKER) != md.count(WARNING_MARKER) or original.count(WARNING_MARKER) != after.count(WARNING_MARKER):
        raise EngineIssue("Предупреждения изменились при подготовке редактирования.")
    if _structure(html) != _structure(after_html):
        raise EngineIssue("Не удалось сохранить заголовки, таблицы или списки DOCX.")
    if _emphasis(html) != _emphasis(after_html):
        raise EngineIssue("Не удалось сохранить выделения текста DOCX.")
    return md


def editable_docx_markdown(record):
    """Не изменяет запись и Vault. При неподдерживаемой конверсии отказ."""
    if record.get("format") != ".docx":
        raise EngineIssue("Для преобразования требуется исходный DOCX.")
    return checked_html_markdown(docx_html(record), record["text"])

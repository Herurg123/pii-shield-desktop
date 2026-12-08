"""Новый локальный PDF из проверенного базового HTML.

PyMuPDF Story: никакого Office, сети, исходных вложений и скрытого текста.
Проверяем видимый текст и токены после вёрстки. При неподдерживаемой
структуре вызывающая сторона может выдать проверенный текстовый PDF.
"""
from collections import Counter
from html import escape
from io import BytesIO
from pathlib import Path
import re
from bs4 import BeautifulSoup, NavigableString, Tag
from pii_shield.tags import STRICT_TAG_RE
from .engine import EngineIssue
from .pdf_text import read_pdf_units, MAX_PAGES
from .token_restore import WARNING_MARKER

LAYOUT_WARNING = WARNING_MARKER + "При конвертации формата сохранено базовое оформление PDF; точная вёрстка, цвета и пробелы могут отличаться."
FALLBACK_WARNING = WARNING_MARKER + "Не удалось подтвердить форматированный PDF. Сохранён проверенный текст без исходного оформления."
class PdfFormatIssue(EngineIssue):
    """Локальный диагностический код без исходных значений или исключений библиотеки."""
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def fallback_diagnostic(exc):
    codes = {"PDF-DOCX-HTML", "PDF-DOCX-TEXT", "PDF-HTML", "PDF-TEXT", "PDF-CELLS",
             "PDF-GRID", "PDF-STORY", "PDF-WRITE"}
    code = exc.code if isinstance(exc, PdfFormatIssue) and exc.code in codes else "PDF-FORMAT"
    return WARNING_MARKER + "Код диагностики форматированного PDF: " + code + "."


_CSS = """
body {font-family:sans-serif; font-size:10pt; line-height:1.2;}
h1 {font-size:19pt; margin:9pt 0 6pt;}
h2 {font-size:15pt; margin:8pt 0 5pt;}
h3,h4,h5,h6 {font-size:12pt; margin:6pt 0 4pt;}
p {margin:0 0 5pt;}
table {width:100%; border-collapse:collapse; margin:4pt 0 8pt;}
td,th {border:1px solid #999; padding:4pt; vertical-align:top;}
td p,th p {margin:0;}
th {background-color:#e8eef5; font-weight:bold;}
blockquote {margin-left:18pt;}
pre {font-family:monospace; white-space:pre-wrap;}
.pii-token {font-family:monospace; white-space:nowrap;}
"""
_BLOCK = {"div","p","h1","h2","h3","h4","h5","h6","blockquote","pre","table",
          "thead","tbody","tfoot","tr","td","th","li","ol","ul","hr","section"}
_INLINE = {"b","strong","i","em","u","s","strike","del","span","code","a"}
_FORBIDDEN = {"img","object","iframe","embed","svg","form","input","video","audio","script","canvas"}


def _norm(text):
    # Только различия пробелов/переносов, которые HTML сворачивает при
    # вёрстке. Не применяем NFKC, casefold, замену знаков или удаление букв.
    return " ".join(text.split())


def _tokens(text):
    return Counter(m.group() for m in STRICT_TAG_RE.finditer(text))


def _token_clusters(text):
    """Смежные полные токены без добавления пробела или переноса."""
    spans = []
    for match in STRICT_TAG_RE.finditer(text):
        a,b = match.span()
        if spans and spans[-1][1] == a:
            spans[-1] = (spans[-1][0],b)
        else:
            spans.append((a,b))
    return spans


def _visible(container):
    def visit(node):
        if isinstance(node, NavigableString):
            return str(node)
        if not isinstance(node, Tag):
            return ""
        if node.name == "br":
            return "\n"
        value = "".join(visit(x) for x in node.children)
        return "\n" + value + "\n" if node.name in _BLOCK else value
    return "".join(visit(node) for node in container.children)


def _clean_html(html):
    soup = BeautifulSoup(html, "html.parser")
    body = soup.body or soup
    if body.find(list(_FORBIDDEN)):
        raise EngineIssue("PDF: неподдерживаемый встроенный объект.")
    # Не переносим CSS, атрибуты, ссылки, URL, внешние шрифты или ресурсы.
    # Из CSS Qt извлекаем только безопасные семантические признаки.
    def emit(node):
        if isinstance(node, NavigableString):
            from bs4 import Comment
            if isinstance(node, Comment):
                return ""
            # HarfBuzz/MuPDF может превратить ff в U+FB00, в том числе
            # внутри hex scope. Моноширинный шрифт предотвращает лигатуру;
            # строгая проверка извлечённого текста остаётся неизменной.
            text = str(node)
            pieces = []
            offset = 0
            for a,b in _token_clusters(text):
                pieces.append(escape(text[offset:a]))
                pieces.append('<span class="pii-token">' + escape(text[a:b]) + '</span>')
                offset = b
            pieces.append(escape(text[offset:]))
            return "".join(pieces)
        if not isinstance(node, Tag):
            return ""
        name = node.name.lower()
        if name in {"head","style","title","meta","link"}:
            return ""
        if name in {"br","hr"}:
            return "<" + name + ">"
        if name not in _BLOCK | _INLINE:
            raise EngineIssue("PDF: неподдерживаемый элемент разметки.")
        style = dict((k.strip().lower(),v.strip().lower()) for k,v in
                     (x.split(":",1) for x in node.get("style","").split(";") if ":" in x))
        if name in {"td","th"} and str(node.get("rowspan","1"))!="1":
            raise EngineIssue("PDF: вертикальные объединения требуют отдельной проверки.")
        if name in {"ul","ol"}:
            if node.find(["ul","ol"]):
                raise EngineIssue("PDF: вложенные списки пока не поддерживаются.")
            items = node.find_all("li", recursive=False)
            if not items:
                raise EngineIssue("PDF: пустой список.")
            # Явные видимые маркеры вместо зависимого от рендерера numbering.
            return "".join('<p style="margin-left:14pt">' +
                           (str(i+1) + ". " if name == "ol" else "• ") +
                           "".join(emit(x) for x in item.children) + "</p>"
                           for i,item in enumerate(items))
        inner = "".join(emit(x) for x in node.children)
        if name not in {"b","strong","th"} and style.get("font-weight") in {"bold","600","700","800","900"}:
            inner = "<strong>" + inner + "</strong>"
        if name not in {"i","em"} and style.get("font-style") == "italic":
            inner = "<em>" + inner + "</em>"
        if "underline" in style.get("text-decoration",""):
            inner = "<u>" + inner + "</u>"
        if "line-through" in style.get("text-decoration",""):
            inner = "<s>" + inner + "</s>"
        tag = "span" if name == "a" else "div" if name == "section" else name
        attrs = ""
        if tag in {"td","th"}:
            colspan=str(node.get("colspan","1"))
            if colspan!="1":
                if not re.fullmatch(r"[1-9][0-9]?",colspan) or not 2<=int(colspan)<=40:
                    raise EngineIssue("PDF: неподдерживаемая ширина объединённой ячейки.")
                attrs=' colspan="'+colspan+'"'
        if tag=="p" and style.get("margin-left")=="14pt" and style.get("text-indent")=="-10pt":
            attrs=' style="margin-left:14pt;text-indent:-10pt"'
        # Только ограниченные числовые стили, полученные из локального
        # рендера. Не переносим CSS-ресурсы, названия шрифтов и ссылки.
        if tag == "span":
            point = re.fullmatch(r"([0-9]{1,2}(?:\.[0-9]{1,2})?)pt", style.get("font-size",""))
            rgb = re.fullmatch(r"#[0-9a-f]{6}", style.get("color",""))
            properties = []
            if point and 6 <= float(point.group(1)) <= 72:
                properties.append("font-size:" + point.group(1) + "pt")
            if rgb:
                properties.append("color:" + rgb.group())
            if properties:
                attrs = ' style="' + ";".join(properties) + '"'
        return "<" + tag + attrs + ">" + inner + "</" + tag + ">"
    # Форматированный вход берётся исключительно из проверенного рендера.
    safe = "".join(emit(node) for node in body.children)
    safe_body = BeautifulSoup(safe,"html.parser")
    return safe, _visible(body), _visible(safe_body)


def _render_story(safe):
    import fitz
    buffer = BytesIO()
    writer = fitz.DocumentWriter(buffer)
    rect = fitz.Rect(0,0,595,842)
    where = rect + (36,36,-36,-36)
    try:
        story = fitz.Story(html=safe, user_css=_CSS)
        more = True
        pages = 0
        while more:
            if pages >= MAX_PAGES:
                raise EngineIssue("PDF: превышено ограничение страниц.")
            device = writer.begin_page(rect)
            more, filled = story.place(where)
            story.draw(device)
            writer.end_page()
            pages += 1
            if more and (filled[3] <= filled[1] or filled[2] <= filled[0]):
                raise EngineIssue("PDF: элемент не помещается на странице.")
    finally:
        writer.close()
    with fitz.open(stream=buffer.getvalue(),filetype="pdf") as doc:
        doc.set_metadata({})
        for page in doc:
            if page.get_links() or page.get_image_info() or page.first_annot or page.first_widget:
                raise EngineIssue("PDF: неожиданный объект в новом документе.")
        if doc.embfile_count():
            raise EngineIssue("PDF: неожиданные вложения.")
        return doc.tobytes(garbage=4, deflate=True)


def _check_pdf_structure(data, html, *, segments=None):
    """Проверить геометрию НОВОГО PDF и содержимое каждой ячейки."""
    import fitz
    from .pdf_layout import extract_layout, table_geometry
    soup = BeautifulSoup(html, "html.parser")
    expected = []
    for table in soup.find_all("table"):
        expected.append([[_norm(_visible(cell))
                          for cell in row.find_all(["td","th"], recursive=False)]
                         for row in table.find_all("tr")])
    if segments is not None:
        if len(segments)!=len(expected) or any(
                [row for part in group for row in part]!=table
                for group,table in zip(segments,expected)):
            raise EngineIssue("PDF: план разбиения таблицы не совпал с исходной структурой.")
        expected=[part for group in segments for part in group]
    pages = extract_layout(data, read_pdf_units(data, max_chars=400_000))
    actual = []
    clipped = []
    with fitz.open(stream=data, filetype="pdf") as doc:
        for page, model in zip(doc, pages):
            for line in model.lines:
                if not page.rect.contains(fitz.Rect(line.box)):
                    raise EngineIssue("PDF: строка результата вышла за границы страницы.")
            for table in model.tables:
                actual.append([[_norm(" ".join(model.lines[k].text for k in cell))
                                for cell in row] for row in table.cells])
            # Вторая независимая сверка: обрезанный геометрией текстовый
            # слой каждой ячейки в исходном порядке потока. Table.extract()
            # сортирует некоторые нижние штрихи (например _) отдельно,
            # поэтому его строка не является эталоном точного токена.
            for _,rows in table_geometry(page):
                clipped.append([[_norm(page.get_text("text",clip=cell))
                                 for cell in row] for row in rows])
    if actual != expected or clipped != expected:
        raise EngineIssue("PDF: форма таблиц или содержимое ячеек изменились после вёрстки.")


def write_formatted_html(html, output, *, expected_visible=None, expected_tokens=None, check_structure=False,
                         retry_grid=False):
    """Проверка всего видимого текста до и после записи, включая теги."""
    try:
        safe, before, expected = _clean_html(html)
    except (EngineIssue, RuntimeError, ValueError, TypeError) as exc:
        raise PdfFormatIssue("PDF-HTML", "PDF: неподдерживаемая разметка.") from exc
    if expected_visible is not None and _norm(before) != _norm(expected_visible):
        raise PdfFormatIssue("PDF-TEXT", "PDF: форматированное представление отличается от проверенного текста.")
    if _tokens(before) != _tokens(expected) or before.count(WARNING_MARKER) != expected.count(WARNING_MARKER):
        raise PdfFormatIssue("PDF-TEXT", "PDF: теги или предупреждения изменились при подготовке.")
    if expected_tokens is not None and _tokens(expected) != _tokens(expected_tokens):
        raise PdfFormatIssue("PDF-TEXT", "PDF: псевдонимы не совпали с проверенным результатом.")
    def validate(data,segments=None, *, grid=False):
        actual="\n".join(read_pdf_units(data,max_chars=400_000))
        if (_norm(actual)!=_norm(expected) or _tokens(actual)!=_tokens(expected)
                or actual.count(WARNING_MARKER)!=expected.count(WARNING_MARKER)):
            raise PdfFormatIssue("PDF-TEXT", "PDF: видимый текст или псевдонимы не совпали после вёрстки.")
        if check_structure or grid or (retry_grid and complex_grid):
            try:
                _check_pdf_structure(data,safe,segments=segments)
            except (EngineIssue, RuntimeError, ValueError, TypeError) as exc:
                raise PdfFormatIssue("PDF-CELLS", "PDF: не подтверждены физические ячейки.") from exc
    # Story не всегда корректно строит colspan; для проверенного PDF
    # используем альтернативную построчную сетку. Оба пути обязаны
    # пройти ту же проверку полного текста и всех физических ячеек.
    soup=BeautifulSoup(safe,"html.parser")
    tables=soup.find_all("table")
    complex_grid=(soup.find(["td","th"],attrs={"colspan":True}) is not None
                  or len(tables)>1 or any(len(t.find_all("tr"))>20 for t in tables))
    def checked_grid():
        from .pdf_grid_render import render_grid
        try:
            data,segments=render_grid(safe,_CSS,_visible,MAX_PAGES)
        except (EngineIssue, RuntimeError, ValueError, TypeError) as exc:
            raise PdfFormatIssue("PDF-GRID", "PDF: не удалось построить проверенную сетку.") from exc
        validate(data,segments,grid=True)
        return data

    if check_structure and complex_grid:
        data=checked_grid()
    else:
        try:
            data=_render_story(safe)
            validate(data)
        except (EngineIssue, RuntimeError, ValueError, TypeError) as exc:
            if not retry_grid or not tables:
                if isinstance(exc, PdfFormatIssue):
                    raise
                raise PdfFormatIssue("PDF-STORY", "PDF: основной рендер не подтверждён.") from exc
            # Проверка полного текста и всех физических ячеек обязательна.
            data=checked_grid()
    output = Path(output)
    with output.open("xb") as stream:
        stream.write(data)
    if output.read_bytes() != data:
        output.unlink(missing_ok=True)
        raise PdfFormatIssue("PDF-WRITE", "PDF: запись не подтверждена.")
    return output


def save_formatted_pdf(project, engine, output, *, restored, plain, content_only=False):
    from .format_views import restored_html
    from .manual_review import effective_analysis
    from .formatted_export import _masked_units
    from .docx_preview import masked_docx_html
    from .rich_clipboard import _render, _LocalDocument
    from .restoration_draft import RESTORED_WARNING
    record = project["answer" if restored else "source"]
    fmt = record["format"]
    if fmt == ".pdf":
        from .pdf_layout import checked_pdf_html
        html = checked_pdf_html(project, engine, restored=restored)
        if restored and not content_only:
            header = "".join("<p>" + escape(line) + "</p>"
                             for line in RESTORED_WARNING.splitlines() if line.strip())
            html = html.replace("<body>", "<body>" + header, 1)
        return write_formatted_html(html, output, expected_visible=plain,
                                    expected_tokens=plain, check_structure=True)
    if fmt == ".docx":
        if restored:
            html = restored_html(project, engine, content_only=content_only)
            expected = plain if content_only else project["restoration"]["restored"]
        else:
            effective, _ = effective_analysis(project)
            try:
                html=masked_docx_html(record,project,effective)
            except (EngineIssue, RuntimeError, ValueError, TypeError, OSError) as exc:
                raise PdfFormatIssue("PDF-DOCX-HTML", "PDF: не подтверждено представление DOCX.") from exc
            expected = plain
        # До добавления маркеров списка сверяем с точным результатом по
        # единицам DOCX. Не разрешаем потерю скрытого абзаца или дубли.
        _, visible, _ = _clean_html(html)
        if _norm(visible) != _norm(expected):
            raise PdfFormatIssue("PDF-DOCX-TEXT", "PDF: текст DOCX не соответствует форматированному представлению.")
        if restored and not content_only:
            header = "".join("<p>" + escape(line) + "</p>"
                             for line in RESTORED_WARNING.splitlines() if line.strip())
            html = html.replace("<body>", "<body>" + header, 1)
    elif fmt in {".md",".paste"}:
        # Используем тот же проверенный рендер, что и при экспорте DOCX.
        # Для plain text без разметки остаётся прежняя точная текстовая запись.
        if restored:
            html = restored_html(project, engine, content_only=content_only)
            reference = _render(plain if content_only else project["restoration"]["restored"])
        else:
            html = _render(plain)
            reference = html
        a = _LocalDocument(); a.setHtml(html)
        b = _LocalDocument(); b.setHtml(reference)
        if _norm(a.toPlainText()) != _norm(b.toPlainText()):
            raise EngineIssue("PDF: разметка меняет видимый результат.")
        soup = BeautifulSoup(html,"html.parser")
        if not soup.find(["h1","h2","h3","h4","h5","h6","table","ul","ol","strong","b","em","i"]) and not re.search(r"font-weight\s*:\s*(?:bold|[6-9]00)|font-style\s*:\s*italic",html,re.I):
            raise EngineIssue("PDF: нет форматируемых элементов.")
        if restored and not content_only:
            # Qt HTML имеет атрибуты body; вставляем только безопасный текст.
            header = "".join("<p>" + escape(line) + "</p>"
                             for line in RESTORED_WARNING.splitlines() if line.strip())
            html = re.sub(r"<body\b[^>]*>", lambda m:m.group()+header, html, count=1, flags=re.I)
    else:
        raise EngineIssue("PDF: базовое оформление исходного формата не поддерживается.")
    if html.count(WARNING_MARKER) != plain.count(WARNING_MARKER):
        raise EngineIssue("PDF: предупреждения результата не совпали.")
    return write_formatted_html(html, output, expected_tokens=plain,
                                retry_grid=(fmt == ".docx"))

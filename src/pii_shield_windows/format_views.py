"""Форматы выдачи и проверенный форматированный просмотр."""
import re
from pii_shield import Vault
from .engine import EngineIssue
from .manual_review import effective_analysis
from .formatted_restore import _restored_units
from .formatted_export import _masked_units
from .restoration_draft import checked_restored_text
from .rich_clipboard import _render, _Protect, _LocalDocument
from .docx_preview import docx_html,masked_docx_html
from .token_restore import WARNING_MARKER, NO_TOKENS_WARNING

CONVERT_WARNING = WARNING_MARKER + "При конвертации формата исходная вёрстка и оформление не перенесены."
MD_LAYOUT_WARNING = WARNING_MARKER + "Markdown сохраняет базовую структуру; абзацы внутри ячеек могут быть объединены, первая строка таблицы оформлена как заголовок; полностью объединённая строка может быть представлена одной заполненной и остальными пустыми ячейками."


def save_choices(fmt):
    formats = {".docx": "Документ Word (*.docx)", ".pdf": "PDF (*.pdf)",
               ".md": "Markdown (*.md)", ".txt": "Текст Unicode UTF-8 (*.txt)"}
    if fmt in {".csv", ".xlsx"}:
        formats[fmt] = "Таблица (*" + fmt + ")"
    preferred = fmt if fmt in formats else ".docx"
    ordered = [preferred] + [x for x in formats if x != preferred]
    return preferred, ";;".join(formats[x] for x in ordered)


def restored_html(project, engine, *, content_only=False):
    plain = checked_restored_text(project, engine, content_only=content_only)
    record = project["answer"]
    analysis, _ = effective_analysis(project)
    vault = Vault.from_dict(analysis["vault"])
    report = engine.restore(project["id"], analysis, record["text"])
    no_tokens = report["restored"].startswith(NO_TOKENS_WARNING)
    if record["format"] == ".pdf":
        from .pdf_layout import checked_pdf_html
        return checked_pdf_html(project, engine, restored=True)
    if record["format"] == ".docx":
        edits=[]
        units, counts = _restored_units(
            record["units"], vault, warnings=True, no_tokens=no_tokens,
            edits=None if content_only else edits)
        if dict(counts) != report["token_counts"] or "\n".join(units) != report["restored"]:
            raise EngineIssue("Текст DOCX не совпал с отчётом восстановления.")
        if content_only:
            units, counts = _restored_units(
                record["units"], vault, allow_unresolved=bool(report.get("partial_result")),
                edits=edits)
            if dict(counts) != report["token_counts"] or "\n".join(units) != plain:
                raise EngineIssue("Текст DOCX без служебных пометок не совпал с подстановкой.")
        return docx_html(record, units,edits=edits)
    if record["format"] in {".paste", ".md"}:
        return _render(record["text"], vault=vault, warnings=not content_only,
                       no_tokens=no_tokens and not content_only)
    raise EngineIssue("Форматированный просмотр не поддерживается.")


def conversion_markdown(project, engine, *, restored, content_only=False):
    record = project["answer" if restored else "source"]
    if restored:
        checked = checked_restored_text(project, engine, content_only=content_only)
        plain = checked if content_only else project["restoration"]["restored"]
    else:
        from .delivery import prepare_masked
        plain = prepare_masked(project, engine).text
    if record["format"] == ".pdf":
        try:
            from .pdf_layout import checked_pdf_html
            from .editable_answer import checked_html_markdown
            html = checked_pdf_html(project, engine, restored=restored)
            return checked_html_markdown(_markdown_table_html(html,pdf_full_width=True), plain), True
        except (EngineIssue, RuntimeError, ValueError, TypeError, OSError):
            pass
    if record["format"] == ".docx":
        try:
            if restored:
                html = restored_html(project, engine, content_only=content_only)
            else:
                analysis, _ = effective_analysis(project)
                html = masked_docx_html(record,project,analysis)
            from .editable_answer import checked_html_markdown
            try:
                return checked_html_markdown(html, plain), True
            except EngineIssue:
                # Markdown требует заголовок таблицы и одну строку на
                # ячейку. Для выдачи (не редактирования Word) допускаем
                # только эти явные преобразования, после проверки текста.
                return checked_html_markdown(_markdown_table_html(html), plain), True
        except Exception:
            pass
    fence = chr(96) * max(3, 1 + max((len(x) for x in re.findall(r"\x60+", plain)), default=0))
    return fence + "\n" + plain + "\n" + fence + "\n", False


TXT_CONVERT = WARNING_MARKER + "TXT содержит видимый текст Markdown без оформления; переносы строк могут отличаться."
TXT_FALLBACK = WARNING_MARKER + "Не удалось подтвердить чистый TXT. Сохранён исходный текст с разметкой."

def plain_text_conversion(project, engine, plain, *, restored, content_only=False):
    """Только локальная конверсия: проверенный видимый текст из рендера.
    
    Не скрываем URL, HTML или комментарии: при таких конструкциях оставляем
    исходное содержимое и предупреждение. Простой текст не переформатируем.
    """
    record = project["answer" if restored else "source"]
    if record["format"] not in {".md", ".paste"}:
        return plain, ()
    from .document_audit import audit_text, audit_messages
    from .engine import fingerprint
    from .restoration_draft import RESTORED_WARNING
    from collections import Counter
    from pii_shield.tags import STRICT_TAG_RE
    def issues(text):
        digest = fingerprint(text.encode("utf-8"))
        return audit_messages({"format":".md","sha256":digest,"document_audit":audit_text(text,".md",digest)})
    body = project["restoration"]["restored"] if restored and not content_only else plain
    try:
        if issues(record["text"]) or issues(body):
            return plain, (TXT_FALLBACK,)
        html = restored_html(project, engine, content_only=content_only) if restored else _render(body)
        doc = _LocalDocument()
        doc.setHtml(html)
        visible = doc.toPlainText()
        if " ".join(visible.split()) == " ".join(body.split()):
            return plain, ()
        if (not visible.strip() or
                Counter(STRICT_TAG_RE.findall(visible)) != Counter(STRICT_TAG_RE.findall(body)) or
                visible.count(WARNING_MARKER) != body.count(WARNING_MARKER)):
            return plain, (TXT_FALLBACK,)
        # Содержимое берётся из того же проверенного рендера, что в
        # предпросмотре. Никаких замен в восстановленных значениях.
        return (RESTORED_WARNING if restored and not content_only else "") + visible, (TXT_CONVERT,)
    except (EngineIssue, RuntimeError, ValueError, TypeError, OSError):
        return plain, (TXT_FALLBACK,)


def _markdown_table_html(html, *, pdf_full_width=False):
    """Привести простые прямоугольные таблицы DOCX к синтаксису GFM.

    Сохраняем порядок непробельных символов и все inline-выделения.
    Никаких скрытых частей, обрезания текста или склейки ячеек.
    """
    from bs4 import BeautifulSoup
    from .editable_answer import _visible, _norm, _structure
    soup = BeautifulSoup(html,"html.parser")
    original_structure = _structure(html)
    expected_tables = []
    for table in soup.find_all("table"):
        if table.find("table"):
            raise EngineIssue("Вложенная таблица требует DOCX.")
        rows = table.find_all("tr")
        cells_by_row = [row.find_all(["td","th"],recursive=False) for row in rows]
        if not cells_by_row or not cells_by_row[0]:
            raise EngineIssue("Пустая таблица требует DOCX.")
        widths = [len(c) for c in cells_by_row]
        # Word now supplies explicit colspan as well as PDF. GFM cannot
        # represent it; only a verified full-width row may be expanded
        # into its original cell followed by empty cells.
        explicit_span = any(str(cell.get("colspan","1")) != "1"
                            for cells in cells_by_row for cell in cells)
        if pdf_full_width or explicit_span:
            width=max(widths)
            for row,cells in zip(rows,cells_by_row):
                spans=[str(cell.get("colspan","1")) for cell in cells]
                if len(cells)==width and spans==["1"]*width:
                    continue
                if width<2 or len(cells)!=1 or spans!=[str(width)]:
                    raise EngineIssue("Неподтверждённое объединение ячеек требует DOCX.")
                del cells[0]["colspan"]
                for _ in range(width-1):
                    cell=soup.new_tag("td")
                    row.append(cell)
                    cells.append(cell)
        elif len(set(widths)) != 1:
            # docx_html выводит объединённый заголовок один раз, не
            # дублируя его текст по ширине. Дополняем только первую
            # одиночную ячейку, когда все остальные строки одинаковы.
            if len(widths)<2 or widths[0]!=1 or len(set(widths[1:]))!=1 or widths[1]<2:
                raise EngineIssue("Непрямоугольная таблица требует DOCX.")
            for _ in range(widths[1]-1):
                cell = soup.new_tag("td")
                rows[0].append(cell)
                cells_by_row[0].append(cell)
        expected_tables.append(tuple(len(c) for c in cells_by_row))
        for i,cells in enumerate(cells_by_row):
            for cell in cells:
                if str(cell.get("rowspan","1"))!="1" or str(cell.get("colspan","1"))!="1":
                    raise EngineIssue("Объединённая ячейка требует DOCX.")
                if cell.find(["ul","ol","h1","h2","h3","h4","h5","h6","blockquote","pre","div"]):
                    raise EngineIssue("Сложная структура ячейки требует DOCX.")
                for para in list(cell.find_all("p")):
                    para.insert_before(" ")
                    para.insert_after(" ")
                    para.unwrap()
                for br in list(cell.find_all("br")):
                    br.replace_with(" ")
                if i==0:
                    cell.name="th"
    normalized = str(soup)
    if _norm(_visible(html)) != _norm(_visible(normalized)):
        raise EngineIssue("Изменился видимый текст ячейки.")
    if _structure(normalized) != (original_structure[0], expected_tables, original_structure[2]):
        raise EngineIssue("Изменилась структура таблицы.")
    return normalized

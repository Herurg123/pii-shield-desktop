"""Сохранение вставленного Markdown в новый локальный MD/DOCX.

В DOCX переносим только ограниченную разметку сгенерированного HTML.
Повторно сверяем все записанные абзацы и ячейки. Без Office и сети.
"""
import os
import tempfile
from pathlib import Path
from bs4 import BeautifulSoup, NavigableString, Tag
from docx import Document
from docx.shared import Pt, RGBColor
import re
from .engine import EngineIssue
from .rich_clipboard import formatted_answer, formatted_mask, _render, _LocalDocument


def _text(html):
    doc = _LocalDocument()
    doc.setHtml(html)
    return doc.toPlainText()


def _word(html, output):
    soup = BeautifulSoup(html, "html.parser")
    doc = Document()
    doc.core_properties.author = ""
    doc.core_properties.last_modified_by = ""
    expected = []
    expected_shapes = []

    def inline(paragraph, node, bold=False, italic=False, strike=False, size=None, color=None):
        if isinstance(node, NavigableString):
            value = str(node)
            # Qt HTML serializes indentation and line separators between
            # block tags. These are not visible line breaks in the cell;
            # explicit <br> continues to produce a Word line break.
            if not value.strip() and ("\n" in value or "\r" in value):
                return
            if value:
                run = paragraph.add_run(value)
                if bold: run.bold = True
                if italic: run.italic = True
                if strike: run.font.strike = True
                if size is not None: run.font.size = Pt(size)
                if color is not None: run.font.color.rgb = RGBColor.from_string(color)
            return
        if not isinstance(node, Tag):
            return
        if node.name == "br":
            paragraph.add_run().add_break()
            return
        styles = dict(x.strip().split(":",1) for x in node.get("style","").split(";") if ":" in x)
        weight = styles.get("font-weight","").strip()
        bold = bold or node.name in {"b","strong"} or weight in {"bold","600","700","800","900"}
        italic = italic or node.name in {"i","em"} or styles.get("font-style","").strip()=="italic"
        strike = strike or node.name in {"s","strike","del"} or "line-through" in styles.get("text-decoration","")
        # Разрешаем только ограниченные числовые стили; никакие имена
        # шрифтов, URL и произвольные CSS-ресурсы не переносятся.
        if node.name == "span":
            point = re.fullmatch(r"([0-9]{1,2}(?:\.[0-9]{1,2})?)pt", styles.get("font-size","").strip())
            rgb = re.fullmatch(r"#([0-9a-fA-F]{6})", styles.get("color","").strip())
            if point and 6 <= float(point.group(1)) <= 72:
                size = float(point.group(1))
            if rgb:
                color = rgb.group(1).upper()
        for child in node.children:
            inline(paragraph,child,bold,italic,strike,size,color)

    def paragraph(parent, node, style=None, first=None):
        p = first if first is not None else parent.add_paragraph()
        if style: p.style=style
        if node.name=="p" and node.get("style","")=="margin-left:14pt;text-indent:-10pt":
            p.paragraph_format.left_indent=Pt(14)
            p.paragraph_format.first_line_indent=Pt(-10)
        inline(p,node)
        expected.append(p.text)
        return p

    def blocks(parent, container, depth=0):
        for node in container.children:
            if isinstance(node,NavigableString):
                if str(node).strip():
                    p=parent.add_paragraph(str(node))
                    expected.append(p.text)
                continue
            if not isinstance(node,Tag): continue
            name=node.name
            if name in {"ul","ol"}:
                for li in node.find_all("li",recursive=False):
                    # Nested lists are written separately, not flattened into parent text.
                    nested=[x.extract() for x in li.find_all(["ul","ol"],recursive=False)]
                    level=min(depth+1,3)
                    style=("List Bullet" if name=="ul" else "List Number") + ("" if level==1 else f" {level}")
                    paragraph(parent,li,style)
                    for sub in nested:
                        wrap=soup.new_tag("div");wrap.append(sub);blocks(parent,wrap,depth+1)
            elif name=="table":
                rows=node.find_all("tr")
                if not rows: raise EngineIssue("Пустая таблица.")
                cells=[r.find_all(["td","th"],recursive=False) for r in rows]
                if any(not row for row in cells):
                    raise EngineIssue("Пустая строка таблицы.")
                width=max(map(len,cells))
                if len(rows)*width>20000: raise EngineIssue("Таблица слишком велика.")
                shape=[]
                for row in cells:
                    spans=[]
                    for cell in row:
                        colspan=str(cell.get("colspan","1"))
                        if (str(cell.get("rowspan","1"))!="1" or cell.find("table")
                                or colspan not in {"1",str(width)}):
                            raise EngineIssue("Сложная таблица не поддерживается.")
                        spans.append(int(colspan))
                    if sum(spans)!=width or (len(row)!=width and spans!=[width]):
                        raise EngineIssue("Неоднородная таблица.")
                    shape.append(tuple(spans))
                expected_shapes.append(tuple(shape))
                table=parent.add_table(rows=len(rows),cols=width)
                table.style="Table Grid"
                for i,row in enumerate(cells):
                    col=0
                    for cell,span in zip(row,shape[i]):
                        if len(cell.find_all("p",recursive=False))>1:
                            raise EngineIssue("Многоабзацная ячейка не поддерживается.")
                        dest=table.cell(i,col)
                        if span>1:
                            dest=dest.merge(table.cell(i,col+span-1))
                        paragraph(dest,cell,first=dest.paragraphs[0])
                        col+=span
            elif name in {"div","section","body"}:
                blocks(parent,node,depth)
            elif name in {"h1","h2","h3","h4","h5","h6"}:
                paragraph(parent,node,"Heading "+name[1:])
            elif name=="blockquote":
                p=paragraph(parent,node,"Quote")
                p.paragraph_format.left_indent=Pt(20)
            elif name in {"p","pre","hr"}:
                paragraph(parent,node)
            else:
                raise EngineIssue("Неподдерживаемая структура форматированного текста.")

    blocks(doc,soup.body or soup)
    doc.save(output)
    reread=Document(output)
    from docx.text.paragraph import Paragraph
    from docx.table import Table
    actual=[]
    actual_shapes=[]
    for block in reread.iter_inner_content():
        if isinstance(block,Paragraph): actual.append(block.text)
        elif isinstance(block,Table):
            from docx.table import _Cell
            shape=[]
            for row in block.rows:
                # XML tc, не row.cells: последний дублирует объединённые.
                cells=[_Cell(tc,block) for tc in row._tr.tc_lst]
                shape.append(tuple(cell.grid_span for cell in cells))
                actual.extend("\n".join(p.text for p in cell.paragraphs) for cell in cells)
            actual_shapes.append(tuple(shape))
    if actual!=expected or actual_shapes!=expected_shapes:
        raise EngineIssue("Проверка записанного DOCX не пройдена.")
    # Сравнить видимый текст с исходным HTML, а не только с созданными runs.
    def normalized(text): return " ".join(text.split())
    if normalized("\n".join(actual)) != normalized(_text(html)):
        raise EngineIssue("При преобразовании в DOCX изменился видимый текст.")


def save_clipboard_document(project, engine, target, store_root, *, restored=False, content_only=False):
    record=project.get("answer" if restored else "source") or {}
    if record.get("format") not in {".paste",".md"}:
        raise EngineIssue("Эта операция доступна для вставленного текста и MD.")
    target=Path(target)
    if target.suffix.lower() not in {".md",".docx"} or not target.parent.is_dir():
        raise EngineIssue("Выберите новый MD или DOCX.")
    resolved=target.resolve()
    if resolved.is_relative_to(Path(store_root).resolve()) or target.exists():
        raise EngineIssue("Нельзя перезаписывать файлы или сохранять внутри локального хранилища.")
    for item in (project.get("source") or {},project.get("answer") or {}):
        if item.get("path") and resolved==Path(item["path"]).resolve():
            raise EngineIssue("Нельзя перезаписывать исходник или ответ.")
    plain,html=(formatted_answer(project, engine, content_only=content_only)
                if restored else formatted_mask(project, engine, content_only=content_only))
    with tempfile.TemporaryDirectory(prefix=".pii-clipboard-",dir=target.parent) as folder:
        output=Path(folder)/("result"+target.suffix.lower())
        if output.suffix==".md":
            if _text(_render(plain))!=_text(html):
                raise EngineIssue("Подстановка меняет Markdown-разметку. Сохраните DOCX.")
            output.write_bytes(plain.encode("utf-8"))
            if output.read_bytes().decode("utf-8")!=plain:
                raise EngineIssue("Не удалось сверить MD.")
        else:
            _word(html,output)
        if os.name=="nt": os.rename(output,target)
        else: os.link(output,target)
    return target

"""Локальный семантический просмотр DOCX без доступа к ресурсам."""
from html import escape
from io import BytesIO
from pathlib import Path
import re
from docx import Document
from docx.text.paragraph import Paragraph
from docx.table import Table
from pii_shield.documents import _docx_paragraphs
from .engine import EngineIssue, fingerprint, read_document_bytes
from .document_audit import preflight_office
from .docx_format import _replace, _runs
from .token_restore import WARNING_MARKER


def docx_html(record, units=None, *, edits=None):
    raw = read_document_bytes(record["path"])
    if fingerprint(raw) != record["sha256"]:
        raise EngineIssue("DOCX изменился после загрузки.")
    preflight_office(raw)
    doc = Document(BytesIO(raw))
    paragraphs = list(_docx_paragraphs(doc))
    original = [p.text for p in paragraphs]
    if original != record.get("units"):
        raise EngineIssue("Структура DOCX изменилась.")
    expected = original if units is None else list(units)
    if len(expected) != len(paragraphs) or (edits is not None and len(edits)!=len(expected)):
        raise EngineIssue("Количество абзацев DOCX изменилось.")
    planned = {}
    for i,(p,value) in enumerate(zip(paragraphs,expected)):
        plan=edits[i] if edits is not None else None
        if p._p in planned and planned[p._p][1:]!=(value,plan):
            raise EngineIssue("Несовместимые значения общего колонтитула.")
        planned[p._p]=(p,value,plan)
    for p,value,plan in planned.values():
        if p.text!=value:
            _replace(p,p.text,value,edits=plan)
    if [p.text for p in paragraphs] != expected:
        raise EngineIssue("Текст предпросмотра DOCX не совпал.")
    seen = set()

    def paragraph(p):
        seen.add(p._p)
        name = (p.style.name or "").lower() if p.style else ""
        tag = "h1" if name == "title" else ("h" + name[-1] if re.fullmatch(r"heading [1-6]", name) else "p")
        rendered = []
        runs = _runs(p)
        if "".join(r.text for r in runs) != p.text:
            rendered.append(escape(p.text).replace("\n", "<br>"))
        else:
            for run in runs:
                value = escape(run.text).replace("\n", "<br>")
                if run.bold: value = "<strong>" + value + "</strong>"
                if run.italic: value = "<em>" + value + "</em>"
                if run.underline: value = "<u>" + value + "</u>"
                if run.font.strike: value = "<s>" + value + "</s>"
                rendered.append(value)
        inner = "".join(rendered)
        if name.startswith("list bullet"):
            return "<ul><li>" + inner + "</li></ul>"
        if name.startswith("list number"):
            return "<ol><li>" + inner + "</li></ol>"
        return "<" + tag + ">" + inner + "</" + tag + ">"

    def blocks(parent):
        result = []
        for obj in parent.iter_inner_content():
            if isinstance(obj, Paragraph):
                result.append(paragraph(obj))
            elif isinstance(obj, Table):
                rows = []
                for row in obj.rows:
                    cells = []
                    for cell in row.cells:
                        if any(p._p in seen for p in cell.paragraphs):
                            continue
                        # python-docx возвращает один и тот же объект XML
                        # для всех позиций горизонтально объединённой ячейки.
                        # Не теряем её фактическую ширину при дедупликации.
                        span = cell.grid_span
                        attrs = f' colspan="{span}"' if span > 1 else ""
                        cells.append("<td" + attrs + ">" + blocks(cell) + "</td>")
                    if cells:
                        rows.append("<tr>" + "".join(cells) + "</tr>")
                result.append('<table border="1" cellspacing="0" cellpadding="4">' + "".join(rows) + "</table>")
        return "".join(result)

    body = blocks(doc)
    extra = [paragraph(p) for p, _, _plan in planned.values() if p._p not in seen and p.text]
    if extra:
        body += "<p>" + escape(WARNING_MARKER + "Дополнительные текстовые части DOCX (без исходной вёрстки):") + "</p>" + "".join(extra)
    return "<html><body>" + body + "</body></html>"


def masked_docx_html(record,project,effective):
    from pii_shield import Vault
    from .formatted_export import _masked_units
    from .exact_edits import mask_edits
    units=_masked_units(record,project,effective)
    edits=mask_edits(record["units"],units,Vault.from_dict(effective["vault"]))
    return docx_html(record,units,edits=edits)

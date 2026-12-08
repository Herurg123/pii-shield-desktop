"""Распознавание границ старого отчёта. Никакого автоматического удаления.

Проекция предназначена только для локального подтверждения пользователем;
она не доказывает происхождение текста и не даёт разрешения на экспорт.
"""
from dataclasses import dataclass
import csv
import io
import re


@dataclass(frozen=True)
class LegacyProjection:
    report: tuple[str, ...]
    content: bytes | str
    units: tuple[str, ...] | None = None
    text: str | None = None


def _norm(text):
    return " ".join(text.split())


def _report(text, starts, marker):
    # Старый генератор начинал отдельный отчёт точным служебным сообщением.
    # Маркер сам по себе недостаточен. Переносы строк PDF допустимы только
    # внутри блока отчёта. Весь предлагаемый блок покажем пользователю.
    groups = re.split(r"(?m)^\s*(?=" + re.escape(marker) + r")", text.strip())
    groups = tuple(g.strip() for g in groups if g.strip())
    if (len(groups) < 2 or _norm(groups[0]) not in starts
            or any(not g.startswith(marker) for g in groups)):
        return None
    return groups


def _without_units(units, removed):
    units, removed = tuple(units or ()), tuple(removed)
    matches = [i for i in range(len(units) - len(removed) + 1)
               if units[i:i + len(removed)] == removed]
    if len(matches) != 1:
        return None
    i = matches[0]
    remaining = units[:i] + units[i + len(removed):]
    return remaining if any(s.strip() for s in remaining) else None


def find_legacy_report(fmt, raw, text, units, *, starts, marker, delimiter=None):
    """Только структурно ограниченные кандидаты прежних форматов выдачи.

    Возвращает предлагаемые байты и точный отчёт, а не изменяет файл.
    Даже совпадение формата и начала отчёта требует явного согласия.
    """
    starts = frozenset(_norm(s) for s in starts)
    if fmt == ".pdf":
        import fitz
        units = tuple(units or ())
        candidates = []
        for i in range(1, len(units)):
            if not any(units[i].lstrip().startswith(s) for s in starts):
                # Заголовок может переноситься, поэтому сверяем пробелы.
                if not any(_norm(units[i]).startswith(s) for s in starts):
                    continue
            report = _report("\n".join(units[i:]), starts, marker)
            if report:
                candidates.append((i, report))
        if len(candidates) != 1:
            return None
        i, report = candidates[0]
        with fitz.open(stream=raw, filetype="pdf") as original, fitz.open() as clean:
            if tuple(p.get_text("text") for p in original) != units:
                raise ValueError("Изменился снимок страниц PDF.")
            clean.insert_pdf(original, from_page=0, to_page=i - 1)
            content = clean.tobytes(garbage=4, deflate=True)
        with fitz.open(stream=content, filetype="pdf") as check:
            if tuple(p.get_text("text") for p in check) != units[:i]:
                raise ValueError("Не подтверждены сохранённые страницы PDF.")
        return LegacyProjection(report, content, units[:i])
    if fmt == ".docx":
        from docx import Document
        from docx.oxml.ns import qn
        doc = Document(io.BytesIO(raw))
        paragraphs = list(doc.paragraphs)
        for i, p in enumerate(paragraphs):
            if _norm(p.text) not in starts:
                continue
            tail = paragraphs[i:]
            removed = tuple(p.text for p in tail)
            report = _report("\n".join(removed), starts, marker)
            if not report or any(not s.startswith(marker) for s in removed):
                continue
            # Старый отчёт был добавлен только обычными абзацами в конце тела.
            children = list(doc.element.body)
            if children[children.index(p._p):] != [q._p for q in tail] + [children[-1]] or children[-1].tag != qn("w:sectPr"):
                continue
            if any(node.tag not in {qn("w:p"), qn("w:r"), qn("w:t")}
                   for q in tail for node in q._p.iter()):
                continue
            remaining = _without_units(units, removed)
            if remaining is None:
                return None
            for q in tail:
                q._p.getparent().remove(q._p)
            out = io.BytesIO()
            doc.save(out)
            return LegacyProjection(report, out.getvalue(), remaining)
        return None
    if fmt == ".xlsx":
        from openpyxl import load_workbook
        wb = load_workbook(io.BytesIO(raw))
        try:
            if len(wb.worksheets) < 2 or wb.worksheets[-1].title != "PII-предупреждения":
                return None
            ws = wb.worksheets[-1]
            if ws.max_column != 1 or ws.sheet_state != "visible" or ws.merged_cells.ranges:
                return None
            cells = [row[0] for row in ws.iter_rows()]
            if any(c.data_type != "s" or c.comment or c.hyperlink or not isinstance(c.value, str) for c in cells):
                return None
            removed = tuple(c.value for c in cells)
            report = _report("\n".join(removed), starts, marker)
            if not report or any(not s.startswith(marker) for s in removed):
                return None
            remaining = _without_units(units, removed)
            if remaining is None or tuple(units)[-len(removed):] != removed:
                return None
            wb.remove(ws)
            out = io.BytesIO()
            wb.save(out)
            return LegacyProjection(report, out.getvalue(), remaining)
        finally:
            wb.close()
    if fmt == ".csv":
        if not delimiter:
            return None
        rows = list(csv.reader(io.StringIO(text, newline=""), delimiter=delimiter, strict=True))
        for i in range(1, len(rows)):
            if not rows[i] or _norm(rows[i][0]) not in starts:
                continue
            tail = rows[i:]
            if any(not row or not row[0].startswith(marker) or any(row[1:]) for row in tail):
                continue
            report = _report("\n".join(row[0] for row in tail), starts, marker)
            if not report:
                continue
            out = io.StringIO(newline="")
            csv.writer(out, delimiter=delimiter).writerows(rows[:i])
            result = out.getvalue()
            if list(csv.reader(io.StringIO(result, newline=""), delimiter=delimiter, strict=True)) != rows[:i]:
                raise ValueError("Изменились ячейки CSV.")
            return LegacyProjection(report, result.encode("utf-8-sig"), text=result)
        return None
    if fmt in {".txt", ".md", ".paste"}:
        # Старые текстовые выдачи добавляли отчёт через два перевода строки.
        # Вариант TXT/буфера также имел точный начальный заголовок.
        header = next((s for s in starts if text.startswith(s + "\n\n")), None)
        body = text[len(header) + 2:] if header else text
        candidates = []
        for match in re.finditer(r"\n\n(?=" + re.escape(marker) + r")", body):
            tail = body[match.end():]
            parts = tuple(tail.rstrip("\n").split("\n\n"))
            if not parts or any(not p.startswith(marker) or "\n" in p for p in parts):
                continue
            if header:
                report = (header,) + parts
            else:
                report = _report(tail, starts, marker)
            if report and body[:match.start()].strip():
                candidates.append((body[:match.start()], report))
        if candidates:
            # Для варианта с заголовком берём весь последний связный блок,
            # но только после явного подтверждения точного текста пользователем.
            if not header and len(candidates) != 1:
                return None
            clean, report = candidates[0]
            return LegacyProjection(report, clean if fmt == ".paste" else clean.encode("utf-8"), text=clean)
        if header and body.strip():
            return LegacyProjection((header,), body if fmt == ".paste" else body.encode("utf-8"), text=body)
    return None

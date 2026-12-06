"""GUI-only исправление записи DOCX без смены формата старых Vault.

Сохраняем тот же порядок единиц Stage 23. При записи общий колонтитул
обрабатывается один раз, а текст гиперссылок учитывается вместе с runs.
"""
from difflib import SequenceMatcher
from docx.oxml.ns import qn
from docx.text.run import Run
from docx.text.hyperlink import Hyperlink
from .engine import EngineIssue


def _runs(paragraph):
    result = []
    for item in paragraph.iter_inner_content():
        if isinstance(item, Run):
            result.append(item)
        elif isinstance(item, Hyperlink):
            result.extend(item.runs)
    return result


def _replace(paragraph, old, new, *, edits=None):
    if edits is not None:
        from pii_shield.documents import _run_plan,_text_only_run
        try:
            runs, before, after = _run_plan(paragraph,old,new,edits)
            if any(a!=b and not _text_only_run(run) for run,a,b in zip(runs,before,after)):
                raise ValueError("Non-text run")
            for run,a,b in zip(runs,before,after):
                if a!=b:
                    run.text=b
            if paragraph.text!=new:
                raise ValueError("Text mismatch")
        except ValueError as exc:
            raise EngineIssue("DOCX: не подтверждены точные границы правки.") from exc
        return
    runs = _runs(paragraph)
    if "".join(r.text for r in runs) != old:
        raise EngineIssue("DOCX: не удалось сопоставить текст со структурой абзаца.")
    if not runs:
        raise EngineIssue("DOCX: отсутствует текстовый фрагмент для записи.")
    spans = []
    pos = 0
    for run in runs:
        stop = pos + len(run.text)
        spans.append((pos, stop, run))
        pos = stop
    # Правки в обратном порядке, чтобы координаты исходных runs не сдвигались.
    ops = SequenceMatcher(None, old, new, autojunk=False).get_opcodes()
    allowed = {qn("w:rPr"), qn("w:t"), qn("w:tab"), qn("w:br"), qn("w:cr"),
               qn("w:noBreakHyphen")}
    def assign(run, value):
        if any(child.tag not in allowed for child in run._r):
            raise EngineIssue("DOCX: текст пересекается с полем или встроенным объектом.")
        run.text = value
    for op, a, b, c, d in reversed(ops):
        if op == "equal":
            continue
        replacement = new[c:d]
        if a == b:
            # Вставка на границе принадлежит соседнему текстовому run,
            # не пустому рисунку/полю. Исходная стилистика сохраняется.
            candidates = [(s,e,r) for s,e,r in spans if s < e and s <= a <= e]
            if not candidates:
                raise EngineIssue("DOCX: не найдена граница вставки.")
            s,e,run = candidates[0]
            offset = a-s
            assign(run, run.text[:offset] + replacement + run.text[offset:])
            continue
        placed = False
        for s,e,run in spans:
            if e <= a or s >= b or s == e:
                continue
            left, right = max(a,s)-s, min(b,e)-s
            assign(run, run.text[:left] + (replacement if not placed else "") + run.text[right:])
            placed = True
        if not placed:
            raise EngineIssue("DOCX: не найдена граница замены.")
    if paragraph.text != new:
        raise EngineIssue("DOCX: проверка текста абзаца после замены не пройдена.")


def write_docx_units(doc, units, output, *, scrub_properties=True, edits=None):
    if edits is not None:
        from .engine import open_office_snapshot,read_document_bytes
        layout={}
        try:
            written=doc.write_units(units,output,scrub_properties=scrub_properties,
                                    edits=edits,capture_layout=layout)
            checked=open_office_snapshot(written,read_document_bytes(written))
            checked.validate_run_layout(layout,masked=True)
            if checked.read_units()!=units:
                raise ValueError("Text mismatch")
            return written
        except ValueError as exc:
            raise EngineIssue("DOCX: точные границы runs не подтверждены после записи.") from exc
    paragraphs = doc._paras
    if len(paragraphs) != len(units):
        raise EngineIssue("DOCX: число абзацев не совпало.")
    # Движок Stage 23 может повторять один XML-абзац общего колонтитула
    # для нескольких секций. Сохраняем индексный контракт, но не правим дважды.
    planned = {}
    for paragraph, expected in zip(paragraphs, units):
        key = paragraph._p
        if key in planned and planned[key][1] != expected:
            raise EngineIssue("DOCX: для общего колонтитула получены разные замены.")
        planned[key] = (paragraph, expected)
    for paragraph, expected in planned.values():
        if paragraph.text != expected:
            _replace(paragraph, paragraph.text, expected)
    if doc.read_units() != units:
        raise EngineIssue("DOCX: текст не совпал до записи.")
    # Адаптер сохраняет пакет/удаляет свойства. Все абзацы уже изменены;
    # его прежний алгоритм распределения по runs не вызывается повторно.
    return doc.write_units(units, output, scrub_properties=scrub_properties)

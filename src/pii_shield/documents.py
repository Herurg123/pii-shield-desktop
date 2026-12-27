# -*- coding: utf-8 -*-
"""Адаптеры форматов: вытащить текстовые фрагменты, вернуть их обратно.

Контракт адаптера:
    read_units()  -> список строк в детерминированном порядке
    write_units() -> записать изменённые строки, сохранив структуру файла

Для DOCX/XLSX/CSV/JSON/HTML запись идёт «на место», с сохранением
форматирования. PDF читается, но пересобирается только через режим
редактирования (add_redact_annot) — обычная запись отдаёт .txt/.md.
"""
from __future__ import annotations

import csv
import difflib
import io
import json
import shutil
import subprocess
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Iterator

from .detectors import AddressRegion, address_value_evidence, address_continuation, d_address, is_address_header, is_kz_id_header

TEXT_SUFFIXES = {".txt", ".md", ".markdown", ".rst", ".log", ".tex", ".yaml", ".yml", ".ini", ".srt"}


class UnsupportedFormat(RuntimeError):
    pass


class DocumentAdapter(ABC):
    suffixes: tuple[str, ...] = ()
    writeback: bool = True

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    @abstractmethod
    def read_units(self) -> list[str]: ...

    @abstractmethod
    def write_units(self, units: list[str], out_path: Path) -> Path: ...

    def read_contexts(self) -> list[str]:
        """Подсказки к фрагментам: заголовок колонки или предыдущий фрагмент.

        В таблицах и вёрстке подпись и значение часто лежат в разных ячейках:
        «ИНН/КПП:» в одной, числовые реквизиты в другой. Без подсказки
        второй фрагмент — просто набор цифр.
        """
        out: list[str] = []
        prev = ""
        for unit in self.read_units():
            out.append(prev if len(unit) <= 80 else "")
            if unit.strip():
                prev = unit.strip()[-80:]
        return out

    def read_boundaries(self) -> list[tuple[int, ...]] | None:
        """Структурные границы в координатах read_units(); None по умолчанию."""
        return None

    def read_address_regions(self) -> list[tuple[AddressRegion, ...] | None] | None:
        """Optional confirmed regions; do not alter the read_units contract."""
        return None

    def plain_text(self) -> str:
        return "\n".join(self.read_units())

    def default_out(self, suffix_tag: str = ".masked") -> Path:
        return self.path.with_name(self.path.stem + suffix_tag + self.path.suffix)


# ------------------------------------------------------------------ txt / md


class PlainTextAdapter(DocumentAdapter):
    suffixes = tuple(TEXT_SUFFIXES)

    def read_units(self) -> list[str]:
        with self.path.open("r", encoding=self._encoding(), newline="") as stream:
            return [stream.read()]

    def _encoding(self) -> str:
        raw = self.path.read_bytes()
        try:
            raw.decode("utf-8")
            return "utf-8"
        except UnicodeDecodeError:
            try:
                from charset_normalizer import from_bytes
                best = from_bytes(raw).best()
                if best:
                    return best.encoding
            except Exception:
                pass
            return "cp1251"

    def write_units(self, units: list[str], out_path: Path) -> Path:
        with out_path.open("w", encoding="utf-8", newline="") as stream:
            stream.write(units[0])
        return out_path


# ------------------------------------------------------------------ html


class HtmlAdapter(DocumentAdapter):
    suffixes = (".html", ".htm", ".xhtml")

    def __init__(self, path):
        super().__init__(path)
        from bs4 import BeautifulSoup
        self._soup = BeautifulSoup(self.path.read_text(encoding="utf-8", errors="replace"),
                                   "html.parser")
        self._nodes = [n for n in self._soup.find_all(string=True)
                       if n.parent.name not in ("script", "style") and str(n).strip()]

    def read_units(self) -> list[str]:
        return [str(n) for n in self._nodes]

    def write_units(self, units: list[str], out_path: Path) -> Path:
        for node, new in zip(self._nodes, units):
            if str(node) != new:
                node.replace_with(new)
        out_path.write_text(str(self._soup), encoding="utf-8")
        return out_path


# ------------------------------------------------------------------ json


class JsonAdapter(DocumentAdapter):
    suffixes = (".json",)

    def __init__(self, path):
        super().__init__(path)
        self._data = json.loads(self.path.read_text(encoding="utf-8"))
        self._paths: list[list[Any]] = []
        self._collect(self._data, [])

    def _collect(self, node: Any, trail: list[Any]) -> None:
        if isinstance(node, str):
            self._paths.append(list(trail))
        elif isinstance(node, dict):
            for k, v in node.items():
                self._collect(v, trail + [k])
        elif isinstance(node, list):
            for i, v in enumerate(node):
                self._collect(v, trail + [i])

    def _get(self, trail: list[Any]) -> Any:
        node = self._data
        for step in trail:
            node = node[step]
        return node

    def _set(self, trail: list[Any], value: str) -> None:
        if not trail:
            self._data = value
            return
        node = self._data
        for step in trail[:-1]:
            node = node[step]
        node[trail[-1]] = value

    def read_units(self) -> list[str]:
        return [self._get(p) for p in self._paths]

    def write_units(self, units: list[str], out_path: Path) -> Path:
        for trail, new in zip(self._paths, units):
            self._set(trail, new)
        out_path.write_text(json.dumps(self._data, ensure_ascii=False, indent=2), encoding="utf-8")
        return out_path


# ------------------------------------------------------------------ csv / tsv


class CsvAdapter(DocumentAdapter):
    suffixes = (".csv", ".tsv")

    def __init__(self, path):
        super().__init__(path)
        text = self.path.read_text(encoding="utf-8-sig", errors="replace")
        delim = "\t" if self.path.suffix == ".tsv" else self._sniff(text)
        self._delim = delim
        self._rows = list(csv.reader(io.StringIO(text), delimiter=delim))
        self._shape = [len(r) for r in self._rows]

    @staticmethod
    def _sniff(text: str) -> str:
        try:
            return csv.Sniffer().sniff(text[:4096], delimiters=",;\t|").delimiter
        except csv.Error:
            return ";" if text[:2048].count(";") > text[:2048].count(",") else ","

    def read_units(self) -> list[str]:
        return [cell for row in self._rows for cell in row]

    def read_contexts(self) -> list[str]:
        header = self._rows[0] if self._rows else []
        return [header[i] if i < len(header) else ""
                for row in self._rows for i in range(len(row))]

    def write_units(self, units: list[str], out_path: Path) -> Path:
        it = iter(units)
        rows = [[next(it) for _ in range(n)] for n in self._shape]
        with out_path.open("w", encoding="utf-8", newline="") as fh:
            csv.writer(fh, delimiter=self._delim).writerows(rows)
        return out_path


# ------------------------------------------------------------------ xlsx


class XlsxAdapter(DocumentAdapter):
    suffixes = (".xlsx", ".xlsm")

    def __init__(self, path):
        super().__init__(path)
        import openpyxl
        self._wb = openpyxl.load_workbook(self.path)
        self._cells = [c for ws in self._wb.worksheets for row in ws.iter_rows()
                       for c in row if c.value is not None]

    def read_units(self) -> list[str]:
        return [str(c.value) for c in self._cells]

    def read_contexts(self) -> list[str]:
        headers: dict[tuple[str, int], str] = {}
        for ws in self._wb.worksheets:
            for c in next(ws.iter_rows(min_row=1, max_row=1), ()):
                if c.value is not None:
                    headers[(ws.title, c.column)] = str(c.value)
        return ["" if c.row == 1 else headers.get((c.parent.title, c.column), "")
                for c in self._cells]

    def write_units(self, units: list[str], out_path: Path) -> Path:
        for cell, new in zip(self._cells, units):
            if str(cell.value) != new:
                cell.value = new
        self._wb.save(out_path)
        return out_path


# ------------------------------------------------------------------ docx


def _docx_paragraphs(doc):
    """Все абзацы документа в порядке следования — обходом XML, а не модели.

    document.paragraphs / table.rows не видят абзацы внутри структурных
    элементов: w:sdt (поля контента), w:txbxContent (надписи), альтернативного
    содержимого. На настоящем договоре из-за этого терялась целая колонка
    реквизитов. Обход по w:p через lxml находит их все и ровно по одному разу
    (в отличие от row.cells, который дублирует объединённые ячейки).
    """
    from docx.oxml.ns import qn
    from docx.text.paragraph import Paragraph

    def walk(part, parent):
        element = getattr(part, "element", None)
        if element is None:
            return
        for node in element.iter(qn("w:p")):
            yield Paragraph(node, parent)

    yield from walk(doc, doc)
    for section in doc.sections:
        for part in (section.header, section.footer,
                     section.even_page_header, section.even_page_footer,
                     section.first_page_header, section.first_page_footer):
            if part is not None:
                yield from walk(part, part)


def _docx_runs(paragraph):
    """The same visible order as Paragraph.text, including hyperlink runs."""
    from docx.text.run import Run
    for item in paragraph.iter_inner_content():
        if isinstance(item, Run):
            yield item
        else:
            yield from item.runs


def _text_only_run(run):
    """Run.text clears non-text XML. Never silently delete fields or drawings."""
    from docx.oxml.ns import qn
    for child in run._r:
        if child.tag == qn("w:rPr"):
            continue
        if len(child):
            return False
        if child.tag == qn("w:t"):
            if set(child.attrib) - {"{http://www.w3.org/XML/1998/namespace}space"}:
                return False
        elif child.tag == qn("w:br"):
            if set(child.attrib) - {qn("w:type")} or child.get(qn("w:type")) not in (None, "textWrapping"):
                return False
        elif child.tag in (qn("w:tab"), qn("w:cr")):
            if child.attrib:
                return False
        else:
            return False
    return True


def _run_plan(paragraph, old, new, edits=None):
    """Project exact source-coordinate edits onto runs; do not edit XML yet."""
    from bisect import bisect_right
    runs = list(_docx_runs(paragraph))
    values = [r.text for r in runs]
    if "".join(values) != old:
        raise ValueError("Неоднозначная структура видимых runs DOCX")
    if edits is None:
        # Legacy adapter callers have no authoritative spans. Keep a
        # compatibility path, but never claim exact original formatting here.
        edits = [(i1, i2, new[j1:j2]) for op, i1, i2, j1, j2 in
                 difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes()
                 if op != "equal"]
    ends = []
    offset = 0
    for value in values:
        offset += len(value)
        ends.append(offset)
    pieces = [[] for _ in runs]
    pos = 0

    def unchanged(a, b):
        i = bisect_right(ends, a)
        while a < b:
            if i >= len(runs):
                raise ValueError("Правка вышла за границы DOCX")
            base = ends[i] - len(values[i])
            stop = min(b, ends[i])
            pieces[i].append(values[i][a-base:stop-base])
            a = stop
            i += 1

    for a, b, replacement in edits:
        if (type(a) is not int or type(b) is not int or not isinstance(replacement, str)
                or not pos <= a <= b <= len(old)):
            raise ValueError("Некорректные границы правки DOCX")
        unchanged(pos, a)
        i = bisect_right(ends, a)
        if i == len(runs):
            i -= 1  # insertion at paragraph end, for legacy callers only
        if i < 0:
            raise ValueError("Нет run для правки DOCX")
        pieces[i].append(replacement)
        pos = b
    unchanged(pos, len(old))
    result = ["".join(x) for x in pieces]
    if "".join(result) != new:
        raise ValueError("Текст правок DOCX не соответствует ожидаемому результату")
    return runs, values, result


def _apply_ops_to_runs(paragraph, old: str, new: str) -> None:
    """Compatibility helper for callers without an exact edit plan."""
    runs, values, result = _run_plan(paragraph, old, new)
    if any(before != after and not _text_only_run(run)
           for run, before, after in zip(runs, values, result)):
        raise ValueError("Правка затрагивает нетекстовый элемент run DOCX")
    for run, before, after in zip(runs, values, result):
        if before != after:
            run.text = after
    if paragraph.text != new:
        raise ValueError("Записанный текст DOCX не совпадает с ожидаемым")


def _run_digest(values):
    import hashlib
    # Hash the run boundaries as well as the text, not just the concatenation.
    data = json.dumps(values, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _layout_records(layout, count):
    if (not isinstance(layout, dict) or layout.get("schema") != 1
            or type(layout.get("units")) is not int or layout["units"] != count
            or not isinstance(layout.get("rows"), list) or len(layout["rows"]) > count):
        raise ValueError("Некорректный снимок форматирования DOCX")
    result = {}
    for row in layout["rows"]:
        if (not isinstance(row, dict) or set(row) != {"index", "original_sha256", "masked_sha256", "original_lengths", "masked_lengths"}
                or type(row["index"]) is not int or not 0 <= row["index"] < count
                or row["index"] in result):
            raise ValueError("Некорректная запись форматирования DOCX")
        lengths, masked = row["original_lengths"], row["masked_lengths"]
        if (not isinstance(lengths, list) or not isinstance(masked, list)
                or not lengths or len(lengths) != len(masked)
                or any(type(n) is not int or n < 0 for n in lengths + masked)):
            raise ValueError("Некорректные длины runs DOCX")
        result[row["index"]] = row
    return result


def _restore_run_plan(paragraph, old, new, row):
    runs = list(_docx_runs(paragraph))
    values = [r.text for r in runs]
    lengths = row["original_lengths"]
    if ("".join(values) != old or [len(v) for v in values] != row["masked_lengths"]
            or _run_digest(values) != row["masked_sha256"]
            or sum(lengths) != len(new)):
        raise ValueError("Восстановление заблокировано: снимок runs DOCX не совпадает")
    pos = 0
    result = []
    for length in lengths:
        result.append(new[pos:pos+length])
        pos += length
    if _run_digest(result) != row["original_sha256"]:
        raise ValueError("Восстановление заблокировано: исходные границы runs DOCX не совпадают")
    return runs, values, result


class DocxAdapter(DocumentAdapter):
    suffixes = (".docx",)

    def __init__(self, path):
        super().__init__(path)
        import docx
        self._doc = docx.Document(str(self.path))
        self._paras = list(_docx_paragraphs(self._doc))

    def read_units(self) -> list[str]:
        return [p.text for p in self._paras]

    def read_boundaries(self) -> list[tuple[int, ...]]:
        """Явные page/column break, которые Paragraph.text не представляет.

        Не добавляем символы в исходные units и не считаем обычные runs
        или lastRenderedPageBreak структурными границами распознавания.
        """
        from docx.oxml.ns import qn
        result = []
        for p in self._paras:
            pieces, cuts = [], set()
            offset = 0
            for run in _docx_runs(p):
                # Повторяем именно текстовый контракт python-docx CT_R.text.
                for node in run._r.xpath("w:br | w:cr | w:noBreakHyphen | w:ptab | w:t | w:tab"):
                    if node.tag == qn("w:br") and node.get(qn("w:type")) in ("page", "column"):
                        cuts.add(offset)
                    value = str(node)
                    pieces.append(value)
                    offset += len(value)
            if cuts and "".join(pieces) != p.text:
                raise ValueError("Неоднозначные координаты разрыва DOCX")
            result.append(tuple(sorted(c for c in cuts if 0 < c < offset)))
        return result

    def read_contexts(self) -> list[str]:
        """Use explicit name headers for rectangular, unmerged DOCX tables.

        Preserve the XML paragraph ordering and the existing neighbouring
        fragment hints everywhere else. Never guess column offsets for a
        merged, nested or irregular table.
        """
        from docx.oxml.ns import qn
        from .names_ru import is_person_header

        contexts = super().read_contexts()
        for i, context in enumerate(contexts):
            if is_address_header(context) or is_kz_id_header(context):
                contexts[i] = ""
        for i in range(1, len(self._paras)):
            prev, current = self._paras[i-1], self._paras[i]
            if ((is_address_header(prev.text) or is_kz_id_header(prev.text)) and
                    prev._p.getparent() is current._p.getparent()):
                contexts[i] = prev.text
        by_para = {p._p: i for i, p in enumerate(self._paras)}
        tables = {p._p.getparent().getparent().getparent()
                  for p in self._paras
                  if p._p.getparent() is not None
                  and p._p.getparent().tag == qn("w:tc")
                  and p._p.getparent().getparent() is not None
                  and p._p.getparent().getparent().tag == qn("w:tr")
                  and p._p.getparent().getparent().getparent() is not None
                  and p._p.getparent().getparent().getparent().tag == qn("w:tbl")}
        for table in tables:
            if any(parent.tag == qn("w:tbl") for parent in table.iterancestors()):
                continue
            rows = table.findall(qn("w:tr"))
            if not rows:
                continue
            cells = [row.findall(qn("w:tc")) for row in rows]
            width = len(cells[0])
            if not width or any(len(row) != width for row in cells):
                continue
            if any(True for _ in table.iter(qn("w:vMerge"))) or any(True for _ in table.iter(qn("w:gridSpan"))):
                continue
            if any(True for _ in table.iter(qn("w:gridBefore"))) or any(True for _ in table.iter(qn("w:gridAfter"))):
                continue
            if any(True for nested in table.iter(qn("w:tbl")) if nested is not table):
                continue
            # A row label belongs only to the immediately adjacent cell in
            # this confirmed rectangular, unmerged table. Multiple paragraphs
            # remain distinct units; no cross-paragraph auto replacement.
            horizontal_headers = set()
            for ri, row in enumerate(cells):
                for col in range(len(row)-1):
                    labels = row[col].findall(qn("w:p"))
                    if len(labels) != 1 or labels[0] not in by_para:
                        continue
                    label = self._paras[by_para[labels[0]]].text
                    if is_kz_id_header(label):
                        target = row[col+1].findall(qn("w:p"))
                        if len(target) == 1 and target[0] in by_para:
                            idx = by_para[target[0]]
                            value = self._paras[idx].text
                            # Первый ряд с другими заголовками остаётся вертикальным.
                            if not is_kz_id_header(value) and any(c.isdecimal() for c in value):
                                horizontal_headers.add((ri,col))
                                contexts[idx] = label
                    if is_address_header(label):
                        target = [para for para in row[col+1].findall(qn("w:p")) if para in by_para]
                        value = '\n'.join(self._paras[by_para[para]].text for para in target)
                        if ri == 0 and len(cells) > 1 and not address_value_evidence(value):
                            continue
                        horizontal_headers.add((ri,col))
                        first = True
                        for para in target:
                            idx = by_para[para]
                            if self._paras[idx].text.strip() and (first or address_value_evidence(self._paras[idx].text)):
                                contexts[idx] = label
                                first = False
            for col, header in enumerate(cells[0]):
                header_paras = header.findall(qn("w:p"))
                if len(header_paras) != 1 or header_paras[0] not in by_para:
                    continue
                label = self._paras[by_para[header_paras[0]]].text
                if is_address_header(label) and (0,col) not in horizontal_headers:
                    for row in cells[1:]:
                        first = True
                        for para in row[col].findall(qn("w:p")):
                            if para in by_para:
                                idx = by_para[para]
                                if self._paras[idx].text.strip() and (first or address_value_evidence(self._paras[idx].text)):
                                    contexts[idx] = label
                                    first = False
                elif is_person_header(label) or (is_kz_id_header(label) and (0,col) not in horizontal_headers):
                    for row in cells[1:]:
                        paras = row[col].findall(qn("w:p"))
                        if len(paras) == 1 and paras[0] in by_para:
                            contexts[by_para[paras[0]]] = label
        return contexts

    def read_address_regions(self) -> list[tuple[AddressRegion, ...] | None]:
        """Preserve paragraph units. Detect logical values crossing units.

        A multi-run paragraph is a contiguous value. A value spanning separate
        paragraphs needs a different restoration contract: no destructive
        joining, deletion or renumbering of those units in this version.
        """
        from docx.oxml.ns import qn
        units = self.read_units()
        contexts = self.read_contexts()
        cuts = self.read_boundaries()
        blocked = {}
        for i, context in enumerate(contexts):
            if not is_address_header(context) or not units[i].strip():
                continue
            parent = self._paras[i]._p.getparent()
            if parent is None:
                continue
            # Compare only contiguous paragraphs in the same XML parent,
            # never cells, headers, footers, or unrelated containers.
            indices = [i]
            for j in range(i+1,min(len(units),i+32)):
                if (self._paras[j]._p.getparent() is not parent or not units[j].strip()
                        or is_address_header(units[j])):
                    break
                indices.append(j)
            if len(indices)<2:
                continue
            prefix=context.strip().rstrip(':')+': '
            joined=prefix+'\n'.join(units[j] for j in indices)
            if len(joined)>4096:
                # Avoid unbounded virtual reconstruction of a document body.
                indices=indices[:2]
                joined=prefix+'\n'.join(units[j] for j in indices)
            ends=[]
            cursor=len(prefix)
            for j in indices:
                cursor+=len(units[j]); ends.append(cursor); cursor+=1
            for span in d_address(joined):
                if span.start < ends[0] < span.end:
                    for j,end in zip(indices,ends):
                        if span.end > (end-len(units[j])):
                            blocked[j]=context
            # Unsupported explicit tails after a known address still prevent
            # a clean result. Do not join units to create an editable range.
            following=units[indices[1]]
            independent=any(span.start==0 and span.end==len(following.strip()) for span in d_address(following))
            if address_value_evidence(units[i]) and address_continuation(following) and not independent:
                blocked[i]=context
                blocked[indices[1]]=context
        for i, unit in enumerate(units):
            if not is_address_header(unit):
                continue
            tables=[node for node in self._paras[i]._p.iterancestors() if node.tag==qn("w:tbl")]
            if tables and (len(tables)>1 or any(
                    any(True for _ in tables[0].iter(qn(tag)))
                    for tag in ("w:vMerge","w:gridSpan","w:gridBefore","w:gridAfter"))):
                blocked[i]=unit
        result=[]
        for i,(unit,context,breaks) in enumerate(zip(units,contexts,cuts)):
            if not unit:
                result.append(None)
                continue
            address_context=context if is_address_header(context) else ''
            if i in blocked:
                address_context=blocked[i]
            if not breaks and not address_context:
                result.append(None)
                continue
            limits=(0,*breaks,len(unit))
            result.append(tuple(AddressRegion(a,b,address_context if a==0 else '',i not in blocked,
                                                      'docx_multi_unit' if i in blocked else '')
                                for a,b in zip(limits,limits[1:])))
        return result

    def validate_run_layout(self, layout, *, masked: bool):
        """Verify run boundaries after the structural DOCX processing steps."""
        prefix = "masked" if masked else "original"
        records = _layout_records(layout, len(self._paras))
        for index, row in records.items():
            paragraph = self._paras[index]
            values = [run.text for run in _docx_runs(paragraph)]
            if ("".join(values) != paragraph.text or _run_digest(values) != row[prefix + "_sha256"]
                    or [len(x) for x in values] != row[prefix + "_lengths"]):
                raise ValueError("Форматирование DOCX изменилось после структурной обработки")

    def write_units(self, units: list[str], out_path: Path, *, scrub_properties: bool = True,
                    edits=None, capture_layout=None, restore_layout=None) -> Path:
        # Source DOCX remains untouched. Masked exports strip metadata; restored
        # exports may preserve legacy properties or reinsert originals from Vault.
        # The source metadata is NOT recreated by sequential text restoration.
        from .docx_metadata import remove_docx_properties
        import os
        import tempfile

        out_path = Path(out_path)
        if out_path.resolve() == self.path.resolve():
            raise ValueError("Нельзя перезаписывать исходный DOCX")
        if len(units) != len(self._paras) or (edits is not None and len(edits) != len(units)):
            raise ValueError("Количество фрагментов DOCX не совпадает")
        if capture_layout is not None and restore_layout is not None:
            raise ValueError("Нельзя одновременно сохранять и восстанавливать снимок runs")
        records = None if restore_layout is None else _layout_records(restore_layout, len(units))
        if capture_layout is not None:
            if capture_layout or edits is None:
                raise ValueError("Для снимка runs необходим пустой контейнер и точные правки")
            capture_layout.update(schema=1, units=len(units), rows=[])
        # Validate all plans before mutating anything. Linked section headers
        # can refer to the same XML paragraph more than once; apply it once.
        plans = {}
        for i, (para, new) in enumerate(zip(self._paras, units)):
            old = para.text
            row = records.get(i) if records is not None else None
            if row is not None:
                runs, values, result = _restore_run_plan(para, old, new, row)
            elif old != new:
                if records is not None:
                    raise ValueError("Отсутствует снимок изменённого абзаца DOCX")
                runs, values, result = _run_plan(para, old, new, edits[i] if edits is not None else None)
                if capture_layout is not None:
                    capture_layout["rows"].append({
                        "index": i, "original_sha256": _run_digest(values),
                        "masked_sha256": _run_digest(result),
                        "original_lengths": [len(x) for x in values],
                        "masked_lengths": [len(x) for x in result],
                    })
            else:
                continue
            if any(before != after and not _text_only_run(run)
                   for run, before, after in zip(runs, values, result)):
                raise ValueError("Правка затрагивает нетекстовый элемент run DOCX")
            if para._p in plans and plans[para._p][2] != result:
                raise ValueError("Неоднозначная правка общего колонтитула DOCX")
            plans[para._p] = (runs, values, result)
        for runs, values, result in plans.values():
            for run, before, after in zip(runs, values, result):
                if before != after:
                    run.text = after
        if self.read_units() != units:
            raise ValueError("Записанный текст DOCX не совпадает с ожидаемым")
        fd, name = tempfile.mkstemp(prefix='.docx_masked_', suffix='.docx',
                                    dir=str(out_path.parent))
        os.close(fd)
        staging = Path(name)
        try:
            self._doc.save(str(staging))
            if scrub_properties:
                return remove_docx_properties(staging, out_path)
            os.replace(staging, out_path)
            return out_path
        finally:
            staging.unlink(missing_ok=True)


# ------------------------------------------------------------------ pdf


class PdfAdapter(DocumentAdapter):
    suffixes = (".pdf",)
    writeback = False

    def __init__(self, path):
        super().__init__(path)
        import fitz
        self._fitz = fitz
        self._doc = fitz.open(str(self.path))

    def read_units(self) -> list[str]:
        return [page.get_text("text") for page in self._doc]

    def read_contexts(self) -> list[str]:
        # Do not infer address context across physical pages.
        return ["" if is_address_header(c) or is_kz_id_header(c) else c for c in super().read_contexts()]

    @staticmethod
    def _find_address_tables(page):
        """Использовать векторные границы, а не предположения layout.

        В новых PyMuPDF публичный метод может делегировать через **kwargs.
        Проверяем явный параметр делегата; старый API вызываем без keyword.
        Не повторяем вызов после исключения и не меняем глобальный layout.
        Неизвестная сигнатура обрабатывается существующим fail-closed.
        """
        from inspect import Parameter, signature

        find_tables = page.find_tables
        params = signature(find_tables).parameters
        if ("use_layout" not in params
                and any(p.kind == Parameter.VAR_KEYWORD for p in params.values())):
            from pymupdf import table
            params = signature(table.find_tables).parameters
        layout = params.get("use_layout")
        if layout is not None:
            if layout.kind not in (Parameter.POSITIONAL_OR_KEYWORD, Parameter.KEYWORD_ONLY):
                raise ValueError("Неподдерживаемая сигнатура PDF-геометрии")
            return find_tables(use_layout=False)
        if any(p.kind == Parameter.VAR_KEYWORD for p in params.values()):
            raise ValueError("Неподтверждённая сигнатура PDF-геометрии")
        return find_tables()

    @staticmethod
    def _exact_address_lines(page, text):
        """Use only streams whose concatenation equals the public text unit.

        Prefer RAWDICT character evidence; DICT is a fallback. Neither
        normalizes characters, includes images, or invents offsets.
        """
        import fitz
        for kind,flags in (('rawdict',fitz.TEXTFLAGS_RAWDICT),('dict',fitz.TEXTFLAGS_DICT)):
            lines = []
            for block in page.get_text(kind,flags=flags & ~fitz.TEXT_PRESERVE_IMAGES)['blocks']:
                if block['type'] != 0:
                    continue
                for line in block['lines']:
                    spans = [dict(span, text=span['text'] if kind == 'dict' else
                                  ''.join(c['c'] for c in span['chars'])) for span in line['spans']]
                    lines.append((dict(line,spans=spans), ''.join(span['text'] for span in spans)+'\n'))
            if ''.join(value for _,value in lines) == text:
                return lines
        return None

    @staticmethod
    def _address_cell_parts(line, value, cells, fitz, budget=None):
        """Refine a crossing line only with exact glyph/span cell membership.

        Adjacent cells require a real whitespace separator and a monotonic
        same-row transition. No inferred delimiter or split inside a word.
        """
        if line.get('wmode',0) != 0 or any(abs(x-y) > .001 for x,y in zip(line.get('dir',(1,0)),(1,0))):
            return [(value,None,False)]

        def membership(box):
            if budget is not None:
                budget[0] += max(1,len(cells))
                if budget[0] > 8_000_000:
                    raise ValueError("Превышен предел проверки адресной геометрии PDF")
            bbox = fitz.Rect(box)
            if bbox.is_empty:
                return None,False
            hit = [key for key, rect in cells.items() if not (rect & bbox).is_empty]
            contained = [key for key in hit if cells[key].contains(bbox)]
            reliable = not hit or (len(hit) == len(contained) == 1)
            return (contained[0] if reliable and contained else None, reliable)

        def partition(atoms):
            if not atoms or ''.join(t for t,_ in atoms)+'\n' != value:
                return None
            parts, pending = [], ''
            for text,box in atoms:
                if not text:
                    continue
                if text.isspace():
                    pending += text
                    continue
                key, ok = membership(box)
                if not ok:
                    return None
                if parts and key != parts[-1][1]:
                    prev = parts[-1][1]
                    if (prev is None or key is None or prev[:2] != key[:2] or prev >= key
                            or not (pending or parts[-1][0][-1:].isspace() or text[:1].isspace())):
                        return None
                    # Preserve the actual whitespace, not an inserted separator.
                    parts[-1] = (parts[-1][0]+pending,prev,True)
                    pending = ''
                    parts.append((text,key,True))
                elif parts:
                    parts[-1] = (parts[-1][0]+pending+text,key,True)
                    pending = ''
                else:
                    parts.append((pending+text,key,True))
                    pending = ''
            if not parts or not any(k is not None for _,k,_ in parts):
                return None
            t,k,ok = parts[-1]
            parts[-1] = (t+pending+'\n',k,ok)
            return parts

        key, reliable = membership(line['bbox'])
        if reliable:
            return [(value,key,True)]
        spans = line['spans']
        parts = partition([(span['text'],span['bbox']) for span in spans])
        if parts is None and all('chars' in span for span in spans):
            chars = [ch for span in spans for ch in span['chars']]
            if all(len(ch['c']) == 1 for ch in chars):
                parts = partition([(ch['c'],ch['bbox']) for ch in chars])
        return parts if parts is not None else [(value,None,False)]

    def _unruled_address_regions(self, page, text):
        """Detect obvious incompatible line order, not imaginary borderless cells."""
        from .detectors import _ADDRESS_FIELD_RE, address_geometry_prefixes
        if not (_ADDRESS_FIELD_RE.search(text) or any(address_geometry_prefixes(text)) or any(d_address(text))):
            return None
        lines = self._exact_address_lines(page,text)
        if lines is None:
            return (AddressRegion(0,len(text),reliable=False,geometry_reason="pdf_line_stream_mismatch"),)
        offsets=[0]; previous=None; cursor=0
        for line,value in lines:
            x0,y0,x1,y1=line['bbox']
            if previous is not None:
                px0,py0,px1,py1=previous
                height=max(y1-y0,py1-py0,1.0)
                # Same-row fragments, a jump to another column, a reversal
                # of reading order, or a distant block are not a line wrap.
                if abs(x0-px0)>max(25.0,2*height) or y0 < py0+height*.45 or y0-py1>3*height:
                    offsets.append(cursor)
            cursor+=len(value);previous=(x0,y0,x1,y1)
        offsets.append(len(text))
        if len(offsets)==2:
            return None
        regions=[]
        for a,b in zip(offsets,offsets[1:]):
            value=text[a:b].strip()
            # A label isolated by an unconfirmed horizontal/vertical jump
            # cannot establish the neighbouring text's field membership.
            isolated=is_address_header(value)
            regions.append(AddressRegion(a,b,value if isolated else '',not isolated,
                                         'pdf_unruled_header' if isolated else ''))
        return tuple(regions)

    def read_address_regions(self) -> list[tuple[AddressRegion, ...] | None]:
        """Use confirmed PDF table geometry without reordering extracted text.

        The dict line stream must match get_text("text") exactly. A line
        touching multiple cells or a non-contiguous cell is not safe for a
        single text replacement. Unknown layouts remain review-only.
        """
        from collections import Counter, defaultdict
        result = []
        fitz = self._fitz
        for page in self._doc:
            text = page.get_text("text")
            if not text:
                result.append(None)
                continue
            try:
                if page.rotation:
                    result.append((AddressRegion(0,len(text),reliable=False,
                                                 geometry_reason="pdf_unsupported_orientation"),))
                    continue
                # Avoid a table search on pages without any vector rules.
                # Borderless tables are not claimed as confirmed geometry.
                if not page.get_drawings():
                    result.append(self._unruled_address_regions(page,text))
                    continue
                tables = self._find_address_tables(page).tables
                if not tables:
                    result.append(self._unruled_address_regions(page,text))
                    continue
                cells = {}
                for ti, table in enumerate(tables):
                    for ri, row in enumerate(table.rows):
                        for ci, cell in enumerate(row.cells):
                            if cell is not None:
                                rect = fitz.Rect(cell)
                                if rect.is_empty:
                                    raise ValueError("Некорректная ячейка PDF")
                                cells[ti,ri,ci] = rect
                if not cells:
                    raise ValueError("Таблица PDF без подтверждённых ячеек")
                lines = self._exact_address_lines(page,text)
                if lines is None:
                    result.append((AddressRegion(0,len(text),reliable=False,
                                                 geometry_reason="pdf_line_stream_mismatch"),))
                    continue
                groups = []
                cell_text = defaultdict(list)
                offset = 0
                budget = [0]
                for line, value in lines:
                    for part,key,reliable in self._address_cell_parts(line,value,cells,fitz,budget):
                        if key is not None:
                            cell_text[key].append(part)
                        end = offset + len(part)
                        if groups and groups[-1][2:] == (key, reliable):
                            groups[-1] = (groups[-1][0], end, key, reliable)
                        else:
                            groups.append((offset, end, key, reliable))
                        offset = end
                if offset != len(text):
                    raise ValueError("Поток частей PDF не совпадает с исходным текстом")
                counts = Counter(key for _, _, key, _ in groups if key is not None)
                horizontal_headers = {key for key, values in cell_text.items()
                                      if counts[key] == 1 and is_address_header(''.join(values).strip())
                                      and (key[0],key[1],key[2]+1) in cells
                                      and address_value_evidence(''.join(cell_text.get((key[0],key[1],key[2]+1),())))}
                regions = []
                for a, b, key, reliable in groups:
                    context = ""
                    if key is not None:
                        ti, ri, ci = key
                        neighbours = [(ti, ri, ci-1)] if ci and (ti,ri,ci-1) in horizontal_headers else []
                        if ri and (ti,0,ci) not in horizontal_headers:
                            neighbours.append((ti, 0, ci))
                        for neighbour in neighbours:
                            label = ''.join(cell_text.get(neighbour, ())).strip()
                            if counts[neighbour] == 1 and is_address_header(label):
                                context = label
                                break
                        reliable &= counts[key] == 1
                    reason = ("pdf_interleaved_cell" if key is not None else
                              "pdf_line_intersects_cells") if not reliable else ""
                    regions.append(AddressRegion(a,b,context,reliable,reason))
                result.append(tuple(regions))
            except Exception:
                # No guessed offsets and no automatic address replacement
                # on a page whose table geometry cannot be mapped exactly.
                result.append((AddressRegion(0,len(text),reliable=False,
                                             geometry_reason="pdf_table_geometry_error"),))
        return result

    def plain_text(self) -> str:
        parts = []
        for i, page in enumerate(self._doc, 1):
            parts.append(f"\n\n--- страница {i} ---\n{page.get_text('text')}")
        return "".join(parts).strip()

    def write_units(self, units: list[str], out_path: Path) -> Path:
        """PDF не пересобирается — сохраняем замаскированный текст рядом."""
        target = out_path.with_suffix(".txt") if out_path.suffix.lower() == ".pdf" else out_path
        with target.open("w",encoding="utf-8",newline="") as stream:
            stream.write("\n\n".join(units))
        return target

    def redact(self, replacements: list[tuple[str, str]], out_path: Path,
               link_snapshot: dict[str, Any] | None = None,
               files_snapshot: dict[str, Any] | None = None,
               notes_snapshot: dict[str, Any] | None = None) -> Path:
        """Вымарывание текста, метаданных и внешних URI-аннотаций PDF."""
        for page in self._doc:
            for original, tag in replacements:
                original = original.strip()
                if len(original) < 3:
                    continue
                for rect in page.search_for(original, quads=False):
                    page.add_redact_annot(rect, text=tag, fontsize=8,
                                          fill=(0.94, 0.94, 0.94))
            page.apply_redactions()
        from .pdf_embedded import save_redacted_pdf_without_attachments
        if link_snapshot is None or files_snapshot is None or notes_snapshot is None:
            raise ValueError('Для PDF-экспорта требуются снимки ссылок и вложений в Vault')
        return save_redacted_pdf_without_attachments(self._doc, out_path, link_snapshot, files_snapshot, notes_snapshot)


# ------------------------------------------------------------- rtf/doc (macOS)


class TextutilAdapter(DocumentAdapter):
    """.rtf / .doc через системный textutil (только чтение)."""
    suffixes = (".rtf", ".doc", ".odt", ".wordml")
    writeback = False

    def read_units(self) -> list[str]:
        if not shutil.which("textutil"):
            raise UnsupportedFormat(
                f"{self.path.suffix}: нужен textutil (macOS) или конвертация в .docx")
        res = subprocess.run(["textutil", "-convert", "txt", "-stdout", str(self.path)],
                             capture_output=True, check=True)
        return [res.stdout.decode("utf-8", errors="replace")]

    def write_units(self, units: list[str], out_path: Path) -> Path:
        target = out_path.with_suffix(".txt")
        target.write_text(units[0], encoding="utf-8")
        return target


# ------------------------------------------------------------------ фабрика

_ADAPTERS: tuple[type[DocumentAdapter], ...] = (
    DocxAdapter, XlsxAdapter, PdfAdapter, CsvAdapter, JsonAdapter,
    HtmlAdapter, TextutilAdapter, PlainTextAdapter,
)


def open_document(path: str | Path) -> DocumentAdapter:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(p)
    suffix = p.suffix.lower()
    for cls in _ADAPTERS:
        if suffix in cls.suffixes:
            return cls(p)
    # неизвестное расширение: пробуем как текст, если файл декодируется
    try:
        p.read_text(encoding="utf-8")
        return PlainTextAdapter(p)
    except UnicodeDecodeError as exc:
        raise UnsupportedFormat(
            f"не умею читать {suffix or 'файл без расширения'}: {p.name}. "
            "Поддержано: txt/md/html/json/csv/tsv/xlsx/docx/pdf/rtf/doc") from exc


def supported_formats() -> list[str]:
    out: list[str] = []
    for cls in _ADAPTERS:
        out.extend(cls.suffixes)
    return sorted(set(out))


def recheck_pdf_address_geometry(path: str | Path, masked_units: list[str], vault, *,
                                 source_sha256: str, unit_index: int,
                                 confirmed_review_id: str | None = None,
                                 reviewed_whole_unit: bool = False,
                                 prior_geometry_warning: bool = False,
                                 project_id: str | None = None,
                                 reviewed_non_address_ranges: tuple[tuple[int,int], ...] = ()):
    """Re-read the exact original PDF, then revalidate its address geometry.

    File bytes, extraction and layout come from one immutable local snapshot.
    Caller still validates project binding, manual selections, and all other
    structural/egress gates; no file or Vault is modified by this operation.
    """
    import hashlib
    import fitz
    from .masker import recheck_address_geometry
    source = Path(path)
    if source.suffix.lower() != '.pdf':
        raise ValueError("Геометрия: требуется исходный PDF")
    data = source.read_bytes()
    if hashlib.sha256(data).hexdigest() != source_sha256:
        raise ValueError("Геометрия: исходный PDF изменился после проверки")
    with fitz.open(stream=data,filetype='pdf') as pdf:
        adapter = PdfAdapter.__new__(PdfAdapter)
        DocumentAdapter.__init__(adapter,source)
        adapter._fitz,adapter._doc = fitz,pdf
        return recheck_address_geometry(adapter.read_units(),masked_units,vault,
                                        address_regions=adapter.read_address_regions(),
                                        unit_index=unit_index,source_sha256=source_sha256,
                                        confirmed_review_id=confirmed_review_id,
                                        reviewed_whole_unit=reviewed_whole_unit,
                                        prior_geometry_warning=prior_geometry_warning,
                                        project_id=project_id,
                                        reviewed_non_address_ranges=reviewed_non_address_ranges)

"""Форматированный обезличенный файл для локального испытания MVP.

Не объявляет выход безопасным для внешней передачи. Использует существующий
Vault и ручные решения; сверяет исходник, каждый фрагмент и выходной файл.
"""
from collections import defaultdict, deque
import csv
import os
import tempfile
from pathlib import Path

from pii_shield import MaskConfig, Vault, mask_units
from pii_shield.documents import open_document, DocxAdapter, CsvAdapter
from pii_shield.tags import STRICT_TAG_RE, TAG_RE, tag_key

from .engine import (EngineIssue, fingerprint, CURRENT_ADAPTERS, read_document_bytes,
                     parse_document_snapshot, open_office_snapshot)
from .formatted_restore import FORMATS, _csv_rows
from .manual_review import decisions_of, effective_analysis, _manual_mask, _candidate_spans
from .review import checked_unverified_draft
from .token_restore import source_token_spans


def _check_exact_roundtrip(original, masked, vault):
    if len(original) != len(masked):
        raise EngineIssue("Изменилось количество абзацев или ячеек.")
    queues = defaultdict(deque)
    for occurrence in vault.occurrences:
        queues[occurrence["tag"]].append(occurrence["original"])

    def restore(match):
        tag = match.group()
        m = TAG_RE.fullmatch(tag)
        if m is None:
            raise EngineIssue("Нераспознанный псевдоним в маске.")
        key = tag_key(m.group("label"), m.group("n"))
        if key not in vault.entities or tag != vault.rendered(key) or not queues[key]:
            raise EngineIssue("Лишний, чужой или повреждённый псевдоним в маске.")
        return queues[key].popleft()

    for old, new in zip(original, masked):
        if source_token_spans(old):
            raise EngineIssue("В оригинале уже имеются псевдонимы. Требуется отдельная проверка.")
        if STRICT_TAG_RE.sub(restore, new) != old:
            raise EngineIssue("Невозможно подтвердить точную обратимость фрагмента.")
    if any(queues.values()):
        raise EngineIssue("При записи потеряны вхождения псевдонимов.")


def _saved_masked_units(original, masked, vault):
    """Перенос сохранённой маски по точным границам исходных единиц.
    
    Границы считаются в восстановленном тексте; замена через границу
    абзаца/ячейки не переносится в форматированный документ.
    """
    joined = "\n".join(original)
    _check_exact_roundtrip([joined], [masked], vault)
    boundaries = []
    pos = 0
    for unit in original:
        boundaries.extend((pos, pos + len(unit)))
        pos += len(unit) + 1
    mapped = {}
    i = 0
    shift = 0
    queues = defaultdict(deque)
    for occurrence in vault.occurrences:
        queues[occurrence["tag"]].append(occurrence["original"])
    for match in STRICT_TAG_RE.finditer(masked):
        parsed = TAG_RE.fullmatch(match.group())
        key = tag_key(parsed.group("label"), parsed.group("n"))
        start = match.start() + shift
        end = start + len(queues[key].popleft())
        while i < len(boundaries) and boundaries[i] <= start:
            mapped[boundaries[i]] = boundaries[i] - shift
            i += 1
        if i < len(boundaries) and boundaries[i] < end:
            raise EngineIssue("Псевдоним пересекает границу абзаца или ячейки.")
        shift += end - start - len(match.group())
    while i < len(boundaries):
        mapped[boundaries[i]] = boundaries[i] - shift
        i += 1
    units = [masked[mapped[a]:mapped[b]] for a,b in zip(boundaries[::2],boundaries[1::2])]
    if "\n".join(units) != masked:
        raise EngineIssue("Сохранённая маска не соответствует структуре исходника.")
    _check_exact_roundtrip(original, units, vault)
    return units


def _masked_units(source, project, effective):
    """Единственный точный перенос сохранённой маски; не пересканируем."""
    return _saved_masked_units(source["units"], effective["masked"],
                               Vault.from_dict(effective["vault"]))


def save_formatted_mask(project, engine, target, store_root):
    """Новая копия для локального теста. Никаких изменений оригинала/Vault."""
    mask, issues = checked_unverified_draft(project, engine, allow_clean=True)
    source = project["source"]
    effective, _ = effective_analysis(project)
    vault = Vault.from_dict(effective["vault"])
    fmt = source["format"]
    target = Path(target)
    if fmt not in FORMATS or target.suffix.lower() != fmt:
        raise EngineIssue("Нужен исходный формат DOCX, XLSX, MD, CSV или TXT.")
    if not target.parent.is_dir():
        raise EngineIssue("Каталог назначения не существует.")
    resolved = target.resolve()
    if resolved.is_relative_to(Path(store_root).resolve()):
        raise EngineIssue("Нельзя записывать документ внутрь локального хранилища.")
    for record in (source, project.get("answer") or {}):
        if record.get("path") and resolved == Path(record["path"]).resolve():
            raise EngineIssue("Нельзя перезаписывать оригинал или ответ.")
    if target.exists():
        raise EngineIssue("Выходной файл уже существует.")
    if not vault.entities:
        raise EngineIssue("Для первого теста нужен хотя бы один псевдоним.")

    with tempfile.TemporaryDirectory(prefix=".pii-mask-", dir=target.parent) as folder:
        root = Path(folder)
        source_path = Path(source["path"])
        raw = read_document_bytes(source_path)
        if fingerprint(raw) != source["sha256"]:
            raise EngineIssue("Оригинал изменился после проверки.")
        fresh = parse_document_snapshot(source_path, raw)
        # Контексты старого детектора не являются частью текста и не
        # нужны для точного переноса сохранённой маски. Новые снимки
        # по-прежнему проверяют все структурные метаданные.
        keys = ("text", "units", "sha256", "format")
        if "address_regions" in source:
            keys += ("contexts", "boundaries", "address_regions")
        for key in keys:
            if fresh.get(key) != source.get(key):
                raise EngineIssue("Исходник не совпадает с сохранёнными данными.")
        output = root / ("masked" + fmt)
        if fmt in {".md", ".txt"}:
            _check_exact_roundtrip([source["text"]], [mask], vault)
            encoding = "utf-8-sig" if raw.startswith(b"\xef\xbb\xbf") else "utf-8"
            output.write_bytes(mask.encode(encoding))
            if output.read_bytes().decode(encoding) != mask:
                raise EngineIssue("Не удалось подтвердить записанный текст.")
        elif fmt == ".csv":
            delimiter = CsvAdapter._sniff(source["text"])
            original = _csv_rows(source["text"], delimiter)
            rows = _csv_rows(mask, delimiter)
            if [len(r) for r in original] != [len(r) for r in rows]:
                raise EngineIssue("Замена затронула структуру CSV.")
            _check_exact_roundtrip(
                [c for r in original for c in r], [c for r in rows for c in r], vault
            )
            with output.open("w", encoding="utf-8-sig", newline="") as out:
                csv.writer(out, delimiter=delimiter).writerows(rows)
            if _csv_rows(output.read_bytes().decode("utf-8-sig"), delimiter) != rows:
                raise EngineIssue("После записи CSV изменилась структура.")
        else:
            units = _masked_units(fresh, project, effective)
            doc = open_office_snapshot(source_path, raw)
            if fmt == ".xlsx":
                # Не переносим тексты комментариев, авторов и адреса
                # гиперссылок. Меняется только временная выходная копия.
                from openpyxl.packaging.core import DocumentProperties
                from .document_audit import audit_document
                source_audit = audit_document(source_path, raw, fresh["text"])
                source_kinds = {x["kind"] for x in source_audit["findings"]}
                if source_audit["status"] == "FAILED" or "audit:xlsx-external" in source_kinds or doc._wb._external_links:
                    raise EngineIssue("XLSX: внешние связи, подключения или непроверенный контейнер.")
                for cell, old, new in zip(doc._cells, fresh["units"], units):
                    if old != new and cell.data_type == "f":
                        raise EngineIssue("Обезличивание затрагивает формулу Excel.")
                for sheet in doc._wb.worksheets:
                    # Включая пустые ячейки с комментариями.
                    for cell in list(sheet._cells.values()):
                        if getattr(cell, "comment", None) is not None:
                            cell.comment = None
                        if getattr(cell, "hyperlink", None) is not None:
                            cell.hyperlink = None
                doc._wb.properties = DocumentProperties()
            if fmt == ".docx" and engine.partial_restoration:
                from .docx_format import write_docx_units
                from .exact_edits import mask_edits
                plans=mask_edits(fresh["units"],units,vault)
                written = write_docx_units(doc, units, output,edits=plans)
            else:
                written = doc.write_units(units, output)
            if Path(written).resolve() != output.resolve():
                raise EngineIssue("Неожиданный файл от адаптера.")
            reread = open_office_snapshot(output, read_document_bytes(output))
            if reread.read_units() != units:
                raise EngineIssue("После записи потеряны текстовые единицы.")
            if fmt == ".xlsx":
                if [(c.parent.title, c.coordinate) for c in doc._cells] != [
                    (c.parent.title, c.coordinate) for c in reread._cells
                ]:
                    raise EngineIssue("После записи изменились координаты ячеек.")
                # Независимая повторная проверка физического ZIP/XML,
                # а не только объектов openpyxl. Не выдаём остаточные ссылки.
                report = audit_document(output, read_document_bytes(output), "\n".join(units))
                forbidden = {"audit:failed", "audit:xlsx-comments", "audit:xlsx-links",
                             "audit:office-external", "audit:xlsx-external"}
                if report["status"] == "FAILED" or forbidden.intersection(x["kind"] for x in report["findings"]):
                    raise EngineIssue("Не удалось подтвердить очистку комментариев и ссылок XLSX.")
        if fingerprint(read_document_bytes(source_path)) != source["sha256"]:
            raise EngineIssue("Оригинал изменился до публикации результата.")
        if os.name == "nt":
            os.rename(output, target)
        else:
            os.link(output, target)
    return target

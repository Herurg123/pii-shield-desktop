"""Локальная диагностика подозрений и явно непроверенный текстовый черновик.

Не выдаёт статус безопасного обезличивания. Не имеет сетевых операций.
"""
from __future__ import annotations

import re
import csv
import io
from dataclasses import asdict
from pathlib import Path

from pii_shield import MaskConfig, verify, verify_units, Vault
from pii_shield.masker import Finding, _project_address_regions
from pii_shield.detectors import AddressRegion
from pii_shield import detectors as det
from .token_restore import source_token_spans
from .engine import EngineIssue, PublicDocsMaskedProbe, CURRENT_ADAPTERS, is_readable, fingerprint, validate_scope, read_document_bytes

_CARD_LIKE = re.compile(r"(?<!\d)(?:\d{4}[ \-]){3}\d{4}(?!\d)")
_CARD_CONTEXT = re.compile(r"карт[ауыое]|card|visa|mastercard|мир", re.IGNORECASE)
_EXPLANATIONS = {
    "card-like:unchecked": "Похоже на номер карты, возможна неверная контрольная сумма: проверьте вручную.",
    "paranoid:long-digit-run": (
        "Семь и более цифр подряд: возможный реквизит или номер документа. "
        "Может оказаться обычным числом; проверьте вручную."
    ),
    "paranoid:phone-like": "Последовательность похожа на телефон. Проверьте, требуется ли её скрыть.",
    "paranoid:email-like": "В тексте остался адрес электронной почты.",
    "paranoid:address-field": "В поле адреса остался подозрительный фрагмент. Проверьте вручную.",
    "paranoid:address-geometry": "Границы адресного поля не подтверждены структурой документа. Требуется проверка; замена всего блока запрещена.",
    "paranoid:address-ambiguous": "Границы адресного поля неоднозначны. Требуется проверка; замена всего блока запрещена.",
    "paranoid:person-boundary": "Границы ФИО не подтверждены. Сравните с исходником; скрывайте только отдельные открытые части ФИО.",
    "paranoid:docx-email-boundary": "Email пересекает структурный разрыв DOCX. Требуется проверка.",
    "paranoid:address-tail": "Возможное продолжение адреса. Проверьте вручную, не скрывайте автоматически обычный текст.",
    "EMAIL": "Обнаружен адрес электронной почты без замены.",
    "PHONE": "Обнаружен телефоноподобный номер без замены.",
    "PERSON": "Обнаружено возможное ФИО без замены.",
    "ORG": "Обнаружено возможное название организации без замены.",
    "ORG_AMBIGUOUS": "Неоднозначное название или кавычки организации. Проверьте полное название вручную.",
    "ADDRESS": "Обнаружен возможный адрес без замены.",
    "IP": "Обнаружен IP-адрес без замены.",
    "CARD": "Обнаружен возможный номер карты без замены.",
    "INN": "Обнаружен возможный ИНН без замены.",
    "IIN": "Обнаружен явно обозначенный ИИН (ЖСН) Казахстана без замены.",
    "BIN": "Обнаружен явно обозначенный БИН (БСН) Казахстана без замены.",
    "KZ_ID_UNRESOLVED": "Реквизит Казахстана требует проверки: точные границы или тип не подтверждены. Не игнорируйте предупреждение.",
    "KZ_ORG_UNRESOLVED": "Границы названия организации Казахстана не подтверждены. Сравните с оригиналом и проверяйте отдельно открытые части.",
    "KPP": "Обнаружен возможный КПП без замены.",
    "OGRN": "Обнаружен возможный ОГРН без замены.",
    "URL": "В тексте осталась ссылка, которая может раскрыть сведения.",
}


DRAFT_WARNING = (
    "ВНИМАНИЕ: НЕПРОВЕРЕННЫЙ ЧЕРНОВИК.\n"
    "В тексте МОГУТ оставаться фрагменты, потенциально раскрывающие данные.\n"
    "НЕ ПЕРЕДАВАТЬ ВО ВНЕШНИЕ НЕЙРОСЕТИ до проверки и исправления.\n"
    "============================================================\n\n"
)


def _review_line(text, pos):
    """Физическая строка только для визуального ориентира."""
    if not text or not isinstance(pos, int) or not 0 <= pos <= len(text):
        return None
    pos = min(pos, len(text)-1)
    if text[pos] in "\r\n" and pos:
        pos -= 1
        if text[pos] == "\r" and pos:
            pos -= 1
    a = text.rfind("\n", 0, pos) + 1
    b = text.find("\n", pos)
    if b < 0:
        b = len(text)
    while a < b and text[a].isspace():
        a += 1
    while b > a and text[b-1].isspace():
        b -= 1
    return (a,b) if a < b else None


def _address_navigation(unit, kind, position, *, known_unit, regions=None):
    """Навигация, не план замены. Не искать пустое value в тексте.

    position от verify относится к текущей маске. Для геометрии position=0
    означает предупреждение о фрагменте/странице, а не адрес в начале.
    """
    if not kind.startswith("paranoid:address-") or not unit:
        return [], ""
    if kind == "paranoid:address-ambiguous" or (isinstance(position, int) and position > 0):
        line = _review_line(unit, position)
        if line:
            return [line], "anchor"
    if not known_unit:
        return [], ""
    # Эти диапазоны не участвуют ни в разрешении замены, ни в сохранении.
    # При неподтверждённой геометрии показываем только строки-ориентиры,
    # не склеиваем ячейки и не выдаём их за точные границы адреса.
    points = []
    for region in regions or ():
        if region.context:
            points.append(region.start)
    for start, _, _, _ in det.address_fields(unit):
        points.append(start)
    points.extend(s.start for s in det.d_address(unit))
    offset = 0
    for line in unit.splitlines(keepends=True):
        if det.is_address_header(line.strip()):
            points.append(offset)
        offset += len(line)
    hints = sorted(set(line for p in points if (line := _review_line(unit, p))))
    if hints:
        return hints, "hints"
    # The first word of the page is not evidence of an address.
    return [], "unit"


def inspect_masked(text: str, *, findings=None, units=None, structural=(), regions=None, person_hints=None) -> list[dict]:
    """Точные диапазоны движка; предупреждение без диапазона не заменяем."""
    cfg = MaskConfig()
    cfg.enable("URL")
    if findings is None:
        findings = verify(text, cfg=cfg, paranoid=True)
    offsets = []
    if units is not None:
        if "\n".join(units) != text:
            raise EngineIssue("Фрагменты проверки не соответствуют маске.")
        pos = 0
        for unit in units:
            offsets.append(pos)
            pos += len(unit) + 1
    issues = []
    seen = set()
    tokens = source_token_spans(text)
    def add(kind, value, position, length, replaceable, *, structure=False, unit_index=None,
            navigation=(), navigation_kind="", navigation_anchor=None, diagnostic=None):
        signature = (kind, position, length, value, structure, unit_index, tuple(navigation), navigation_anchor, repr(diagnostic))
        if signature in seen:
            return
        seen.add(signature)
        issues.append({
            "kind": kind, "value": value, "position": position, "length": length,
            "replaceable": replaceable, "structural": structure, "unit_index": unit_index,
            "navigation": [list(span) for span in navigation], "navigation_kind": navigation_kind,
            "navigation_anchor": navigation_anchor,
            "reason": _EXPLANATIONS.get(kind,
                "Движок обнаружил возможные идентифицирующие данные. Проверьте вручную."),
        })
        if diagnostic is not None:
            issues[-1]["geometry_diagnostic"] = diagnostic
    for finding in findings:
        kind = "card-like:unchecked" if finding.kind == "paranoid:card-like" else finding.kind
        value = finding.value
        index = finding.unit_index
        unit = text
        offset = 0
        if index is not None:
            if units is None or not 0 <= index < len(units):
                raise EngineIssue("Некорректный индекс фрагмента проверки.")
            unit, offset = units[index], offsets[index]
        a, b = finding.position, finding.end
        if kind in {"KZ_ID_UNRESOLVED", "KZ_ORG_UNRESOLVED"}:
            # value — служебное пояснение, а не найденный исходный текст.
            # Даже буквальное совпадение не является диапазоном замены.
            line = _review_line(unit, a) if finding.coordinate_space in (None, "current") else None
            hints = [(line[0] + offset, line[1] + offset)] if line else []
            add(kind, value, 0, 0, False, structure=True, unit_index=index,
                navigation=hints, navigation_kind="anchor" if hints else ("unit" if index is not None else ""),
                navigation_anchor=offset if index is not None and not hints else None)
            continue
        exact = (isinstance(a, int) and isinstance(b, int) and
                 0 <= a < b <= len(unit) and bool(value) and unit[a:b] == value)
        if not exact:
            if finding.replaceable:
                raise EngineIssue("Движок вернул неподтверждённый диапазон.")
            if kind == "paranoid:person-boundary":
                hints = []
                if finding.coordinate_space == "current":
                    for start, end in finding.diagnostic_ranges:
                        if not (type(start) is int and type(end) is int and 0 <= start < end <= len(unit)):
                            raise EngineIssue("Некорректный диапазон проверки ФИО.")
                        hints.append((start + offset, end + offset))
                add(kind, value, 0, 0, False, structure=True, unit_index=index,
                    navigation=hints, navigation_kind="diagnostic" if hints else ("unit" if index is not None else ""),
                    navigation_anchor=offset if index is not None else None, diagnostic=asdict(finding))
                continue
            if kind == "paranoid:address-geometry" and finding.geometry_status:
                # The engine's coordinate spaces are not interchangeable.
                # A nonempty diagnostic interval is a cue, never an edit.
                hints = []
                if finding.coordinate_space == "current":
                    for start, end in finding.diagnostic_ranges:
                        if not (type(start) is int and type(end) is int
                                and 0 <= start < end <= len(unit)):
                            raise EngineIssue("Некорректный диапазон геометрии.")
                        hints.append((start+offset,end+offset))
                add(kind, value, 0, 0, False, unit_index=index, navigation=hints,
                    navigation_kind="diagnostic" if hints else ("unit" if index is not None else ""),
                    navigation_anchor=offset if index is not None else None,
                    diagnostic=asdict(finding))
                continue
            # Legacy review-only findings may have a verified start and
            # literal fragment, but no authoritative end. Highlight that
            # fragment only as navigation; never invent an editable range,
            # search other occurrences, or include existing pseudonyms.
            cue_end = a + len(value) if isinstance(a, int) and isinstance(value, str) else -1
            if (b is None and isinstance(a, int) and isinstance(value, str)
                    and value.strip() and 0 <= a < cue_end <= len(unit)
                    and unit[a:cue_end] == value
                    and not any(a+offset < y and x < cue_end+offset for x,y in tokens)):
                hints, nav_kind = [(a,cue_end)], "literal"
            else:
                hints, nav_kind = _address_navigation(
                    unit, kind, a, known_unit=index is not None,
                    regions=regions[index] if regions is not None and index is not None else None)
            add(kind, value, 0, 0, False, unit_index=index,
                navigation=[(x+offset,y+offset) for x,y in hints],
                navigation_kind=nav_kind,
                navigation_anchor=offset if nav_kind == "unit" else None)
            continue
        a, b = a + offset, b + offset
        allowed = finding.replaceable and not any(a < y and x < b for x,y in tokens)
        add(kind, value, a, b-a, allowed, unit_index=index)
    for raw in structural:
        # Координаты относятся к оригиналу, а не к текущей маске.
        index = raw.get("unit_index")
        hints, nav_kind = [], ""
        if units is not None and isinstance(index, int) and 0 <= index < len(units):
            if raw["kind"] == "paranoid:person-boundary":
                # Source coordinates are never used directly in the mask.
                key = (index, tuple(tuple(span) for span in raw.get("diagnostic_ranges", ())))
                hints = (person_hints or {}).get(key, [])
                nav_kind = "diagnostic" if hints else "unit"
            elif raw.get("geometry_status"):
                # Structural/source intervals may NOT highlight current text.
                nav_kind = "unit"
            else:
                local, nav_kind = _address_navigation(
                    units[index], raw["kind"], 0, known_unit=True,
                    regions=regions[index] if regions is not None else None)
                hints = [(a+offsets[index], b+offsets[index]) for a,b in local]
        add(raw["kind"], raw.get("value", ""), 0, 0, False, structure=True,
            unit_index=index, navigation=hints, navigation_kind=nav_kind,
            navigation_anchor=offsets[index] if nav_kind == "unit" else None,
            diagnostic=raw if raw.get("geometry_status") or raw["kind"] == "paranoid:person-boundary" else None)
    for match in _CARD_LIKE.finditer(text):
        context = text[max(0, match.start() - 100):match.start()]
        if not _CARD_CONTEXT.search(context):
            continue
        a,b = match.span()
        if any(a < y and x < b for x,y in tokens):
            continue
        add("card-like:unchecked", match.group(0), a, b-a, False)
    return sorted(issues, key=lambda item: (item["position"], item["kind"], item["length"]))


PERSON_BOUNDARY = "paranoid:person-boundary"


def recheck_person_source(source, analysis, text, vault, *, physical=True):
    """Проверка исходных границ ФИО; не изменяет исходник, Vault или журнал.

    Ошибка не снимает исходное предупреждение. Только текущий адаптер:
    старые проекты не получают новое разрешение на основе иных метаданных.
    """
    prior = [x for x in analysis.get("boundary_residual", []) if x.get("kind") == PERSON_BOUNDARY]
    if not prior or vault.meta.get("adapter") not in CURRENT_ADAPTERS:
        return None
    from pii_shield import recheck_person_boundaries
    from .engine import load_document, recognition_metadata, ScopedDocsMaskedProbe
    from .formatted_export import _saved_masked_units
    from .exact_edits import mask_edits
    if (vault.meta.get("project_id") != analysis.get("project_id")
            or vault.meta.get("source_sha256") != source.get("sha256")
            or analysis.get("source_sha256") != source.get("sha256")
            or vault.meta.get("engine_commit") != ScopedDocsMaskedProbe.engine_commit
            or analysis.get("engine_commit") != vault.meta.get("engine_commit")
            or analysis.get("engine_adapter") != vault.meta.get("adapter")):
        raise EngineIssue("Не подтверждена привязка проверки ФИО.")
    validate_scope(vault.meta)
    fresh = load_document(source["path"])
    for key in ("sha256", "format", "text", "units", "contexts", "boundaries", "address_regions"):
        if key not in source or fresh.get(key) != source.get(key):
            raise EngineIssue("Исходный снимок проверки ФИО изменился.")
    units = fresh["units"]
    if not isinstance(units, list) or not units:
        raise EngineIssue("Нет подтверждённых исходных фрагментов ФИО.")
    meta = recognition_metadata(fresh)
    current = _saved_masked_units(units, text, vault)
    plans = mask_edits(units, current, vault)
    kw = dict(meta, source_sha256=fresh["sha256"], project_id=analysis["project_id"])
    # Перепроверяем, что сохранённая диагностика воспроизводится в исходнике.
    baseline = recheck_person_boundaries(units, units, Vault(), **kw)
    for record in prior:
        i = record.get("unit_index")
        if type(i) is not int or not 0 <= i < len(units) or record.get("coordinate_space") != "source":
            raise EngineIssue("Не подтверждены координаты исходного предупреждения ФИО.")
        ranges = record.get("diagnostic_ranges", ())
        if not ranges:
            raise EngineIssue("Отсутствуют исходные диапазоны ФИО.")
        known = [r for f in baseline if f.unit_index == i for r in f.diagnostic_ranges]
        for lo, hi in ranges:
            if not (type(lo) is int and type(hi) is int and 0 <= lo < hi <= len(units[i])
                    and all(not units[i][p].isalnum() or any(a <= p < b for a,b in known)
                            for p in range(lo, hi))):
                raise EngineIssue("Не воспроизведено исходное предупреждение ФИО.")
    remaining = recheck_person_boundaries(units, current, vault, **kw)
    # Сохранённые ручные замены сверяем с исходной геометрией отдельно
    # от механического replay. Первоначальные автоматические правки не меняем.
    if physical and fresh["format"] == ".pdf":
        base_vault = Vault.from_dict(analysis["vault"])
        base = _saved_masked_units(units, analysis["masked"], base_vault)
        base_plans = mask_edits(units, base, base_vault)
        requested = []
        offset = 0
        for i, unit in enumerate(units):
            known = {(a,b) for a,b,_ in base_plans[i]}
            evidence = [r for f in baseline if f.unit_index == i for r in f.diagnostic_ranges]
            requested.extend((offset+a, offset+b) for a,b,_ in plans[i]
                             if (a,b) not in known and any(a<y and x<b for x,y in evidence))
            offset += len(unit)+1
        if requested:
            from .pdf_layout import extract_layout, group_cell_lines
            data = read_document_bytes(fresh["path"])
            if fingerprint(data) != fresh["sha256"]:
                raise EngineIssue("Исходный PDF изменился.")
            pages = extract_layout(data, units)
            if any("\n" in fresh["text"][a:b] for a,b in requested):
                pages = group_cell_lines(pages, fresh["text"])
            lines = [line for page in pages for line in page.lines]
            if any(not any(line.start <= a < b <= line.end for line in lines) for a,b in requested):
                raise EngineIssue("Не подтверждены физические границы ручной правки ФИО.")
    if fingerprint(read_document_bytes(fresh["path"])) != fresh["sha256"]:
        raise EngineIssue("Исходный файл изменился во время проверки ФИО.")
    hints = {}
    records = []
    for finding in remaining:
        raw = asdict(finding)
        i = finding.unit_index
        offset = sum(len(u)+1 for u in current[:i])
        navigation = []
        for a,b in finding.diagnostic_ranges:
            if any(a<y and x<b for x,y,_ in plans[i]):
                raise EngineIssue("Диагностика ФИО пересекает псевдоним.")
            shift = sum(len(tag)-(y-x) for x,y,tag in plans[i] if y<=a)
            lo,hi = a+shift,b+shift
            if not (0 <= lo < hi <= len(current[i]) and current[i][lo:hi] == units[i][a:b]):
                raise EngineIssue("Не подтверждены координаты подсказки ФИО.")
            navigation.append((lo+offset,hi+offset))
        hints[(i, tuple(finding.diagnostic_ranges))] = navigation
        records.append(raw)
    return records, hints


def csv_kz_review(source, text):
    """Дополнительный контроль явных столбцов CSV, без изменения сырого CSV.

    GUI сохраняет исходные разделители, кавычки и переносы строк, поэтому
    плоский маскер не всегда видит заголовок отдельного столбца. Проверяем
    соответствующие ячейки маски; координаты не выдумываем, не даём ignore.
    """
    from pii_shield.documents import CsvAdapter
    original = source.get("text", "")
    delimiter = CsvAdapter._sniff(original)
    def parse(value, strict):
        return list(csv.reader(io.StringIO(value, newline=""), delimiter=delimiter, strict=strict))
    def warning():
        return [{"kind": "KZ_ID_UNRESOLVED", "value": "CSV: требуется проверка столбцов ИИН/БИН"}]
    try:
        # Не менять обработку обычных CSV с исторически допустимыми кавычками.
        rows = parse(original, False)
        if not any(det.is_kz_id_header(cell) for row in rows for cell in row):
            # Не пропускаем видимый заголовок при неоднозначном CSV-разборе.
            cues = re.split(r"[\r\n,;\t|]", original)
            return warning() if any(det.is_kz_id_header(cell.strip().strip('"')) for cell in cues) else []
        rows = parse(original, True)
        masked = parse(text, True)
        if [len(r) for r in rows] != [len(r) for r in masked]:
            return warning()
        # Заголовки первого ряда и явно подписанные пары «поле; значение».
        checks = set()
        for col, header in enumerate(rows[0] if rows else []):
            if det.is_kz_id_header(header):
                for i in range(1, len(rows)):
                    if col < len(rows[i]):
                        checks.add((i, col, header))
        for i, row in enumerate(rows):
            for col, header in enumerate(row[:-1]):
                value = row[col + 1]
                if det.is_kz_id_header(header) and not det.is_kz_id_header(value):
                    # В первом ряду обычный соседний заголовок не является ID.
                    if i != 0 or any(c.isdecimal() for c in value):
                        checks.add((i, col + 1, header))
        for i, col, header in sorted(checks):
            if masked[i][col].strip() and any(
                    f.kind in {"IIN", "BIN", "KZ_ID_UNRESOLVED"}
                    for f in verify(masked[i][col], address_context=header, paranoid=False)):
                return warning()
        return []
    except (csv.Error, ValueError, TypeError, IndexError):
        return warning()


def inspect_project_mask(source, analysis, text, vault):
    """Перепроверка только текущих единиц; старые координаты не переиспользуем."""
    from .engine import recognition_metadata
    cfg = MaskConfig()
    cfg.enable("URL")
    structural = list(analysis.get("boundary_residual", []))
    if source.get("format") == ".csv":
        structural.extend(csv_kz_review(source, text))
    units = source.get("units")
    # Исторические записи не имеют подтверждённых метаданных Stage 29B.
    # Плоская проверка старой маски не запускает scan и не меняет Vault.
    if units is None or "address_regions" not in source:
        # Для плоского текста текущего снимка verify даёт точные позиции.
        return inspect_masked(text, structural=structural)
    from .formatted_export import _saved_masked_units
    from .exact_edits import mask_edits
    try:
        current = _saved_masked_units(units, text, vault)
        plans = mask_edits(units, current, vault)
    except EngineIssue:
        structural.append({"kind": "paranoid:address-geometry", "value": ""})
        return inspect_masked(text, structural=structural)
    meta = recognition_metadata(source)
    cuts = meta["boundaries"]
    regions = meta["address_regions"]
    projected_cuts = []
    projected_regions = []
    for i, (old, new, edits) in enumerate(zip(units, current, plans)):
        unit_cuts = cuts[i] if cuts is not None else ()
        if any(a < c < b for a,b,_ in edits for c in unit_cuts):
            structural.append({"kind": "paranoid:docx-email-boundary", "value": ""})
        projected_cuts.append(tuple(sorted(set(
            c + sum(len(tag)-(b-a) for a,b,tag in edits if b <= c)
            for c in unit_cuts if not any(a < c < b for a,b,_ in edits)
        ))))
        original_regions = regions[i] if regions is not None else None
        projected = _project_address_regions(old, original_regions, edits)
        if original_regions is not None and projected is None:
            structural.append({"kind": "paranoid:address-geometry", "value": "", "unit_index": i})
            projected = (AddressRegion(0, len(new), reliable=False),) if new else ()
        projected_regions.append(projected)
    findings = verify_units(current, cfg=cfg, contexts=meta["contexts"],
                            boundaries=projected_cuts, address_regions=projected_regions)
    if text == analysis.get("masked"):
        # Первичный mask_units и повторная проверка не заменяют друг друга.
        findings.extend(Finding(**raw) for raw in analysis.get("masked_residual", []))
    person_hints = None
    try:
        refreshed = recheck_person_source(source, analysis, text, vault)
        if refreshed is not None:
            person_records, person_hints = refreshed
            structural = [raw for raw in structural if raw["kind"] != PERSON_BOUNDARY] + person_records
    except Exception:
        # Исходное свидетельство сохраняется; ошибка не снимает предупреждение.
        pass
    return inspect_masked(text, findings=findings, units=current, structural=structural,
                          regions=projected_regions, person_hints=person_hints)


def checked_unverified_draft(project: dict | None, engine: PublicDocsMaskedProbe, *, allow_clean: bool = False) -> tuple[str, list[dict]]:
    """Предоставить черновик для ЯВНОГО локального анализа, а не для безопасной отправки."""
    if not isinstance(engine, PublicDocsMaskedProbe) or engine.production_export:
        raise EngineIssue("Неизвестная конфигурация движка.")
    if not isinstance(project, dict) or not project.get("id"):
        raise EngineIssue("Проект не выбран.")
    source = project.get("source")
    analysis = project.get("analysis")
    if not isinstance(source, dict) or not isinstance(analysis, dict):
        raise EngineIssue("Не найден исходный документ и его проверка.")
    if source.get("format") not in {".txt", ".md", ".csv", ".paste", ".docx", ".pdf", ".xlsx"}:
        raise EngineIssue("Формат исходного документа не поддерживается для текстового черновика.")
    # Для DOCX/PDF черновик содержит ТОЛЬКО извлечённый текст.
    # Форматирование/метаданные/скрытые объекты не переносятся в черновик.
    # Это не является разрешением безопасного экспорта PDF/DOCX.
    if (analysis.get("project_id") != project["id"] or
            analysis.get("format") != source.get("format") or
            analysis.get("source_sha256") != source.get("sha256")):
        raise EngineIssue("Несовпадение привязки проекта и документа.")
    text = source.get("text")
    if not isinstance(text, str) or not text.strip():
        raise EngineIssue("Исходный текст не найден.")
    if source.get("format") == ".paste":
        if fingerprint(text.encode("utf-8")) != source["sha256"]:
            raise EngineIssue("Исходный текст изменился.")
    else:
        path = Path(source.get("path") or "")
        if not path.is_file() or path.suffix.lower() != source["format"]:
            raise EngineIssue("Исходный файл недоступен. Обновите проверку.")
        if fingerprint(read_document_bytes(path)) != source["sha256"]:
            raise EngineIssue("Исходный файл изменён после сканирования.")
    vault = analysis.get("vault")
    meta = vault.get("meta", {}) if isinstance(vault, dict) else {}
    if (meta.get("project_id") != project["id"] or
            meta.get("source_sha256") != source["sha256"] or
            not is_readable(meta.get("adapter"))):
        raise EngineIssue("Невозможно подтвердить связь локального хранилища и проекта.")
    previous = (meta.get("adapter") not in CURRENT_ADAPTERS or meta.get("adapter") != engine.adapter
                or meta.get("engine_commit") != engine.engine_commit)
    validate_scope(meta)
    if previous:
        if not engine.partial_restoration:
            raise EngineIssue("Старый адаптер доступен только в штатном GUI.")
        if (analysis.get("engine_adapter", meta.get("adapter")) != meta.get("adapter")
                or analysis.get("engine_commit", meta.get("engine_commit")) != meta.get("engine_commit")):
            raise EngineIssue("Нарушена связь версии движка и локального хранилища.")
        # Никакого scan(): точная обратимость сохранённого журнала, свежий
        # исходник и остаточная проверка текущего движка. Только локально.
        from .delivery import _fresh_record
        from .formatted_export import _check_exact_roundtrip
        _fresh_record(source, historical_pdf=source.get("format") == ".pdf")
        _check_exact_roundtrip([text], [analysis["masked"]], Vault.from_dict(vault))
        fresh = analysis
    else:
        from .delivery import _fresh_record
        _fresh_record(source)
        fresh = engine.scan(project["id"], source)
        if (fresh.get("masked") != analysis.get("masked") or
                fresh.get("vault") != vault or
                fresh.get("entities") != analysis.get("entities") or
                fresh.get("residual") != analysis.get("residual") or
                fresh.get("masked_residual") != analysis.get("masked_residual") or
                fresh.get("boundary_residual") != analysis.get("boundary_residual")):
            raise EngineIssue("Результат изменился. Повторите сканирование.")
    # Ручные действия применяются только к копии исходного результата и Vault.
    # Не доверяем напрямую кешированной модифицированной маске.
    from .manual_review import effective_analysis
    effective, issues = effective_analysis(project)
    if previous:
        _check_exact_roundtrip([text], [effective["masked"]], Vault.from_dict(effective["vault"]))
    if not project.get("review_decisions") and not allow_clean:
        if not issues and not fresh.get("residual"):
            raise EngineIssue("Не обнаружено проблем: используйте обычный тестовый экспорт.")
        if not issues:
            raise EngineIssue("Диагностика не смогла локализовать предупреждение: выпуск черновика заблокирован.")
    return effective["masked"], issues

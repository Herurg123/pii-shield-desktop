"""Локальная проверка адресной группы Stage 29C, не разрешение экспорта.

Подтверждения хранятся отдельно от Vault в зашифрованном проекте.
Они повторно проверяются движком по точному снимку при каждом применении.
"""
from __future__ import annotations

import copy
import json
from dataclasses import asdict

from pii_shield import recheck_pdf_address_geometry, Vault
from .engine import EngineIssue, fingerprint, read_document_bytes, validate_scope

GEOMETRY = "paranoid:address-geometry"
RECEIPTS = "geometry_reviews"
STATE_TEXT = {
    "remaining_address_evidence": "Проверка обнаружила возможные открытые части адреса. Найдите и скройте их; пока подтвердить страницу нельзя.",
    "remaining_findings": "Остались другие подозрительные адресные данные. Вернитесь к списку предупреждений, обработайте их и откройте страницу снова.",
    "requires_review": "Можно подтвердить проверку, но только после сравнения всей страницы. Если адресов нет или все скрыты, отметьте флажок внизу.",
    "requires_boundary_review": "Кроме всей страницы проверьте каждый указанный ниже фрагмент. Отмечайте только то, что точно не относится к адресу.",
    "stale_review": "После прошлой проверки текст изменился. Сравните страницу заново.",
    "blocked_projection": "Программа не смогла сопоставить строки PDF и замены. Подтверждение невозможно. При необходимости создайте отдельный проект из исправленной копии PDF.",
    "unconfirmed_token": "Программа не может подтвердить границы одного из псевдонимов. Не подтверждайте страницу; проверьте исходник или создайте отдельный проект из исправленной копии.",
    "unavailable": "Невозможно повторно проверить страницу. Проверьте, что исходный PDF доступен и не изменён. Если исправили файл, создайте отдельный проект.",
}


def _saved_geometry(project, page):
    analysis = project["analysis"]
    records = []
    for field in ("boundary_residual", "masked_residual", "residual"):
        for finding in analysis.get(field, []):
            if (finding.get("kind") == GEOMETRY
                    and type(finding.get("unit_index")) is int
                    and finding["unit_index"] == page):
                record = {"origin": field, "finding": copy.deepcopy(finding)}
                if record not in records:
                    records.append(record)
    return records


def _receipt(project, page):
    records = project.get(RECEIPTS, {})
    if not isinstance(records, dict):
        return {}
    saved = records.get(str(page), {})
    if (not isinstance(saved, dict) or not isinstance(saved.get("review_id"), str)
            or not isinstance(saved.get("ranges"), list)):
        return {}
    ranges = saved["ranges"]
    if any(not isinstance(r, list) or len(r) != 2 or any(type(x) is not int for x in r)
           for r in ranges):
        return {}
    return {"confirmed_review_id": saved["review_id"], "reviewed_whole_unit": True,
            "reviewed_non_address_ranges": tuple(tuple(r) for r in ranges)}


def review_page(project, masked, vault, page, **confirmation):
    """Точный локальный снимок, без повторного mask/scan и без изменения Vault."""
    from .formatted_export import _saved_masked_units
    source = project["source"]
    units = source.get("units")
    if (source.get("format") != ".pdf" or not isinstance(units, list)
            or any(not isinstance(u, str) for u in units)
            or "\n".join(units) != source.get("text")
            or type(page) is not int or not 0 <= page < len(units)
            or vault.meta.get("project_id") != project["id"]
            or vault.meta.get("source_sha256") != source.get("sha256")):
        raise EngineIssue("Не подтверждена привязка адресной проверки к PDF и проекту.")
    validate_scope(vault.meta)
    data = read_document_bytes(source["path"])
    if fingerprint(data) != source["sha256"]:
        raise EngineIssue("Исходный PDF изменился.")
    current = _saved_masked_units(units, masked, vault)
    # Вызывается исключительно для уже обнаруженной группы, поэтому
    # старое предупреждение сохраняется даже при исчезновении эвристики.
    result = recheck_pdf_address_geometry(
        source["path"], current, vault, source_sha256=source["sha256"],
        unit_index=page, project_id=project["id"], prior_geometry_warning=True,
        **confirmation,
    )
    if fingerprint(read_document_bytes(source["path"])) != source["sha256"]:
        raise EngineIssue("Исходный PDF изменился во время проверки.")
    return result, units, current, data


def _checked_ranges(ranges, unit):
    result = []
    for span in ranges:
        if (len(span) != 2 or any(type(x) is not int for x in span)
                or not 0 <= span[0] < span[1] <= len(unit)):
            raise EngineIssue("Диагностический диапазон вне проверенной страницы.")
        result.append(tuple(span))
    return sorted(set(result))


def _navigation(result, old, current, vault, page):
    """Только ориентиры. Source offsets никогда не выдаются за current."""
    from .exact_edits import mask_edits
    spans = []
    for f in result.evidence:
        if f.coordinate_space == "current" and f.unit_index == page:
            spans.extend(_checked_ranges(f.diagnostic_ranges, current[page]))
    source_ranges = _checked_ranges(
        result.open_source_ranges + result.open_boundary_ranges, old[page])
    if source_ranges:
        edits = mask_edits(old, current, vault)[page]
        for a,b in source_ranges:
            if any(a < y and x < b for x,y,_ in edits):
                continue
            shift = sum(len(tag)-(y-x) for x,y,tag in edits if y <= a)
            start, end = a+shift, b+shift
            if (0 <= start < end <= len(current[page])
                    and current[page][start:end] == old[page][a:b]):
                spans.append((start,end))
    offset = sum(len(u)+1 for u in current[:page])
    return [[a+offset,b+offset] for a,b in sorted(set(spans))], offset


def group_pdf_geometry(project, masked, vault, issues):
    """Одна строка на страницу, обе диагностики сохраняются; ошибки fail-closed."""
    source = project["source"]
    units = source.get("units")
    if source.get("format") != ".pdf" or not isinstance(units, list):
        return issues
    pages = {i["unit_index"] for i in issues
             if i["kind"] == GEOMETRY and type(i.get("unit_index")) is int
             and 0 <= i["unit_index"] < len(units)}
    for field in ("boundary_residual", "masked_residual", "residual"):
        pages.update(i["unit_index"] for i in project["analysis"].get(field, [])
                     if i.get("kind") == GEOMETRY and type(i.get("unit_index")) is int
                     and 0 <= i["unit_index"] < len(units))
    if not pages:
        return issues
    remaining = [i for i in issues if not (i["kind"] == GEOMETRY and i.get("unit_index") in pages)]
    from .review import inspect_masked
    for page in sorted(pages):
        saved = _saved_geometry(project,page)
        live = [copy.deepcopy(i) for i in issues if i["kind"] == GEOMETRY and i.get("unit_index") == page]
        group = dict(kind=GEOMETRY, value="", position=0, length=0, replaceable=False,
                     structural=True, unit_index=page, navigation=[], navigation_kind="",
                     navigation_anchor=None, geometry_group=f"address-geometry:unit:{page}",
                     geometry_state="unavailable", geometry_evidence=saved + live,
                     reason=STATE_TEXT["unavailable"])
        try:
            result, old, current, _ = review_page(project, masked, vault, page, **_receipt(project,page))
            # Дополнительные находки не исчезают при подтверждении группы.
            extra = inspect_masked(masked, units=current, findings=[
                f for f in result.remaining if f.kind != GEOMETRY])
            known = {(i["kind"], i["value"], i["position"], i["length"], i.get("unit_index"))
                     for i in remaining}
            for i in extra:
                sig = (i["kind"], i["value"], i["position"], i["length"], i.get("unit_index"))
                if sig not in known:
                    remaining.append(i)
                    known.add(sig)
            if result.state == "confirmed":
                continue
            nav, anchor = _navigation(result, old, current, vault, page)
            group.update(geometry_state=result.state,
                         geometry_evidence=saved + [{"origin":"recheck", "finding":asdict(f)}
                                                    for f in result.evidence] + live,
                         navigation=nav, navigation_kind="diagnostic" if nav else "unit",
                         navigation_anchor=anchor, reason=STATE_TEXT.get(result.state,STATE_TEXT["unavailable"]))
        except Exception:
            # Ни сообщения исключения, ни данные документа не попадают в логи.
            # Даже сохранённое подтверждение не снимает неизвестную ошибку.
            pass
        remaining.append(group)
    return sorted(remaining, key=lambda x:(x["position"], x["kind"], x["length"]))


def confirm_page(project, page, review_id, reviewed_whole_unit, ranges):
    """Запись возможна только после явного согласия и нового exact recheck."""
    from .manual_review import effective_analysis
    if reviewed_whole_unit is not True or not isinstance(review_id,str) or not review_id:
        raise EngineIssue("Не подтверждена проверка всей страницы.")
    effective, issues = effective_analysis(project)
    if not any(i.get("geometry_group") and i["unit_index"] == page for i in issues):
        raise EngineIssue("Адресная группа изменилась. Откройте её заново.")
    vault = Vault.from_dict(effective["vault"])
    result, _, _, _ = review_page(
        project, effective["masked"], vault, page, confirmed_review_id=review_id,
        reviewed_whole_unit=reviewed_whole_unit,
        reviewed_non_address_ranges=tuple(tuple(r) for r in ranges),
    )
    if result.state != "confirmed":
        raise EngineIssue("Подтверждение не принято. Повторите проверку страницы.")
    updated = copy.deepcopy(project)
    receipts = updated.get(RECEIPTS)
    if not isinstance(receipts,dict):
        receipts = {}
        updated[RECEIPTS] = receipts
    receipts[str(page)] = {"review_id":result.review_id,
                           "ranges":[list(r) for r in result.open_boundary_ranges],
                           "evidence":json.loads(json.dumps([asdict(f) for f in result.evidence],ensure_ascii=False))}
    return updated

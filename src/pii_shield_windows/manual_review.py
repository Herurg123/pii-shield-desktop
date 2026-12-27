"""Ручная обработка подозрений без модификации результата исходного движка.

Решения хранятся только внутри общего зашифрованного состояния проекта.
Автоматическая маска и Vault не изменяются; для просмотра и восстановления
строится воспроизводимый эффективный Vault с ручными сущностями.
Это экспериментальный слой, не разрешение безопасного экспорта.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import secrets

from pii_shield import Vault
from pii_shield.vault import Entity
from .token_restore import source_token_spans

from .engine import EngineIssue, validate_scope, is_readable, is_strict_manual
from .review import inspect_masked, inspect_project_mask

KNOWN_LABELS = frozenset({
    "PERSON", "ORG", "ADDRESS", "PHONE", "EMAIL", "INN", "IIN", "BIN", "KPP",
    "OGRN", "OGRNIP", "SNILS", "CARD", "ACCOUNT", "LICENSE",
    "PASSPORT", "IP", "DOCNUM", "CUSTOM", "BIK", "POLICY", "IBAN",
})


def suggested_label(kind: str) -> str:
    """Детерминированная классификация подсказки, без догадок об идентичности."""
    if kind == "card-like:unchecked":
        return "CARD"
    if kind == "paranoid:long-digit-run":
        return "DOCNUM"
    if kind == "paranoid:phone-like":
        return "PHONE"
    if kind == "paranoid:email-like":
        return "EMAIL"
    label = kind.upper()
    return label if label in KNOWN_LABELS else "CUSTOM"


def decisions_of(project: dict) -> list[dict]:
    items = project.get("review_decisions", [])
    if not isinstance(items, list):
        raise EngineIssue("Повреждён журнал ручных решений.")
    seen: set[tuple[str, str]] = set()
    for item in items:
        if (not isinstance(item, dict)
                or item.get("action") not in {"mask", "ignore"}
                or not isinstance(item.get("kind"), str)
                or not isinstance(item.get("value"), str)
                or not item["value"] or len(item["value"]) > 300):
            raise EngineIssue("Неверная запись ручного решения.")
        key = (item["kind"], item["value"])
        if key in seen:
            raise EngineIssue("Ручное решение для фрагмента записано дважды.")
        seen.add(key)
    return items


# Отдельный числовой диапазон для новых ручных тегов. Старые
# последовательные номера сохраняются, но больше не выдаются заново.
# Случайные 128 бит защищают и от повторной выдачи после отката архива,
# где ещё нет записи о более поздней операции.
_MANUAL_ID_MIN = 1 << 128
_MANUAL_ID_MAX = 1 << 129


def _registry_of(project: dict, vault: Vault):
    if "manual_token_registry" not in project:
        return None
    raw = project["manual_token_registry"]
    scope = vault.meta.get("tag_scope_v1")
    if (not scope or not isinstance(raw, dict) or raw.get("scope") != scope
            or not isinstance(raw.get("entries"), list)):
        raise EngineIssue("Повреждён реестр ручных псевдонимов или его привязка.")
    result = {}
    occupied = set(vault.entities)
    for entry in raw["entries"]:
        if (not isinstance(entry, dict)
                or not isinstance(entry.get("kind"), str)
                or not isinstance(entry.get("value"), str)
                or not entry["value"] or len(entry["value"]) > 300
                or not isinstance(entry.get("key"), str)):
            raise EngineIssue("Повреждена запись ручного псевдонима.")
        identity = (entry["kind"], entry["value"])
        key = entry["key"]
        label = suggested_label(entry["kind"])
        if (identity in result or key in occupied
                or not re.fullmatch(re.escape(label) + r"_[1-9][0-9]{0,38}", key)
                or int(key.rsplit("_", 1)[1]) >= _MANUAL_ID_MAX):
            raise EngineIssue("Конфликт ручных псевдонимов; операция заблокирована.")
        result[identity] = key
        occupied.add(key)
    return result


def pin_manual_tokens(project: dict) -> dict:
    """Закрепить существующие активные соответствия без смены их номеров.

    Старые архивы не содержат историю отменённых тегов. Не угадываем
    эту историю: сохраняем только наблюдаемые текущие соответствия.
    """
    updated = copy.deepcopy(project)
    effective, _ = effective_analysis(updated)
    scope = effective["vault"]["meta"].get("tag_scope_v1")
    if not scope or "manual_token_registry" in updated:
        return updated
    masks = [d for d in decisions_of(updated) if d["action"] == "mask"]
    entities = [e for e in effective["entities"] if e.get("manual")]
    if len(masks) != len(entities):
        raise EngineIssue("Не удалось подтвердить прежние ручные соответствия.")
    entries = []
    for decision, entity in zip(masks, entities):
        if (entity["value"] != decision["value"]
                or entity["label"] != suggested_label(decision["kind"])):
            raise EngineIssue("Не удалось подтвердить прежний ручной псевдоним.")
        entries.append({"kind": decision["kind"], "value": decision["value"],
                        "key": entity["key"]})
    updated["manual_token_registry"] = {"scope": scope, "entries": entries}
    pinned, _ = effective_analysis(updated)
    if (pinned["masked"] != effective["masked"]
            or pinned["vault"] != effective["vault"]
            or pinned["entities"] != effective["entities"]):
        raise EngineIssue("Закрепление изменило прежние соответствия.")
    return updated


def _reserve_manual_token(project: dict, issue: dict) -> None:
    vault = Vault.from_dict(project["analysis"]["vault"])
    registry = _registry_of(project, vault)
    if registry is None:
        return  # исторический непривязанный адаптер для совместимости
    identity = (issue["kind"], issue["value"])
    if identity in registry:
        return
    occupied = set(vault.entities) | set(registry.values())
    label = suggested_label(issue["kind"])
    for _ in range(32):
        key = f"{label}_{_MANUAL_ID_MIN + secrets.randbits(128)}"
        if key not in occupied:
            project["manual_token_registry"]["entries"].append(
                {"kind": identity[0], "value": identity[1], "key": key})
            return
    raise EngineIssue("Не удалось выделить уникальный ручной псевдоним.")


_ADDRESS_REVIEW = "manual:address-review-v1"


def can_review_address(issue: dict) -> bool:
    """Только локальный ориентир неоднозначного адреса, не проверка страницы."""
    return (issue.get("kind") == "paranoid:address-ambiguous"
            and issue.get("replaceable") is False
            and not issue.get("geometry_group")
            and not issue.get("structural")
            and bool(issue.get("navigation")))


def _address_review_key(project, masked, issue):
    # Не используем общий kind/value: пустые value могут относиться
    # к совершенно разным строкам. Хеш привязан к точному снимку.
    identity = {k: issue.get(k) for k in (
        "kind", "value", "position", "length", "unit_index",
        "navigation", "navigation_kind", "navigation_anchor")}
    return hashlib.sha256(json.dumps([
        project["id"], project["source"]["sha256"],
        hashlib.sha256(masked.encode("utf-8")).hexdigest(), identity,
    ], ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def review_pending(issue):
    """Фильтр рабочего списка; не фильтр независимого аудита/выдачи."""
    return not (issue.get("ignored") or issue.get("address_reviewed"))


def review_history_text(project: dict) -> str:
    """Только локальный просмотр действующих решений; без записи и экспорта."""
    items = decisions_of(project)
    effective, issues = effective_analysis(project)
    entities = effective.get("entities", [])
    current_reviews = {_address_review_key(project, effective["masked"], issue)
                       for issue in issues if issue.get("address_reviewed")}
    masks = sum(item["action"] == "mask" for item in items)
    lines = [
        "ЛОКАЛЬНЫЙ ПРОСМОТР. Содержит исходные конфиденциальные данные.",
        "Не передавайте этот журнал внешним нейросетям.",
        f"Всего: {len(items)}. Обезличено вручную: {masks}. Игнорировано: {len(items)-masks}.",
        "",
    ]
    for item in items:
        if item["kind"] == _ADDRESS_REVIEW:
            status = "действует" if item["value"] in current_reviews else "снимок изменился или замечание исчезло"
            lines.append("Адрес проверен вручную: " + status + ".")
            continue
        action = "Обезличено вручную" if item["action"] == "mask" else "Игнорировано"
        lines.append(f"{action} — {item['value']} ({item['kind']})")
        if item["action"] == "mask":
            matches = [e["token"] for e in entities
                       if e.get("manual") and e.get("value") == item["value"] and e.get("token")]
            if len(matches) == 1:
                lines.append("Псевдоним: " + matches[0])
    if not items:
        lines.append("Действующих ручных решений нет.")
    lines.append("\nРучные решения не подтверждают безопасность обезличивания.")
    return "\n".join(lines)


def suggestion_for(project: dict, issue: dict) -> str:
    """Не занятый тег. Он становится частью Vault только при принятии."""
    analysis, _ = effective_analysis(project)
    vault = Vault.from_dict(analysis["vault"])
    label = suggested_label(issue["kind"])
    if vault.meta.get("tag_scope_v1"):
        base = Vault.from_dict(project["analysis"]["vault"])
        registry = _registry_of(project, base) or {}
        key = registry.get((issue["kind"], issue["value"]))
        return vault.rendered(key) if key else label + " (номер при подтверждении)"
    used = {
        int(k[len(label) + 1:])
        for k in vault.entities
        if k.startswith(label + "_") and k[len(label) + 1:].isdigit()
    }
    n = max(used, default=0) + 1
    return vault.rendered(f"{label}_{n}")


def legacy_token_guard(project):
    """Исторические ручные решения воспроизводятся по прежнему правилу."""
    return not is_strict_manual(project["analysis"]["vault"]["meta"]["adapter"])


def mask_block_reason(text: str, issue: dict, *, legacy=False) -> str:
    """Диагностика, не меняющая существующий журнал и границы детектора."""
    from bisect import bisect_right
    value = issue.get("value", "")
    if issue.get("replaceable") is False:
        return "Только проверка: движок не подтвердил диапазон замены. Выделите нужный текст вручную, если его границы известны."
    if not isinstance(value, str) or not value.strip() or len(value) > 300:
        return ("Фрагмент слишком велик или пуст. Выделите отдельно только нужные "
                "исходные данные (до 300 символов).")
    tags = source_token_spans(text, legacy=legacy)
    ends = [b for _, b in tags]
    for match in re.finditer(re.escape(value), text):
        i = bisect_right(ends, match.start())
        if i < len(tags) and tags[i][0] < match.end():
            address_hint = (
                "Возможно, адрес скрыт только частично, а движок захватил соседние поля. "
                "Не игнорируйте видимые остатки адреса. "
                if issue.get("kind") == "paranoid:address-field" else ""
            )
            return (address_hint + "Подозрение пересекается с уже существующим псевдонимом. "
                    "Повторная замена всего блока запрещена. Проверьте соседний текст; "
                    "при необходимости выделите только ещё не скрытое значение. "
                    "Игнорируйте подозрение лишь после проверки. "
                    "Прежние соответствия не изменяются.")
    return ""


def _candidate_spans(text: str, kind: str, value: str, *, issues=None, replay=False, legacy=False) -> list[tuple[int, int]]:
    # Распознавание остаточных предупреждений определяет допустимые точки.
    if kind in {"manual:selection","manual:pdf-cell"}:
        if (not value.strip() or len(value)>300
                or (kind=="manual:selection" and any(c in value for c in "\r\n\u2028\u2029"))):
            raise EngineIssue("Выделите от 1 до 300 символов в пределах одного абзаца или ячейки.")
        pattern = (r"(?<!\w)" if value[0].isalnum() or value[0] == "_" else "")
        pattern += re.escape(value)
        pattern += (r"(?!\w)" if value[-1].isalnum() or value[-1] == "_" else "")
        matches = [(m.start(), m.end()) for m in re.finditer(pattern, text)]
    elif replay:
        # Исторический GUI находил все точные неперекрывающиеся вхождения
        # value, а не сохранял координаты детектора. Не вызываем новый verify.
        matches = [(m.start(), m.end()) for m in re.finditer(re.escape(value), text)]
    else:
        issues = inspect_masked(text) if issues is None else issues
        matches = [(x["position"], x["position"] + x["length"])
                   for x in issues if x["kind"] == kind and x["value"] == value
                   and x.get("replaceable", False) and x["length"] > 0]
    # Исключаем места внутри уже имеющихся токенов.
    tags = source_token_spans(text, legacy=legacy)
    matches = [(a, b) for a, b in matches
               if not any(a < end and start < b for start, end in tags)]
    return sorted(set(matches))


def _manual_mask(vault: Vault, text: str, kind: str, value: str, *,
                 strict: bool = True, reserved_key: str | None = None) -> tuple[str, int]:
    matches = _candidate_spans(text, kind, value, replay=True,
                               legacy=not is_strict_manual(vault.meta.get('adapter')))
    if not matches:
        if strict:
            raise EngineIssue("Подозрительный фрагмент не найден. Повторите проверку.")
        return text, 0
    # Не допускаем перекрывающихся применений внутри одного действия.
    disjoint = []
    right = -1
    for start, stop in matches:
        if start < right or text[start:stop] != value:
            raise EngineIssue("Неоднозначная позиция фрагмента, замена заблокирована.")
        disjoint.append((start, stop))
        right = stop
    label = suggested_label(kind)
    digest = hashlib.sha256((kind + "\0" + value).encode("utf-8")).hexdigest()
    identity = "manual:v1:" + digest
    if reserved_key is not None:
        if reserved_key in vault.entities:
            raise EngineIssue("Ручной псевдоним уже занят.")
        vault.entities[reserved_key] = Entity(tag=reserved_key, label=label, canonical=value)
    result = []
    end = 0
    for start, stop in disjoint:
        result.append(text[end:start])
        if reserved_key is None:
            result.append(vault.assign(label, value, key=identity))
        else:
            vault.entities[reserved_key].observe(value)
            vault.occurrences.append({"tag": reserved_key, "original": value})
            result.append(vault.rendered(reserved_key))
        end = stop
    result.append(text[end:])
    return "".join(result), len(disjoint)


def effective_analysis(project: dict) -> tuple[dict, list[dict]]:
    """Результат плюс актуальные подозрения, в том числе явно игнорированные."""
    if not isinstance(project, dict) or not project.get("id"):
        raise EngineIssue("Проект не выбран.")
    analysis = project.get("analysis")
    source = project.get("source")
    if not isinstance(analysis, dict) or not isinstance(source, dict):
        raise EngineIssue("Исходный документ не обработан.")
    if analysis.get("project_id") != project["id"] or (
        analysis.get("source_sha256") != source.get("sha256")
    ):
        raise EngineIssue("Ошибка привязки локального хранилища к проекту.")
    raw = analysis.get("vault")
    if not isinstance(raw, dict):
        raise EngineIssue("Повреждено локальное хранилище.")
    vault = Vault.from_dict(copy.deepcopy(raw))
    if (vault.meta.get("project_id") != project["id"]
            or vault.meta.get("source_sha256") != source.get("sha256")
            or not is_readable(vault.meta.get("adapter"))):
        raise EngineIssue("Локальное хранилище принадлежит другому документу.")
    validate_scope(vault.meta)
    masked = analysis.get("masked")
    if not isinstance(masked, str):
        raise EngineIssue("Результат маскирования отсутствует.")
    decisions = decisions_of(project)
    registry = _registry_of(project, vault)
    manual_counts: dict[str, int] = {}
    for item in decisions:
        if item["action"] != "mask":
            continue
        before = set(vault.entities)
        reserved = None if registry is None else registry.get((item["kind"], item["value"]))
        if registry is not None and reserved is None:
            raise EngineIssue("Ручное решение не имеет закреплённого псевдонима.")
        masked, count = _manual_mask(vault, masked, item["kind"], item["value"],
                                     reserved_key=reserved)
        fresh_keys = set(vault.entities) - before
        if len(fresh_keys) != 1:
            raise EngineIssue("Неоднозначная регистрация ручного псевдонима.")
        key = fresh_keys.pop()
        manual_counts[key] = count
    from .entity_merge import apply_merges
    aliases = project.get("entity_merges", {})
    masked = apply_merges([masked], vault, aliases)[0]
    ignored = {(item["kind"], item["value"]) for item in decisions
               if item["action"] == "ignore"}
    issues = inspect_project_mask(source, analysis, masked, vault)
    from .geometry_review import group_pdf_geometry
    issues = group_pdf_geometry(project, masked, vault, issues)
    for issue in issues:
        issue["ignored"] = (issue["kind"] not in {"IIN", "BIN", "KZ_ID_UNRESOLVED", "KZ_ORG_UNRESOLVED"}
                            and bool(issue["value"]) and not issue.get("structural")
                            and issue["length"] > 0 and (issue["kind"], issue["value"]) in ignored)
    for issue in issues:
        if can_review_address(issue) and (_ADDRESS_REVIEW, _address_review_key(project, masked, issue)) in ignored:
            # Отдельный флаг: исходная находка остаётся для независимой проверки.
            issue["address_reviewed"] = True
    result = copy.deepcopy(analysis)
    result["masked"] = masked
    result["vault"] = vault.to_dict()
    result["entities"] = copy.deepcopy(analysis.get("entities", []))
    for key, count in manual_counts.items():
        ent = vault.entities[key]
        result["entities"].append({
            "key": key, "label": ent.label,
            "value": ent.canonical, "token": vault.rendered(key),
            "count": count, "manual": True,
        })
    result["entities"] = [dict(e, count=vault.entities[e["key"]].count)
                          for e in result["entities"] if e["key"] not in aliases]
    result["residual"] = issues
    result["export_allowed"] = False
    result["clean_text_only"] = False if decisions else result.get("clean_text_only", False)
    result["manual_review"] = bool(decisions)
    return result, issues


def highlighted_manual_choice(text, issue, source_format, *, legacy=False):
    """Точный оранжевый фрагмент как ручной выбор, не разрешение детектора."""
    if (issue.get("structural") or issue.get("geometry_group")
            or issue.get("kind") in {"paranoid:address-geometry", "paranoid:person-boundary",
                                     "paranoid:docx-email-boundary", "KZ_ID_UNRESOLVED",
                                     "KZ_ORG_UNRESOLVED"}):
        return None
    value = issue.get("value")
    if not isinstance(value, str) or not value.strip() or len(value) > 300:
        return None
    start, length = issue.get("position"), issue.get("length")
    if type(start) is not int or type(length) is not int:
        return None
    if length > 0:
        end = start + length
        if issue.get("navigation") and (issue.get("navigation_kind") != "literal"
                or issue["navigation"] != [[start, end]]):
            return None
    elif length == 0 and issue.get("navigation_kind") == "literal":
        navigation = issue.get("navigation")
        if not isinstance(navigation, (list, tuple)) or len(navigation) != 1:
            return None
        span = navigation[0]
        if not isinstance(span, (list, tuple)) or len(span) != 2:
            return None
        start, end = span
    else:
        return None
    if (type(start) is not int or type(end) is not int
            or not 0 <= start < end <= len(text) or text[start:end] != value):
        return None
    multiline = any(c in value for c in "\r\n\u2028\u2029")
    if multiline and source_format != ".pdf":
        return None
    kind = "manual:pdf-cell" if multiline else "manual:selection"
    spans = _candidate_spans(text, kind, value, legacy=legacy)
    if (start, end) not in spans:
        return None
    return {"kind": kind, "value": value}, (start, end), len(spans)


def set_decision(project: dict, issue: dict, action: str) -> dict:
    """Подготовить новое состояние проекта; запись в Vault выполняется атомарно store."""
    if action not in {"mask", "ignore"}:
        raise EngineIssue("Неизвестное действие.")
    if (not isinstance(issue, dict)
            or not isinstance(issue.get("kind"), str)
            or not isinstance(issue.get("value"), str)):
        raise EngineIssue("Подозрение не выбрано.")
    if action == "ignore" and issue["kind"] in {"IIN", "BIN"}:
        raise EngineIssue("Явно обозначенный ИИН/БИН нельзя игнорировать.")
    if issue["kind"] in {"KZ_ID_UNRESOLVED", "KZ_ORG_UNRESOLVED"}:
        raise EngineIssue("Не подтверждены границы реквизита Казахстана. Исправьте конкретный видимый фрагмент вручную; остаточное предупреждение нельзя игнорировать.")
    effective, active_issues = effective_analysis(project)
    legacy = legacy_token_guard(project)
    if action == "ignore" and can_review_address(issue):
        key = _address_review_key(project, effective["masked"], issue)
        matching = [x for x in active_issues if can_review_address(x)
                    and _address_review_key(project, effective["masked"], x) == key]
        if len(matching) != 1 or matching[0].get("address_reviewed"):
            raise EngineIssue("Замечание изменилось или уже проверено. Выберите его снова.")
        updated = copy.deepcopy(project)
        updated.setdefault("review_decisions", []).append({
            "kind": _ADDRESS_REVIEW, "value": key, "action": "ignore"})
        after, checked = effective_analysis(updated)
        if (after["masked"] != effective["masked"] or after["vault"] != effective["vault"]
                or sum(x.get("address_reviewed", False) for x in checked)
                != sum(x.get("address_reviewed", False) for x in active_issues) + 1):
            raise EngineIssue("Не удалось сохранить ручную проверку адреса.")
        updated["restoration"] = None
        return updated
    if issue["kind"] in {"manual:selection","manual:pdf-cell"}:
        if action != "mask" or not _candidate_spans(effective["masked"], issue["kind"], issue["value"], legacy=legacy):
            raise EngineIssue("Выделенный фрагмент не найден или содержит псевдоним.")
    else:
        matching = [x for x in active_issues if x["kind"] == issue["kind"]
                    and x["value"] == issue["value"]]
        if not matching:
            raise EngineIssue("Фрагмент изменился или уже обработан. Выберите его снова.")
        if action == "ignore" and any(x.get("structural") or not x["length"] for x in matching):
            raise EngineIssue("Структурное предупреждение нельзя исключить из проверки.")
        if action == "mask":
            spans = _candidate_spans(effective["masked"], issue["kind"], issue["value"], issues=active_issues, legacy=legacy)
            literal = _candidate_spans(effective["masked"], issue["kind"], issue["value"], replay=True, legacy=legacy)
            if (not spans or spans != literal or any(not x.get("replaceable") for x in matching)):
                raise EngineIssue("Только проверка: не подтверждены точные границы всех замен.")
            issue = matching[0]
    if action=="mask":
        if issue["kind"] not in {"manual:selection","manual:pdf-cell"}:
            reason=mask_block_reason(effective["masked"],issue,legacy=legacy)
            if reason:
                raise EngineIssue(reason)
        source=project["source"]
        if issue["kind"]=="manual:pdf-cell" and source.get("format")!=".pdf":
            raise EngineIssue("Многострочное выделение разрешено только в подтверждённой ячейке PDF.")
        if source.get("format")==".pdf":
            from .pdf_layout import validate_pdf_selection
            spans=_candidate_spans(effective["masked"],issue["kind"],issue["value"],issues=active_issues, legacy=legacy)
            validate_pdf_selection(source,effective,spans,
                                   require_cell=issue["kind"]=="manual:pdf-cell")
        elif source.get("format")==".docx":
            from .exact_edits import validate_docx_selection
            spans=_candidate_spans(effective["masked"],issue["kind"],issue["value"],issues=active_issues, legacy=legacy)
            validate_docx_selection(source,effective,spans)
    updated = pin_manual_tokens(project)
    if action == "mask":
        updated.pop("geometry_reviews", None)
        _reserve_manual_token(updated, issue)
    decisions = updated.setdefault("review_decisions", [])
    old = next((x for x in decisions
                if x["kind"] == issue["kind"] and x["value"] == issue["value"]), None)
    if old:
        old["action"] = action
        # Повторно принятое решение становится последним в журнале.
        decisions.remove(old)
        decisions.append(old)
    else:
        decisions.append({"kind": issue["kind"], "value": issue["value"],
                          "action": action})
    after, _ = effective_analysis(updated)  # проверка перед сохранением
    if action == "mask" and any(x.get("kind") == "paranoid:person-boundary"
                                for x in project["analysis"].get("boundary_residual", [])):
        from .review import recheck_person_source
        try:
            # Не разрешаем новую правку через подтверждённый разрыв ФИО.
            # Физическая PDF-проверка выше остаётся обязательной; отсутствие
            # подтверждения при повторной сверке оставляет предупреждение.
            recheck_person_source(project["source"], project["analysis"], after["masked"],
                                  Vault.from_dict(after["vault"]), physical=False)
        except Exception as exc:
            raise EngineIssue("Не подтверждены границы ручной замены ФИО. Выделите отдельно открытые слова.") from exc
    updated["restoration"] = None
    return updated

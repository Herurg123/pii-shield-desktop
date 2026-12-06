"""Локальная проверка импортируемого состояния без доступа к исходным путям."""
import copy
import re
from pii_shield import Vault
from .engine import EngineIssue, ScopedDocsMaskedProbe, fingerprint, ALLOWED_SOURCE, ALLOWED_ANSWER
from .manual_review import effective_analysis, pin_manual_tokens, _registry_of, decisions_of
from .formatted_export import _check_exact_roundtrip


def _check_record(record, *, answer=False):
    if (not isinstance(record, dict)
            or record.get("format") not in (ALLOWED_ANSWER if answer else ALLOWED_SOURCE) | {".paste"}
            or not isinstance(record.get("text"), str) or not record["text"].strip()
            or len(record["text"]) > 350_000
            or not isinstance(record.get("sha256"), str)
            or not re.fullmatch(r"[a-f0-9]{64}", record["sha256"])
            or not isinstance(record.get("path", ""), str)):
        raise EngineIssue("Некорректная запись документа.")
    if record["format"] == ".paste":
        if fingerprint(record["text"].encode("utf-8")) != record["sha256"]:
            raise EngineIssue("Неверная контрольная сумма вставленного текста.")
    elif not record.get("path"):
        raise EngineIssue("Не указан путь файлового документа.")
    units = record.get("units")
    contexts = record.get("contexts")
    if units is not None:
        if (not isinstance(units, list) or not all(isinstance(x, str) for x in units)
                or "\n".join(units) != record["text"]
                or not isinstance(contexts, list) or len(contexts) != len(units)
                or not all(isinstance(x, str) for x in contexts)):
            raise EngineIssue("Повреждена структура единиц документа.")


def _pin_if_active(project):
    if "manual_token_registry" in project or any(x["action"] == "mask" for x in decisions_of(project)):
        return pin_manual_tokens(project)
    return project


def _history(project):
    if project is None:
        return None
    if project.get("analysis"):
        project = _pin_if_active(project)
    history = project.get("manual_token_registry")
    if history is not None:
        if not isinstance(history, dict) or not isinstance(history.get("scope"), str) or not re.fullmatch(r"[a-f0-9]{24}", history["scope"]):
            raise EngineIssue("Неверная привязка истории.")
        if not project.get("analysis"):
            vault = Vault()
            vault.meta["tag_scope_v1"] = history["scope"]
            _registry_of(project, vault)
    return copy.deepcopy(history)


def _join_histories(current, archived):
    if current is None:
        return archived
    if archived is None:
        return current
    if current["scope"] != archived["scope"]:
        return archived
    identities = {}
    keys = {}
    for entry in archived["entries"] + current["entries"]:
        identity = (entry["kind"], entry["value"])
        key = entry["key"]
        if (identity in identities and identities[identity]["key"] != key
                or key in keys and keys[key] != identity):
            raise EngineIssue("Конфликт прежних ручных псевдонимов.")
        identities[identity] = entry
        keys[key] = identity
    return {"scope": archived["scope"], "entries": list(identities.values())}


def checked_import_state(archive, current):
    """Не пересканировать оригинал; подтвердить сохранённую маску и пересчитать ответ."""
    result = copy.deepcopy(archive)
    by_id = {p["id"]: p for p in current["projects"]}
    engine = ScopedDocsMaskedProbe()
    for i, project in enumerate(result["projects"]):
        if (not project["id"] or not isinstance(project.get("name"), str)
                or not 1 <= len(project["name"].strip()) <= 180):
            raise EngineIssue("Некорректная запись проекта.")
        source = project.get("source")
        analysis = project.get("analysis")
        answer = project.get("answer")
        if (source is None) != (analysis is None):
            raise EngineIssue("Исходник не связан с анализом.")
        if source is None:
            if answer is not None or project.get("restoration") is not None or project.get("review_decisions") or project.get("entity_merges"):
                raise EngineIssue("Пустой проект содержит несвязанные результаты.")
            history = _join_histories(_history(by_id.get(project["id"])), _history(project))
        else:
            _check_record(source)
            project = _pin_if_active(project)
            effective, _ = effective_analysis(project)
            scope = effective["vault"]["meta"].get("tag_scope_v1")
            archived = _history(project)
            recent = _history(by_id.get(project["id"]))
            if recent is not None and recent["scope"] != scope:
                recent = None
            history = _join_histories(recent, archived)
            if history is not None:
                project["manual_token_registry"] = history
            effective, _ = effective_analysis(project)
            _check_exact_roundtrip([source["text"]], [effective["masked"]], Vault.from_dict(effective["vault"]))
            if answer is not None:
                _check_record(answer, answer=True)
                fresh = engine.restore(project["id"], effective, answer["text"], mode="ai_answer")
                saved = project.get("restoration")
                # Прежняя версия могла не записывать два поля качества ФИО.
                # Если все остальные поля совпадают, не меняем проверенный отчёт.
                optional = {"person_normalization_status", "person_normalization_warnings"}
                if (not isinstance(saved, dict)
                        or set(fresh) - set(saved) - optional
                        or any(k not in fresh or fresh[k] != v for k, v in saved.items())):
                    project["restoration"] = fresh
            elif project.get("restoration") is not None:
                raise EngineIssue("Отчёт не связан с ответом.")
        if history is not None:
            project["manual_token_registry"] = history
        result["projects"][i] = project
    return result

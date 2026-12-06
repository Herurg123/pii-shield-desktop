"""Явное локальное исправление только nominative, без пересканирования."""
import copy
from pii_shield import Vault
from .adapter_identity import is_readable
from .engine import EngineIssue, validate_scope
from .manual_review import effective_analysis
from .formatted_export import _check_exact_roundtrip
from .name_quality import person_messages


def _validated(project, engine):
    from .delivery import _fresh_record
    source = _fresh_record(project.get("source"))
    analysis = project.get("analysis") or {}
    raw = analysis.get("vault")
    if not isinstance(raw, dict):
        raise EngineIssue("Нет сохранённого локального хранилища.")
    vault = Vault.from_dict(copy.deepcopy(raw))
    meta = vault.meta
    if (analysis.get("project_id") != project.get("id")
            or meta.get("project_id") != project.get("id")
            or analysis.get("source_sha256") != source["sha256"]
            or meta.get("source_sha256") != source["sha256"]
            or analysis.get("format") != source["format"]
            or not is_readable(meta.get("adapter"))
            or analysis.get("engine_adapter", meta.get("adapter")) != meta.get("adapter")
            or analysis.get("engine_commit", meta.get("engine_commit")) != meta.get("engine_commit")):
        raise EngineIssue("Несовпадение привязки локального хранилища, исходника или версии создания.")
    validate_scope(meta)
    _check_exact_roundtrip([source["text"]], [analysis["masked"]], vault)
    effective, _ = effective_analysis(project)
    active = Vault.from_dict(copy.deepcopy(effective["vault"]))
    _check_exact_roundtrip([source["text"]], [effective["masked"]], active)
    result = None
    if project.get("answer"):
        answer = _fresh_record(project["answer"], answer=True)
        result = engine.restore(project["id"], effective, answer["text"])
        saved = project.get("restoration")
        if saved is not None and (not isinstance(saved, dict) or saved.get("restored") != result["restored"]):
            raise EngineIssue("Сохранённый ответ не совпадает с текущей подстановкой.")
    return vault, effective, result


def review_project(project, engine):
    """Проверка старого/нового Vault без сохранения или сканирования."""
    if not isinstance(project, dict):
        raise EngineIssue("Выберите проект.")
    vault, effective, _ = _validated(project, engine)
    proposals = vault.review_person_nominatives()
    # Ручные объединения могут добавлять противоречивые свидетельства.
    # Не предлагаем исправление, если оно не подтверждено и в эффективном Vault.
    active = Vault.from_dict(copy.deepcopy(effective["vault"]))
    observed = {x["tag"]: x for x in active.review_person_nominatives()}
    result = []
    for item in proposals:
        if item["status"] == "correction" and observed.get(item["tag"]) != item:
            item = dict(item, status="conflicting_evidence", proposed=item["current"])
        result.append(item)
    return result


def apply_project_corrections(store, engine, expected_project, approved):
    """Применить подтверждённые предложения транзакционно, не меняя теги."""
    before_state = store.snapshot()
    current = store.current()
    if current != expected_project or not approved:
        raise EngineIssue("Нет подтверждённых актуальных исправлений.")
    proposals = review_project(current, engine)
    if (len({x["tag"] for x in approved}) != len(approved)
            or any(x.get("status") != "correction" or x not in proposals for x in approved)):
        raise EngineIssue("Предложение устарело или неоднозначно.")
    vault, effective_before, result_before = _validated(current, engine)
    updated = copy.deepcopy(current)
    raw = updated["analysis"]["vault"]
    expected_vault = copy.deepcopy(vault.to_dict())
    for item in approved:
        tag = item["tag"]
        vault.apply_person_nominative(tag, expected=item["current"], proposed=item["proposed"])
        expected_vault["entities"][tag]["nominative"] = item["proposed"]
        raw["entities"][tag]["nominative"] = item["proposed"]
    if vault.to_dict() != expected_vault or Vault.from_dict(copy.deepcopy(raw)).to_dict() != expected_vault:
        raise EngineIssue("Изменились поля локального хранилища помимо согласованных форм ФИО.")
    # Сбрасываем исключительно кеш подстановки, затем проверяем и пересчитываем
    # его по тому же сохранённому ответу. Исходный документ не сканируется.
    updated["restoration"] = None
    _, effective_after, result_after = _validated(updated, engine)
    expected_effective = copy.deepcopy(effective_before)
    for item in approved:
        expected_effective["vault"]["entities"][item["tag"]]["nominative"] = item["proposed"]
    if effective_after != expected_effective:
        raise EngineIssue("Изменились псевдонимы, решения или другие поля проекта.")
    if result_before is not None:
        for key in ("token_counts", "unknown_tokens", "altered_tokens", "used_tokens", "unused_tokens", "substitutions_ok"):
            if result_before.get(key) != result_after.get(key):
                raise EngineIssue("После коррекции изменилась механическая подстановка.")
    updated["restoration"] = result_after
    new_state = copy.deepcopy(before_state)
    index = next(i for i, p in enumerate(new_state["projects"]) if p["id"] == current["id"])
    new_state["projects"][index] = updated
    return store.replace_with_verified_backup(before_state, new_state)

"""Объединение вариантов PERSON/ORG, без уничтожения старых соответствий.

Исходный Vault не меняется. Старые псевдонимы по-прежнему восстановимы
со своими исходными каноническими формами. В новых масках используется
выбранный пользователем основной тег; журнал строится в порядке документа.
"""
from collections import Counter, defaultdict, deque

from pii_shield.tags import STRICT_TAG_RE, TAG_RE, tag_key
from .engine import EngineIssue


def apply_merges(units, vault, aliases):
    if not aliases:
        return units
    if not isinstance(aliases, dict):
        raise EngineIssue("Повреждён журнал объединений.")
    for key, primary in aliases.items():
        if (key == primary or primary in aliases or key not in vault.entities
                or primary not in vault.entities
                or vault.entities[key].label not in {"PERSON", "ORG"}
                or vault.entities[key].label != vault.entities[primary].label):
            raise EngineIssue("Некорректное объединение объектов.")
    queues = defaultdict(deque)
    for occurrence in vault.occurrences:
        queues[occurrence["tag"]].append(occurrence["original"])
    new_occurrences = []

    def replace(match):
        m = TAG_RE.fullmatch(match.group())
        if m is None:
            raise EngineIssue("Повреждён псевдоним при объединении.")
        key = tag_key(m.group("label"), m.group("n"))
        if key not in vault.entities or match.group() != vault.rendered(key) or not queues[key]:
            raise EngineIssue("Не удалось подтвердить журнал объединения.")
        primary = aliases.get(key, key)
        new_occurrences.append({"tag": primary, "original": queues[key].popleft()})
        return vault.rendered(primary)

    result = [STRICT_TAG_RE.sub(replace, unit) for unit in units]
    if any(queues.values()):
        raise EngineIssue("Потеряны вхождения при объединении.")
    vault.occurrences = new_occurrences
    counts = Counter(x["tag"] for x in new_occurrences)
    for key, primary in aliases.items():
        for variant in vault.entities[key].variants:
            if variant not in vault.entities[primary].variants:
                vault.entities[primary].variants.append(variant)
    for primary in set(aliases.values()):
        vault.entities[primary].count = counts[primary]
    vault.meta["merge_aliases"] = dict(aliases)
    return result


def set_merge(project, other, primary):
    import copy
    from .manual_review import effective_analysis
    effective, _ = effective_analysis(project)
    eligible = {x["key"]: x["label"] for x in effective["entities"]
                if not x.get("manual") and x["label"] in {"PERSON", "ORG"}}
    if (other == primary or other not in eligible or primary not in eligible
            or eligible[other] != eligible[primary]):
        raise EngineIssue("Выберите два разных ФИО или две организации.")
    updated = copy.deepcopy(project)
    updated.pop("geometry_reviews", None)
    aliases = updated.setdefault("entity_merges", {})
    for key, value in list(aliases.items()):
        if value == other:
            aliases[key] = primary
    aliases[other] = primary
    effective_analysis(updated)
    updated["restoration"] = None
    return updated

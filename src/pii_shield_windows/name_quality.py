"""Отдельный результат проверки формы имени. Без передачи ПД и мутаций."""
from .token_restore import WARNING_MARKER

REASONS = {
    "correction": "Есть подтверждённая предлагаемая форма ФИО. Откройте «Проверить ФИО».",
    "unconfirmed_surname": "Недостаточно исходных свидетельств для именительной формы фамилии.",
    "ambiguous_surname": "Несколько возможных форм фамилии.",
    "inconsistent_case": "Несогласованные падежные формы ФИО.",
    "conflicting_evidence": "Противоречащие исходные упоминания ФИО.",
}


def person_messages(vault, tags=None):
    """Используем сохранённые коды и просмотр старых Vault без их изменения."""
    meta = vault.meta.get("person_normalization_warnings_v1", {})
    if not isinstance(meta, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k,v in meta.items()):
        return [WARNING_MARKER + "Повреждён отчёт нормализации ФИО."]
    codes = dict(meta)
    try:
        # Сохранённые предупреждения Stage 27 не подавляем. Для старых
        # проектов дополнительно показываем результат локального просмотра.
        live = {x["tag"]: x["status"] for x in vault.review_person_nominatives()}
        codes.update(live)
    except Exception:
        return [WARNING_MARKER + "Не удалось проверить формы ФИО. Требуется локальная проверка."]
    result = []
    for tag, code in sorted(codes.items()):
        if tags is not None and tag not in tags:
            continue
        if tag not in vault.entities or vault.entities[tag].label != "PERSON":
            result.append(WARNING_MARKER + "Нарушена привязка предупреждения о ФИО.")
            continue
        result.append(WARNING_MARKER + "ФИО " + tag + ": " +
                      REASONS.get(code, "Неизвестный результат нормализации. Проверьте вручную."))
    return result

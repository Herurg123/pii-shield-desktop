"""Человекочитаемый отчёт о подстановке. Не является разрешением на выдачу."""


def restoration_summary(report):
    if not report:
        return "Подстановка: НЕ ПРОВЕРЕНА."
    occurrences = report.get("token_occurrences", 0)
    unique = report.get("unique_known_tokens", len(report.get("used_tokens", [])))
    unresolved = report.get("unresolved_occurrences")
    parts = [f"Подстановка: {report.get('substitution_status', 'НЕ ПРОВЕРЕНА')}.",
             f"Восстановлено вхождений: {occurrences}; разных значений: {unique}."]
    if type(unresolved) is int:
        parts.append(f"Проблемных фрагментов: {unresolved}.")
    else:
        parts.append("Число проблемных вхождений не сохранено в старом отчёте.")
    parts.append(f"Неизвестных идентификаторов: {len(report.get('unknown_tokens', []))}; "
                 f"изменённых: {len(report.get('altered_tokens', []))}.")
    unused = len(report.get("unused_tokens", []))
    if unused:
        parts.append(f"Не использовано соответствий: {unused}. "
                     "Для нового ответа это не обязательно ошибка.")
    return " ".join(parts)

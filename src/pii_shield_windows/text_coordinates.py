"""Согласование координат Python и Qt QTextDocument.

QPlainTextEdit нормализует CRLF/CR и некоторые разделители в LF.
Индексы Python считают Unicode code points, а QTextCursor — UTF-16 code units.
Нужно получать позиции по *фактически отображаемому* toPlainText().
"""
from __future__ import annotations


def qt_code_unit_offset(displayed_text: str, py_offset: int) -> int:
    """Перевод позиции в отображаемой строке в UTF-16 offset для QTextCursor."""
    if py_offset < 0 or py_offset > len(displayed_text):
        raise ValueError("Позиция не относится к отображаемому тексту.")
    return len(displayed_text[:py_offset].encode("utf-16-le")) // 2


def qt_text_span(displayed_text: str, py_start: int, length: int) -> tuple[int, int]:
    """Возвращает [start, end) в координатах QTextDocument."""
    if length < 0 or py_start < 0 or py_start + length > len(displayed_text):
        raise ValueError("Неверные границы выделяемого фрагмента.")
    return (qt_code_unit_offset(displayed_text, py_start),
            qt_code_unit_offset(displayed_text, py_start + length))


def _qt_normalize(text: str) -> str:
    """Только документированные нормализации QTextDocument.toPlainText().

    Word использует U+00A0 (неразрывный пробел) внутри номеров телефонов.
    Qt возвращает вместо него U+0020; U+2028/U+2029 превращает в LF.
    Исходник, finding.value и Vault НЕ нормализуем, меняются только
    координаты отображения. Не удаляем/не схлопываем остальные пробелы.
    """
    return (text.replace("\r\n", "\n").replace("\r", "\n")
            .translate({0x00A0: 0x0020, 0x2028: 0x000A, 0x2029: 0x000A}))


def project_review_spans(
    original_text: str, displayed_text: str, original_issues: list[dict]
) -> list[tuple[dict, int, int]]:
    """Сопоставить реальные findings движка и их позиции в Qt.

    В отличие от повторного inspect_masked(displayed_text), сохраняет
    ИСХОДНЫЕ kind/value и потому не теряет идентичность подозрения при
    CRLF→LF и U+00A0→U+0020. Исходные значения не меняются; обе
    строки должны совпасть только после документированных Qt замен,
    иначе отказываем.
    """
    if _qt_normalize(original_text) != displayed_text:
        raise ValueError(
            "Текст предпросмотра отличается от проверенного результата. "
            "Ручное обезличивание остановлено."
        )
    result = []
    for issue in original_issues:
        start = issue.get("position")
        length = issue.get("length")
        if not isinstance(start, int) or not isinstance(length, int):
            raise ValueError("Некорректная запись положения подозрения.")
        if length == 0 and issue.get("replaceable") is False:
            result.append((issue, None, None))
            continue
        if start < 0 or length <= 0 or start + length > len(original_text):
            raise ValueError("Подозрение выходит за границы проверенного текста.")
        raw_fragment = original_text[start:start + length]
        if raw_fragment != issue.get("value"):
            raise ValueError("Содержимое подозрения не совпадает с проверенным текстом.")
        display_start = len(_qt_normalize(original_text[:start]))
        display_value = _qt_normalize(raw_fragment)
        if displayed_text[display_start:display_start + len(display_value)] != display_value:
            raise ValueError("Не удалось точно сопоставить подозрение с предпросмотром.")
        first, last = qt_text_span(
            displayed_text, display_start, len(display_value)
        )
        result.append((issue, first, last))
    return result


def raw_selection(original: str, displayed: str, first: int, last: int):
    """Точное исходное выделение по Qt UTF-16, включая NBSP и CRLF."""
    if not 0 <= first < last or _qt_normalize(original) != displayed:
        raise ValueError("Нет проверенного выделения.")
    # Сопоставляем только границы целых Unicode символов; CRLF — одна позиция.
    pos, raw = 0, 0
    boundaries = {0: 0}
    while raw < len(original) and pos < last:
        ch = original[raw]
        raw += 1
        if ch == "\r" and raw < len(original) and original[raw] == "\n":
            raw += 1
        pos += 2 if ord(ch) > 0xffff else 1
        boundaries[pos] = raw
    if first not in boundaries or last not in boundaries:
        raise ValueError("Граница выделения не совпадает с исходным символом.")
    return original[boundaries[first]:boundaries[last]]



def project_review_navigation(original: str, displayed: str, issue: dict):
    """Только координаты подсказки для ExtraSelection, не пользовательский выбор."""
    records = []
    if not issue.get("navigation"):
        return []
    for a,b in issue["navigation"]:
        if not isinstance(a,int) or not isinstance(b,int) or not 0 <= a < b <= len(original):
            raise ValueError("Некорректный ориентир предпросмотра.")
        records.append({"position":a,"length":b-a,"value":original[a:b]})
    return [(a,b) for _,a,b in project_review_spans(original, displayed, records)]


def project_review_anchor(original: str, displayed: str, issue: dict):
    """Переход к странице без фиктивного выделения."""
    pos = issue.get("navigation_anchor")
    if pos is None:
        return None
    if not isinstance(pos, int) or not 0 <= pos <= len(original) or _qt_normalize(original) != displayed:
        raise ValueError("Не подтверждена позиция страницы.")
    return qt_code_unit_offset(displayed, len(_qt_normalize(original[:pos])))

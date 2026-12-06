"""Строгая подстановка и пометка проблемных токенов без угадывания."""
from collections import Counter, defaultdict, deque
import re
from pii_shield.tags import LABELS, STRICT_TAG_RE, TAG_RE, tag_key

WARNING_MARKER = "!*!*! "
NO_TOKENS_WARNING = WARNING_MARKER + "В ответе не обнаружены псевдонимы.\n"
_SCOPE_FRAGMENT = re.compile(r"~p[0-9a-f]{6,}", re.IGNORECASE)
_LABEL_ALT = "|".join(LABELS)
# Только явные оболочки неизвестной метки / повреждённого номера.
# Никогда не используем этот поиск для самой подстановки.
_ANSWER_FRAGMENT = re.compile(
    rf"(?P<scope>~p[0-9a-z_~]*)"
    rf"|(?P<broken>(?:#{{1,2}}|\[\[|<)[ \t]*"
    rf"(?:(?:{_LABEL_ALT})(?:[ \t]*[_-][ \t]*[a-z0-9_?]{{0,128}})?"
    rf"|[a-z][a-z0-9]{{1,31}}_[a-z0-9_?]{{0,128}})"
    rf"[ \t]*(?:#{{1,2}}|\]\]|>))"
    rf"|(?P<incomplete>(?:#|\[\[|<)[ \t]*(?:{_LABEL_ALT})_"
    rf"(?:[a-z?][a-z0-9_?]{{0,128}}|(?=[ \t\r\n]|$)))",
    re.IGNORECASE,
)


def _parsed_key(match):
    digits = match.group("n")
    # GUI не выдаёт 128-значные номера, но чужой ответ может содержать
    # тысячи цифр. Не превращаем такой ввод в исключение int().
    return tag_key(match.group("label"),digits) if len(digits)<=128 else None


def source_token_spans(text, *, legacy=False):
    """Защищаем оформленные/проектные теги, не реальные IP/INN и т. п.

    Толерантный парсер нужен для диагностики ответа, а не для исключения
    реальных реквизитов из обработки исходника. Для исторического replay
    ручных решений сохраняется прежняя политика (legacy=True).
    """
    if legacy:
        return [m.span() for m in TAG_RE.finditer(text)]
    spans = [m.span() for m in STRICT_TAG_RE.finditer(text)]
    for m in TAG_RE.finditer(text):
        before = text[m.start():m.start("label")]
        after = text[m.end("n"):m.end()]
        # Явная оболочка или проектный суффикс — даже у повреждённого тега.
        # Голые LABEL_123, LABEL 123 и LABEL123 неоднозначны; не исключаем
        # их из распознавания реальных данных.
        tail = re.match(r"~p[\w~]*", text[m.end():], re.IGNORECASE)
        sep = text[m.end("label"):m.start("n")]
        wrapped = ("#" in before and "#" in after) or ("[[" in before and "]]" in after) or ("<" in before and ">" in after)
        attached = (before.endswith("#") or before.endswith("[[")) and "_" in sep
        # Markdown-заголовок "# IP 192.0.2.123" не является тегом.
        if wrapped or attached or m.group("scope") or tail:
            spans.append((m.start(), m.end() + (len(tail.group()) if tail else 0)))
    spans.extend(m.span() for m in _SCOPE_FRAGMENT.finditer(text))
    merged = []
    for a,b in sorted(set(spans)):
        if merged and a < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(b,merged[-1][1]))
        else:
            merged.append((a,b))
    return merged


def restore_sequential(text, vault):
    """Точное восстановление сохранённой маски, без каноничного fallback.

    Не поглощает декорации/пробелы соседних строк. Каждое вхождение
    использует только свой проверенный журнал, не очередную догадку.
    """
    queues = defaultdict(deque)
    for occurrence in vault.occurrences:
        queues[occurrence["tag"]].append(occurrence["original"])
    counts = Counter()
    unknown, altered = set(), set()
    def replace(m):
        tag = m.group()
        parsed = TAG_RE.fullmatch(tag)
        if parsed is None:
            altered.add("TOKEN")
            return tag
        key = _parsed_key(parsed)
        if key is None:
            unknown.add("TOKEN_NUMBER_TOO_LONG")
            return tag
        if key not in vault.entities:
            unknown.add(key)
            return tag
        if tag != vault.rendered(key):
            altered.add(key)
            return tag
        if not queues[key]:
            altered.add(key)
            return tag
        counts[key] += 1
        return queues[key].popleft()
    result = STRICT_TAG_RE.sub(replace,text)
    if any(queues.values()):
        altered.add("OCCURRENCE_LOG")
    return result, counts, unknown, altered


def restore_exact(text, vault, *, warnings=False, protect=None, edits=None, diagnostics=None):
    if edits is not None and (edits or protect is not None):
        raise ValueError("Для точных правок требуется пустой список и обычный текст.")
    def record(a,b,value):
        if edits is not None and text[a:b]!=value:
            edits.append((a,b,value))
        return value
    counts = Counter()
    unknown, altered = set(), set()
    parts = []
    pos = 0
    scope = vault.meta.get("tag_scope_v1") or ""

    def literal(value):
        return protect(value) if protect is not None else value

    def flagged(value, reason):
        if diagnostics is not None:
            diagnostics[reason] += 1
        return literal(WARNING_MARKER + reason + ": " + value) if warnings else value

    def fragment(gap, base):
        # Не оставляем явные испорченные оболочки и фрагменты scope
        # незамеченными, даже если толерантный LABEL_N не нашёлся.
        def mark(m):
            if m.group("scope") is not None:
                altered.add("SCOPE_FRAGMENT")
                reason = "Фрагмент проектного идентификатора"
            else:
                altered.add("MALFORMED_TAG")
                reason = "Повреждённый или неизвестный псевдоним"
            return record(base+m.start(),base+m.end(),flagged(m.group(), reason))
        return _ANSWER_FRAGMENT.sub(mark, gap)

    def inspect_gap(gap, base):
        chunks = []
        end = 0
        for m in TAG_RE.finditer(gap):
            chunks.append(fragment(gap[end:m.start()],base+end))
            key = _parsed_key(m)
            if key is None:
                unknown.add("TOKEN_NUMBER_TOO_LONG")
                reason = "Неизвестный псевдоним"
            elif key not in vault.entities:
                unknown.add(key)
                reason = "Неизвестный псевдоним"
            elif (m.group("scope") or "") != scope:
                unknown.add(key + ":scope")
                reason = "Чужой или неполный псевдоним"
            else:
                altered.add(key)
                reason = "Изменённый псевдоним"
            chunks.append(record(base+m.start(),base+m.end(),flagged(m.group(), reason)))
            end = m.end()
        chunks.append(fragment(gap[end:],base+end))
        return "".join(chunks)

    for m in STRICT_TAG_RE.finditer(text):
        if m.start() < pos:
            continue
        parts.append(inspect_gap(text[pos:m.start()],pos))
        token = m.group()
        end = m.end()
        tail = text[end:]
        # STRICT_TAG_RE может выделить только первые 24 hex из длинного scope.
        suffix_bad = bool((scope and "~" in token and re.match(r"[\w~]", tail))
                          or tail.lower().startswith("~p"))
        if suffix_bad:
            extra = re.match(r"[\w~]+", tail)
            if extra:
                end += len(extra.group())
        original = text[m.start():end]
        parsed = TAG_RE.fullmatch(token)
        if parsed is None:
            altered.add("TOKEN")
            parts.append(flagged(original, "Изменённый псевдоним"))
        else:
            key = _parsed_key(parsed)
            if key is None:
                unknown.add("TOKEN_NUMBER_TOO_LONG")
                parts.append(flagged(original, "Неизвестный псевдоним"))
            elif suffix_bad:
                altered.add(key)
                parts.append(flagged(original, "Изменённый псевдоним"))
            elif (parsed.group("scope") or "") != scope:
                unknown.add(key + ":scope")
                parts.append(flagged(original, "Чужой или неполный псевдоним"))
            elif key not in vault.entities:
                unknown.add(key)
                parts.append(flagged(original, "Неизвестный псевдоним"))
            elif token != vault.rendered(key):
                altered.add(key)
                parts.append(flagged(original, "Изменённый псевдоним"))
            else:
                ent = vault.entities[key]
                parts.append(literal(ent.nominative or ent.canonical))
                counts[key] += 1
        record(m.start(),end,parts[-1])
        pos = end
    parts.append(inspect_gap(text[pos:],pos))
    return "".join(parts), counts, unknown, altered

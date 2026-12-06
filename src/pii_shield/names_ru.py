# -*- coding: utf-8 -*-
"""Морфология русских ФИО без внешних зависимостей.

Задачи модуля:
  * распознать ФИО в свободном тексте (полные, с инициалами, «Имя Фамилия»);
  * склеить падежные варианты одного человека в одну сущность
    («Иванов», «Иванову», «Иванова И.И.» -> один и тот же #PERSON_1#).

Стемминг намеренно грубый и детерминированный: русская словоизменительная
морфология суффиксальна, поэтому усечение до 3 финальных «флективных» букв
надёжно склеивает падежные формы и почти не склеивает разные фамилии.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterator

from .dictionaries import (
    CAPITALIZED_STOPWORDS,
    GEO_PREFIXES,
    PATRONYMIC_SUFFIXES,
    PERSON_TRIGGERS,
    RU_FIRST_NAMES,
    SURNAME_SUFFIXES,
)

# Буквы, которые в русском несут словоизменительную нагрузку в исходе слова.
_FLEX = set("аяуюеёиыоьймх")
_MIN_STEM = 3
_MAX_STRIP = 3


_PATR_M_RE = re.compile(r"^(.*?(?:ович|евич|ьевич|иевич|ич))(?:[аеуойм]{1,3})?$")
_PATR_F_RE = re.compile(r"^(.*?(?:овн|евн|ьевн|иевн|иничн|ичн))(?:[аыеуойю]{1,3})?$")
_SURN_OV_RE = re.compile(r"^(.*(?:ов|ев|ёв|ин|ын))(?:а|у|ым|е|ой|ою|ы|ых|ыми|ому|ого)?$")
_SURN_SK_RE = re.compile(r"^(.*(?:ск|цк))(?:ий|ый|ая|ого|ому|им|ом|ой|ою|ую|ие|ых|их|ими)?$")


def norm(word: str) -> str:
    return word.lower().replace("ё", "е")


def stem(word: str) -> str:
    """Падежно-инвариантная основа слова."""
    w = norm(word)
    for _ in range(_MAX_STRIP):
        if len(w) <= _MIN_STEM or w[-1] not in _FLEX:
            break
        w = w[:-1]
    return w


_NAME_STEMS = {stem(n) for n in RU_FIRST_NAMES}
_STOP_STEMS = {stem(w) for w in CAPITALIZED_STOPWORDS}


def is_first_name(word: str) -> bool:
    return stem(word) in _NAME_STEMS


def is_patronymic(word: str) -> bool:
    """Отчество в любом падеже: Иванович, Ивановича, Ильичу, Ивановны…"""
    w = norm(word)
    if len(w) < 5:
        return False
    if w.endswith(PATRONYMIC_SUFFIXES):
        return True
    return bool(_PATR_M_RE.match(w) or _PATR_F_RE.match(w))


def looks_like_surname(word: str) -> bool:
    """Фамилия в любом падеже — по продуктивным суффиксам."""
    w = norm(word)
    if len(w) < 4 or w in _STOP_STEMS or stem(word) in _STOP_STEMS:
        return False
    if is_patronymic(word):
        return False
    if w.endswith(SURNAME_SUFFIXES):
        return True
    # склонённые формы на -ов/-ев/-ин и -ский/-цкий
    return bool(_SURN_OV_RE.match(w) or _SURN_SK_RE.match(w))


def is_stopword(word: str) -> bool:
    return word in CAPITALIZED_STOPWORDS or stem(word) in _STOP_STEMS


# --- токенизация --------------------------------------------------------------

_TOK_RE = re.compile(
    r"(?P<init>[А-ЯЁ]\.)"
    r"|(?P<cap>[А-ЯЁ][а-яё]+(?:-[А-ЯЁа-яё][а-яё]+)?)"
    r"|(?P<low>[а-яё]+(?:-[а-яё]+)?\.?)"
    r"|(?P<lat>[A-Za-z][A-Za-z'’\-]*)"
    r"|(?P<num>\d+)"
)


@dataclass(frozen=True)
class Token:
    kind: str
    text: str
    start: int
    end: int


def tokenize(text: str) -> list[Token]:
    out: list[Token] = []
    for m in _TOK_RE.finditer(text):
        kind = m.lastgroup or "other"
        out.append(Token(kind, m.group(0), m.start(), m.end()))
    return out


def _adjacent(text: str, a: Token, b: Token) -> bool:
    """Токены идут подряд (только пробел/неразрывный пробел между ними)."""
    gap = text[a.end:b.start]
    return gap == "" or re.fullmatch(r"[  ]{1,2}", gap) is not None


def _preceded_by(text: str, tok: Token, words: tuple[str, ...]) -> bool:
    left = text[max(0, tok.start - 24):tok.start].lower().strip()
    if not left:
        return False
    tail = re.split(r"[\s,;(]+", left)
    return bool(tail) and tail[-1] in words


# --- упоминания людей ---------------------------------------------------------


@dataclass
class PersonMention:
    start: int
    end: int
    surface: str
    surname: str = ""
    first: str = ""
    patronymic: str = ""
    initials: tuple[str, ...] = ()
    confidence: float = 1.0
    verbatim: bool = False  # contextual fallback: do not invent a grammatical form
    formatted: bool = False  # additional strong-evidence grammar, not ordinary prose

    @property
    def nominative(self) -> str:
        """ФИО в именительном падеже, восстановленное из этой словоформы."""
        if self.verbatim:
            return " ".join(self.surface.split())
        return to_nominative(self.surname, self.first, self.patronymic, self.initials)

    @property
    def key(self) -> tuple[str, str, str]:
        """Full components when known, initials only for abbreviated mentions."""
        if self.surname:
            gender = guess_gender(self.surname, self.first, self.patronymic)
            f = norm(_first_nominative(self.first, gender)) if self.first else (
                norm(self.initials[0]) if self.initials else "")
            p = norm(_patronymic_nominative(self.patronymic)[0]) if self.patronymic else (
                norm(self.initials[1]) if len(self.initials) > 1 else "")
            return (stem(self.surname), f, p)
        return ("", stem(self.first) if self.first else "",
                stem(self.patronymic) if self.patronymic else "")


def _mk(text: str, toks: list[Token], i: int, j: int, **kw) -> PersonMention:
    return PersonMention(toks[i].start, toks[j].end, text[toks[i].start:toks[j].end], **kw)


_PATR_MARKERS = frozenset(("оглы", "кызы", "угли", "гызы", "улы"))


def _valid_name_word(word: str) -> bool:
    return not is_stopword(word) or is_first_name(word)


def _ordinary_person_mentions(text: str, aggressive: bool = False) -> list[PersonMention]:
    toks = tokenize(text)
    out: list[PersonMention] = []
    n = len(toks)
    i = 0
    while i < n:
        t = toks[i]
        if t.kind not in ("cap", "init"):
            i += 1
            continue
        nxt = [toks[k] for k in range(i, min(i + 4, n))]
        adj = [True] + [_adjacent(text, nxt[k - 1], nxt[k]) for k in range(1, len(nxt))]

        def kinds(count: int) -> list[str]:
            return [x.kind for x in nxt[:count]] if len(nxt) >= count and all(adj[:count]) else []

        matched: PersonMention | None = None

        # Compound patronymics: keep the complete cultural suffix, including
        # in the canonical value. Only adjacent, whole capitalized words.
        for count in (4, 3):
            if kinds(count) not in (["cap"] * (count - 1) + ["low"],
                                    ["cap"] * count):
                continue
            marker = nxt[count - 1].text.rstrip(".")
            a, b = nxt[0].text, nxt[1].text
            if (norm(marker) in _PATR_MARKERS and not is_stopword(a)
                    and _valid_name_word(b) and not _after_geo_prefix(text, t)
                    and (count == 3 or _valid_name_word(nxt[2].text))):
                end = nxt[count - 1].start + len(marker)
                patronymic = " ".join([x.text for x in nxt[2:count-1]] + [marker])
                matched = PersonMention(t.start, end, text[t.start:end],
                                        surname=a, first=b, patronymic=patronymic)
                break

        # A standard patronymic is evidence even for rare given names. Keep
        # geographical/role stopwords in the surname position conservative.
        if matched is None and kinds(3) == ["cap", "cap", "cap"]:
            a, b, c = nxt[0].text, nxt[1].text, nxt[2].text
            if not _after_geo_prefix(text, t):
                if (is_patronymic(c) and not is_stopword(c) and not is_stopword(a)
                        and _valid_name_word(b)):
                    matched = _mk(text, toks, i, i + 2, surname=a, first=b, patronymic=c)
                elif (is_patronymic(b) and not is_stopword(b)
                      and _valid_name_word(a) and not is_stopword(c)):
                    matched = _mk(text, toks, i, i + 2, surname=c, first=a, patronymic=b)

        # 2. Фамилия И.И. / Фамилия И.
        if matched is None and kinds(3) == ["cap", "init", "init"]:
            a = nxt[0].text
            if not is_stopword(a) and (looks_like_surname(a) or _preceded_by(text, nxt[0], PERSON_TRIGGERS)):
                matched = _mk(text, toks, i, i + 2, surname=a,
                              initials=(nxt[1].text[0], nxt[2].text[0]))
        if matched is None and kinds(2) == ["cap", "init"]:
            a = nxt[0].text
            if not is_stopword(a) and looks_like_surname(a):
                matched = _mk(text, toks, i, i + 1, surname=a, initials=(nxt[1].text[0],))

        # 3. И.И. Фамилия / И. Фамилия
        if matched is None and kinds(3) == ["init", "init", "cap"]:
            c = nxt[2].text
            if not is_stopword(c) and (looks_like_surname(c) or _preceded_by(text, nxt[0], PERSON_TRIGGERS)):
                matched = _mk(text, toks, i, i + 2, surname=c,
                              initials=(nxt[0].text[0], nxt[1].text[0]))
        if matched is None and kinds(2) == ["init", "cap"]:
            c = nxt[1].text
            if not is_stopword(c) and looks_like_surname(c):
                matched = _mk(text, toks, i, i + 1, surname=c, initials=(nxt[0].text[0],))

        # 4. Имя Фамилия / Фамилия Имя / Имя Отчество
        if matched is None and kinds(2) == ["cap", "cap"]:
            a, b = nxt[0].text, nxt[1].text
            if not (is_stopword(a) or is_stopword(b)) and not _after_geo_prefix(text, nxt[0]):
                if is_first_name(a) and is_patronymic(b):
                    matched = _mk(text, toks, i, i + 1, first=a, patronymic=b)
                elif is_first_name(a) and looks_like_surname(b):
                    matched = _mk(text, toks, i, i + 1, first=a, surname=b)
                elif looks_like_surname(a) and is_first_name(b):
                    matched = _mk(text, toks, i, i + 1, surname=a, first=b)

        # 5. Одиночная фамилия после должности/обращения
        if matched is None and t.kind == "cap" and not is_stopword(t.text):
            if looks_like_surname(t.text) and not _after_geo_prefix(text, t):
                if _preceded_by(text, t, PERSON_TRIGGERS) or aggressive:
                    matched = _mk(text, toks, i, i, surname=t.text, confidence=0.6)

        if matched is not None:
            out.append(matched)
            while i < n and toks[i].start < matched.end:
                i += 1
        else:
            i += 1
    return out


# Additional grammar deliberately separate from ordinary prose. A full
# capitalized/uppercase name requires a known given name and a patronymic.
# Lowercase and tab/newline/comma separators require an explicit name label.
# Offsets and surface are always from the original text.
_FORMAT_WORD = r"[А-ЯЁа-яё]{2,40}(?:-[А-ЯЁа-яё]{2,40}){0,2}"
_DISPLAY_PART = r"(?:[А-ЯЁ][а-яё]{1,39}|[А-ЯЁ]{2,40})"
_DISPLAY_WORD = rf"{_DISPLAY_PART}(?:-{_DISPLAY_PART}){{0,2}}"
_FORMAT_HSPACE = r"[ \t\u00a0\u202f]{1,16}"
_FORMAT_GAP = rf"(?:{_FORMAT_HSPACE}|[ \t\u00a0\u202f]{{0,16}}\r?\n[ \t\u00a0\u202f]{{0,16}})"
_FORMAT_TRIPLE = rf"(?P<a>{_FORMAT_WORD})(?P<g1>,?{_FORMAT_GAP})(?P<b>{_FORMAT_WORD})(?P<g2>{_FORMAT_GAP})(?P<c>{_FORMAT_WORD})(?![\w-])"
_EXPLICIT_NAME = re.compile(
    rf"(?<!\w)(?:фио|ф\.[ \t]*и\.[ \t]*о\.?|фамилия[ \t]*,[ \t]*имя[ \t]*,[ \t]*отчество)[ \t]*:[ \t\u00a0\u202f]{{0,16}}{_FORMAT_TRIPLE}", re.I)
_DISPLAY_NAME = re.compile(
    rf"(?=(?<![\w-])(?P<a>{_DISPLAY_WORD})(?P<g1>[ \u00a0\u202f]{{1,16}})"
    rf"(?P<b>{_DISPLAY_WORD})[ \u00a0\u202f]{{1,16}}(?P<c>{_DISPLAY_WORD})(?![\w-]))")
_UPPER_SURNAME = r"[А-ЯЁ]{2,40}(?:-[А-ЯЁ]{2,40}){0,2}"
_INITIALS = r"(?P<i1>[А-ЯЁ])\.(?:[ \u00a0\u202f]{0,16}(?P<i2>[А-ЯЁ])\.)?"
_UPPER_INITIALS_AFTER = re.compile(rf"(?<![\w-])(?P<s>{_UPPER_SURNAME})[ \u00a0\u202f]{{1,16}}{_INITIALS}(?![\w-])")
_UPPER_INITIALS_BEFORE = re.compile(rf"(?<![\w-]){_INITIALS}[ \u00a0\u202f]{{1,16}}(?P<s>{_UPPER_SURNAME})(?![\w-])")


def _formatted_person_mentions(text: str) -> list[PersonMention]:
    out = []

    def surname(word):
        return not (is_stopword(word) or is_first_name(word) or is_patronymic(word))

    def first(word):
        return all(is_first_name(w) for w in word.split('-'))

    def patronymic(word):
        return is_patronymic(word) and not is_stopword(word)

    def add(start,end,surname,first="",patronymic="",initials=()):
        if _after_geo_prefix(text, Token('cap',surname,start,end)):
            return
        if any(start < prev.end and prev.start < end for prev in out):
            return
        out.append(PersonMention(start,end,text[start:end],surname=surname.title(),first=first.title(),
                                 patronymic=patronymic.title(),initials=initials,formatted=True))

    for pattern in (_EXPLICIT_NAME, _DISPLAY_NAME):
        for m in pattern.finditer(text):
            a, b, c = (m.group(k) for k in ('a','b','c'))
            start, end = m.start('a'), m.end('c')
            # At most one soft line wrap; no join of separate paragraphs.
            if text[start:end].count('\n') > 1:
                continue
            if surname(a) and first(b) and patronymic(c):
                add(start,end,a,b,c)
            elif ',' not in m.group('g1') and first(a) and patronymic(b) and surname(c):
                add(start,end,c,a,b)
    for pattern in (_UPPER_INITIALS_AFTER,_UPPER_INITIALS_BEFORE):
        for m in pattern.finditer(text):
            a=m.group('s')
            if surname(a) and looks_like_surname(a):
                add(m.start(),m.end(),a,initials=tuple(x for x in (m.group('i1'),m.group('i2')) if x))
    return out


def find_person_mentions(text: str, aggressive: bool = False) -> list[PersonMention]:
    ordinary = _ordinary_person_mentions(text, aggressive)
    for candidate in _formatted_person_mentions(text):
        overlaps = [m for m in ordinary if m.start < candidate.end and candidate.start < m.end]
        # Do not replace a complete ordinary parse or consume an independent
        # name. Only supersede strict subranges of the formatted name.
        if any(m.start < candidate.start or m.end > candidate.end or
               (m.start == candidate.start and m.end == candidate.end) for m in overlaps):
            continue
        ordinary = [m for m in ordinary if m not in overlaps]
        ordinary.append(candidate)
    return sorted(ordinary,key=lambda m:m.start)


_NAME_HEADER = re.compile(r"(?:фио|ф\.?\s*и\.?\s*о\.?|фамилия\s*[, ]\s*имя\s*[, ]\s*отчество|фамилия\s+и\s+имя)\s*:?", re.I)
_CELL_WORD = re.compile(r"[А-ЯЁ][а-яё]+(?:-[А-ЯЁа-яё][а-яё]+)?")


def is_person_header(header: str) -> bool:
    """Explicit full-name column, not arbitrary job/customer headers."""
    return _NAME_HEADER.fullmatch(header.strip()) is not None


def person_from_cell(unit: str, context: str) -> PersonMention | None:
    """Conservative full-cell fallback; same structured person key as prose."""
    if not is_person_header(context):
        return None
    value = unit.strip()
    start = len(unit) - len(unit.lstrip())
    # A virtual label is sufficient evidence for formatted variants in a
    # confirmed name cell. Return actual cell offsets, not prefix offsets.
    prefix = "ФИО: "
    formatted = _formatted_person_mentions(prefix + value)
    if len(formatted) == 1 and formatted[0].start == len(prefix) and formatted[0].end == len(prefix)+len(value):
        from dataclasses import replace
        return replace(formatted[0],start=start,end=start+len(value))
    words = value.split()
    if not 2 <= len(words) <= 3 or not all(_CELL_WORD.fullmatch(w) for w in words):
        return None
    # Prefer the normal parser whenever it recognizes the whole cell.
    mentions = find_person_mentions(value)
    if len(mentions) == 1 and mentions[0].start == 0 and mentions[0].end == len(value):
        from dataclasses import replace
        return replace(mentions[0], start=start, end=start + len(value))
    if is_stopword(words[0]) or not all(_valid_name_word(w) for w in words[1:]):
        return None
    return PersonMention(start, start + len(value), value, surname=words[0],
                         first=words[1], patronymic=words[2] if len(words) == 3 else "",
                         verbatim=True)


def _after_geo_prefix(text: str, tok: Token) -> bool:
    left = text[max(0, tok.start - 12):tok.start].lower()
    return any(left.rstrip().endswith(p) for p in GEO_PREFIXES)


# --- восстановление именительного падежа ---------------------------------

#: мужские имена на -а/-я — исключения для определения пола
MALE_A_NAMES = {"никита", "илья", "кузьма", "фома", "лука", "савва", "данила",
                "гаврила", "мина", "сила", "фока"}


def _is_female_name(name: str) -> bool:
    return name.endswith(("а", "я")) and name not in MALE_A_NAMES


def _build_name_index() -> tuple[dict[str, list[str]], dict[str, list[str]], dict[str, list[str]]]:
    """Основа имени -> все именительные варианты, отдельно по родам.

    Одной основе может отвечать несколько имён («соф» — София и Софья,
    «федор» — Фёдор и Федор). Выбор между ними делается уже по конкретной
    словоформе, см. _first_nominative.
    """
    male: dict[str, list[str]] = {}
    female: dict[str, list[str]] = {}
    any_: dict[str, list[str]] = {}
    for name in sorted(RU_FIRST_NAMES):
        key = stem(name)
        target = female if _is_female_name(name) else male
        for table in (target, any_):
            table.setdefault(key, []).append(name.capitalize())
    return male, female, any_


_NAME_M, _NAME_F, _NAME_BY_STEM = _build_name_index()


def _common_prefix(a: str, b: str) -> int:
    n = 0
    for x, y in zip(a, b):
        if x != y:
            break
        n += 1
    return n

def _patronymic_nominative(word: str) -> tuple[str, str]:
    """Вернуть (именительный падеж, пол) для отчества."""
    words = word.split()
    if words and norm(words[-1]) in _PATR_MARKERS:
        marker = words[-1]
        # Do not inflect an unfamiliar compound patronymic speculatively.
        return word, "f" if norm(marker) in {"кызы", "гызы"} else "m"
    w = word.lower()
    m = _PATR_M_RE.match(w)
    if m:
        return m.group(1).capitalize(), "m"
    m = _PATR_F_RE.match(w)
    if m:
        return (m.group(1) + "а").capitalize(), "f"
    return word, ""


def _surname_nominative(word: str, gender: str) -> str:
    """Фамилия в именительном падеже. Без известного рода не преобразуем:
    «Петрова» без имени и отчества может быть и женской формой,
    и родительным падежом от «Петров» — угадывать нельзя."""
    if not gender:
        return word if word[:1].isupper() else word.capitalize()
    w = word.lower()
    m = _SURN_OV_RE.match(w)
    if m:
        base = m.group(1)
        return (base + ("а" if gender == "f" else "")).capitalize()
    m = _SURN_SK_RE.match(w)
    if m:
        base = m.group(1)
        return (base + ("ая" if gender == "f" else "ий")).capitalize()
    return word if word[:1].isupper() else word.capitalize()


def _first_nominative(word: str, gender: str = "") -> str:
    """Именительный падеж имени по любой словоформе."""
    key = stem(word)
    table = {"m": _NAME_M, "f": _NAME_F}.get(gender)
    candidates = (table or {}).get(key) or _NAME_BY_STEM.get(key)
    if not candidates:
        return word.capitalize()
    if len(candidates) == 1:
        return candidates[0]
    low = word.lower()
    # «Софьи» ближе к «Софья», чем к «София»; «Фёдора» — к «Фёдор», не к «Федор»
    return max(candidates, key=lambda c: (_common_prefix(low, c.lower()), -len(c)))


def guess_gender(surname: str = "", first: str = "", patronymic: str = "") -> str:
    if patronymic:
        _, g = _patronymic_nominative(patronymic)
        if g:
            return g
    low = norm(surname)
    if low.endswith(("ой", "ою", "ая", "ей")):
        return "f"
    if first:
        key = stem(first)
        in_m, in_f = key in _NAME_M, key in _NAME_F
        if in_f and not in_m:
            return "f"
        if in_m and not in_f:
            return "m"
        if _is_female_name(norm(first)):
            return "f"
    return ""


def to_nominative(surname: str = "", first: str = "", patronymic: str = "",
                  initials: tuple[str, ...] = ()) -> str:
    """Собрать ФИО в именительном падеже из любой падежной формы.

    Нужно для обратной подстановки в ответ модели: если в документе человек
    упомянут только как «Кузнецову Ивану Петровичу», подставлять эту форму
    в новый текст неправильно — вернём «Кузнецов Иван Петрович».
    """
    gender = guess_gender(surname, first, patronymic)
    parts: list[str] = []
    if surname:
        parts.append(_surname_nominative(surname, gender))
    if first:
        parts.append(_first_nominative(first, gender))
    elif initials:
        parts.append(" ".join(f"{i.upper()}." for i in initials))
    if patronymic:
        parts.append(_patronymic_nominative(patronymic)[0])
    return " ".join(parts)


def find_repeat_mentions(text: str, known_stems: dict[str, tuple[str, str, str]],
                         covered: list[tuple[int, int]]) -> list[tuple[int, int, tuple[str, str, str]]]:
    """Второй проход: одиночные словоформы уже известных людей.

    `known_stems` — основа слова -> ключ персоны. Возвращает спаны, которые
    ещё не покрыты (`covered` — отсортированные интервалы первого прохода).
    """
    hits: list[tuple[int, int, tuple[str, str, str]]] = []
    for tok in tokenize(text):
        if tok.kind != "cap" or _after_geo_prefix(text, tok):
            continue
        # A known given name can also be a city/month/ordinary term. The
        # newly relaxed full-name grammar must not hide that standalone word
        # without evidence of a person.
        if is_stopword(tok.text) and not _preceded_by(text, tok, PERSON_TRIGGERS):
            continue
        if any(s <= tok.start < e for s, e in covered):
            continue
        key = known_stems.get(stem(tok.text))
        if key is not None:
            hits.append((tok.start, tok.end, key))
    return hits


# --- Каноническая форма по наблюдаемым вариантам одной сущности ---
# Не выводим фамилию из окончания косвенной формы. Проверяем *прямое*
# склонение кандидата, который уже буквально присутствует в источнике.
_CASES = ("n", "g", "d", "a", "i", "p")


def _noun_cases(word: str, gender: str, *, surname: bool = False) -> dict[str, set[str]]:
    """Ограниченные парадигмы для проверки, не генератор новых фамилий."""
    w = norm(word)
    if not w or not re.fullmatch(r"[а-я]+", w):
        return {}
    base, tail = w[:-1], w[-1]
    forms: tuple[str, ...]
    if surname and (w.endswith(("ых", "их", "ко")) or tail in "оеэиую"
                    or (gender == "f" and tail not in "ая")):
        forms = (w,) * 6
    elif tail == "а" and base:
        forms = (w, base + ("и" if base[-1] in "гкхжчшщ" else "ы"),
                 base + "е", base + "у", base + "ой", base + "е")
    elif tail == "я" and base:
        loc = base + ("и" if base.endswith("и") else "е")
        forms = (w, base + "и", loc, base + "ю", base + "ей", loc)
    elif tail == "й" and gender == "m" and base:
        if surname and w.endswith(("ий", "ый", "ой")):
            return {}  # Не угадываем тип адъективной фамилии.
        forms = (w, base + "я", base + "ю", base + "я", base + "ем",
                 base + ("и" if base.endswith("и") else "е"))
    elif tail == "ь" and gender == "m" and base:
        forms = (w, base + "я", base + "ю", base + "я", base + "ем", base + "е")
    elif tail == "ь" and gender == "f" and base and not surname:
        forms = (w, base + "и", base + "и", w, base + "ью", base + "и")
    elif gender == "m" and tail in "бвгджзклмнпрстфхцчшщ":
        forms = (w, w + "а", w + "у", w + "а", w + "ом", w + "е")
    else:
        return {}
    result = {case: {value} for case, value in zip(_CASES, forms)}
    if gender == "m" and tail in "жчшщц" and forms[4] == w + "ом":
        result["i"].add(w + "ем")
    if tail == "а" and forms[4] != w:
        result["i"].add(base + "ою")
        if base[-1] in "жчшщц":
            result["i"].update({base + "ей", base + "ею"})
    if tail == "я" and forms[4] != w:
        result["i"].add(base + "ею")
    return result


def review_nominative(variants: list[str], current: str) -> tuple[str, str]:
    """Вернуть (статус, предложение) только по вариантам одной сущности.

    Меняется исключительно фамилия, буквально наблюдавшаяся в источнике.
    Полное ФИО задаёт пол и согласованный падеж имени/отчества. Одиночная
    фамилия считается свидетельством только при совпадении основы и
    совместимости со ВСЕМИ наблюдаемыми формами. Ключи сущностей неизменны.
    При недостатке данных сохраняем текущую форму и возвращаем предупреждение.
    """
    anchors = []
    singles = []
    for value in variants:
        value = value.strip()
        mentions = find_person_mentions(value)
        if (len(mentions) == 1 and mentions[0].start == 0
                and mentions[0].end == len(value)):
            m = mentions[0]
            if m.surname and m.first and m.patronymic and not m.initials:
                anchors.append(m)
        if _CELL_WORD.fullmatch(value):
            singles.append(value)
    if not anchors:
        return "unchanged", current
    # Составные/неизвестные отчества не склоняем по непроверенной модели.
    a = anchors[0]
    p, gender = _patronymic_nominative(a.patronymic)
    if not gender or len(p.split()) != 1:
        return "unchanged", current
    f = _first_nominative(a.first, gender)
    if norm(f) not in {norm(n) for n in RU_FIRST_NAMES}:
        return "unchanged", current
    parts = current.split()
    if len(parts) != 3 or tuple(map(norm, parts[1:])) != (norm(f), norm(p)):
        return "unchanged", current
    if any(_patronymic_nominative(m.patronymic)[1] != gender
           or norm(_patronymic_nominative(m.patronymic)[0]) != norm(p)
           or norm(_first_nominative(m.first, gender)) != norm(f)
           or stem(m.surname) != stem(a.surname) for m in anchors):
        return "conflicting_evidence", current
    # Существующие правила для продуктивных фамилий остаются без изменений.
    if all((_SURN_OV_RE.fullmatch(norm(m.surname)) or _SURN_SK_RE.fullmatch(norm(m.surname)))
           and norm(_surname_nominative(m.surname, gender)) == norm(parts[0]) for m in anchors):
        return "unchanged", current
    f_cases, p_cases = _noun_cases(f, gender), _noun_cases(p, gender)
    if not f_cases or not p_cases:
        return "unconfirmed_surname", current
    evidence = []
    for m in anchors:
        cases = {c for c in _CASES if norm(m.first) in f_cases[c]
                 and norm(m.patronymic) in p_cases[c]}
        if not cases:
            return "inconsistent_case", current
        evidence.append((m.surname, cases))
    observed = {m.surname for m in anchors}
    # Не принять отдельное имя/отчество за фамилию при совпадении основ.
    if stem(a.surname) not in {stem(f), stem(p)}:
        observed.update(s for s in singles if stem(s) == stem(a.surname))
    candidates = []
    for candidate in sorted(observed):
        paradigm = _noun_cases(candidate, gender, surname=True)
        if not paradigm:
            # Не склоняем сложные фамилии, но буквальное полное ФИО в
            # именительном падеже остаётся допустимым свидетельством.
            if all(norm(s) == norm(candidate) and "n" in cases for s, cases in evidence):
                candidates.append(candidate)
            continue
        if not all(any(norm(s) in paradigm[c] for c in cases) for s, cases in evidence):
            continue
        all_forms = set().union(*paradigm.values())
        if not all(norm(s) in all_forms for s in observed):
            continue
        # Единичное косвенное ФИО с -е/-у/-ю/-и может быть как склонённой,
        # так и несклоняемой фамилией. Не объявляем её подтверждённой.
        if (len({norm(s) for s in observed}) == 1 and not any("n" in c for _, c in evidence)
                and norm(candidate).endswith(("е", "у", "ю", "и", "ы", "ой", "ей"))):
            continue
        candidates.append(candidate)
    if len(candidates) != 1:
        return ("ambiguous_surname" if candidates else "unconfirmed_surname"), current
    proposed = " ".join([candidates[0], *parts[1:]])
    return ("correction", proposed) if proposed != current else ("unchanged", current)

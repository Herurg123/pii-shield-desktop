# -*- coding: utf-8 -*-
"""Детекторы структурированных персональных данных (RU + международные).

Каждый детектор возвращает Span. Приоритет решает конфликты перекрытий:
чем выше число, тем «сильнее» детектор (при равном приоритете побеждает
более длинный спан).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Iterator

from .tags import STRICT_TAG_RE, TAG_RE
from .dictionaries import (BIRTH_CONTEXT, LEGAL_FORMS, ORG_SHORT_FORM_PATTERN,
                           ORG_LONG_FORM_PATTERN, ORG_OPEN_QUOTE_PATTERN, read_org_quoted_name,
                           KZ_ORG_PREFIX, KZ_ORG_SUFFIX, KZ_SPECIFIC_LETTERS, kz_quoted_suffix)

# ------------------------------------------------------------------ структуры


@dataclass
class Span:
    start: int
    end: int
    label: str
    value: str
    priority: int = 50
    note: str = ""
    #: подсказка для обратной подстановки (напр. ФИО в именительном падеже)
    hint: str = ""

    def __len__(self) -> int:  # noqa: D105
        return self.end - self.start


# Optional provenance, not permission to replace. Empty means legacy/unknown.
ADDRESS_GEOMETRY_REASONS = frozenset({"", "pdf_line_stream_mismatch", "pdf_table_geometry_error",
                                     "pdf_line_intersects_cells", "pdf_interleaved_cell",
                                     "pdf_unruled_header", "pdf_unsupported_orientation", "docx_multi_unit"})


@dataclass(frozen=True)
class AddressRegion:
    """One contiguous confirmed address-search region in a single text unit.

    Offsets are half-open Python character offsets, never PDF coordinates.
    Context is an explicit label from a confirmed neighbouring cell.
    Unreliable regions permit review but no automatic ADDRESS replacement.
    """
    start: int
    end: int
    context: str = ""
    reliable: bool = True
    geometry_reason: str = ""


Detector = Callable[[str], Iterator[Span]]
_REGISTRY: list[tuple[str, Detector]] = []


def detector(name: str):
    def wrap(fn: Detector) -> Detector:
        _REGISTRY.append((name, fn))
        return fn
    return wrap


def all_detectors() -> list[tuple[str, Detector]]:
    return list(_REGISTRY)


# ------------------------------------------------------------------ валидаторы


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


def luhn_ok(num: str) -> bool:
    d = _digits(num)
    if not 12 <= len(d) <= 19:
        return False
    total, alt = 0, False
    for ch in reversed(d):
        v = ord(ch) - 48
        if alt:
            v *= 2
            if v > 9:
                v -= 9
        total += v
        alt = not alt
    return total % 10 == 0


def snils_ok(num: str) -> bool:
    d = _digits(num)
    if len(d) != 11 or len(set(d[:9])) == 1:
        return False
    s = sum(int(d[i]) * (9 - i) for i in range(9))
    if s < 100:
        ctrl = s
    elif s in (100, 101):
        ctrl = 0
    else:
        s %= 101
        ctrl = 0 if s in (100, 101) else s
    return ctrl == int(d[9:])


def inn_ok(num: str) -> bool:
    d = _digits(num)
    if len(d) == 10:
        w = (2, 4, 10, 3, 5, 9, 4, 6, 8)
        c = sum(int(d[i]) * w[i] for i in range(9)) % 11 % 10
        return c == int(d[9])
    if len(d) == 12:
        w1 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        w2 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        c1 = sum(int(d[i]) * w1[i] for i in range(10)) % 11 % 10
        c2 = sum(int(d[i]) * w2[i] for i in range(11)) % 11 % 10
        return c1 == int(d[10]) and c2 == int(d[11])
    return False


def ogrn_ok(num: str) -> bool:
    d = _digits(num)
    if len(d) == 13:
        return int(d[:12]) % 11 % 10 == int(d[12])
    if len(d) == 15:
        return int(d[:14]) % 13 % 10 == int(d[14])
    return False


def iban_ok(s: str) -> bool:
    t = re.sub(r"\s", "", s).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{10,30}", t):
        return False
    t = t[4:] + t[:4]
    conv = "".join(str(ord(c) - 55) if c.isalpha() else c for c in t)
    return int(conv) % 97 == 1


def _has_context(text: str, pos: int, words: tuple[str, ...], window: int = 42) -> bool:
    left = text[max(0, pos - window):pos].lower()
    return any(w in left for w in words)


# ------------------------------------------------------------------ детекторы

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}\b")


@detector("email")
def d_email(text: str) -> Iterator[Span]:
    for m in EMAIL_RE.finditer(text):
        yield Span(m.start(), m.end(), "EMAIL", m.group(0), 95)


URL_RE = re.compile(r"\bhttps?://[^\s<>\"')\]]+|\bwww\.[A-Za-z0-9.\-]+\.[A-Za-z]{2,12}[^\s<>\"')\]]*")


@detector("url")
def d_url(text: str) -> Iterator[Span]:
    for m in URL_RE.finditer(text):
        yield Span(m.start(), m.end(), "URL", m.group(0), 40)


HANDLE_RE = re.compile(r"(?<![\w@./])@[A-Za-z][A-Za-z0-9_]{3,31}\b")


@detector("handle")
def d_handle(text: str) -> Iterator[Span]:
    for m in HANDLE_RE.finditer(text):
        yield Span(m.start(), m.end(), "HANDLE", m.group(0), 85)


# Явные национальные идентификаторы Казахстана. Контрольная цифра не
# является разрешением оставить открытым значение из подписанного поля.
_KZ_ID_LABELS = {"иин": "IIN", "жсн": "IIN", "iin": "IIN",
                 "бин": "BIN", "бсн": "BIN", "bin": "BIN"}
_KZ_ID_FIELD = re.compile(
    r"(?<!\w)(?P<label>ИИН|ЖСН|IIN|БИН|БСН|BIN)(?!\w)"
    r"(?P<sep>[ \t\u00a0\u202f]*[:=№][ \t\u00a0\u202f]*(?:\r?\n[ \t\u00a0\u202f]*)?|[ \t\u00a0\u202f]+)", re.I)
_KZ_ID_HEADER = re.compile(r"(?:ИИН|ЖСН|IIN|БИН|БСН|BIN)[ \t]*[:=№]?", re.I)
_KZ_ID_DIGITS = re.compile(r"\d(?:[ \u00a0\u202f-]*\d)*")
_KZ_ID_TOKEN = re.compile(r"[^ \t\r\n;,]+")


def is_kz_id_header(text: str) -> bool:
    return bool(_KZ_ID_HEADER.fullmatch(text.strip()))


def kz_id_fields(text: str):
    """Диапазоны явно подписанных полей; safe=False требует проверки."""
    for field in _KZ_ID_FIELD.finditer(text):
        label = _KZ_ID_LABELS[field["label"].casefold()]
        start = field.end()
        tagged = STRICT_TAG_RE.match(text, start)
        if tagged:
            match = TAG_RE.fullmatch(tagged[0])
            if not match or match["label"].upper() != label:
                yield start, tagged.end(), label, False
            continue
        token = _KZ_ID_TOKEN.match(text, start)
        number = _KZ_ID_DIGITS.match(text, start)
        if not number:
            explicit = any(c in ":=№" for c in field["sep"])
            absent = {"нет", "не", "отсутствует", "unknown", "none", "n/a", "-", "—"}
            if token and is_kz_id_header(token[0]):
                continue
            if token and (any(c.isdecimal() for c in token[0]) or
                          (explicit and token[0].casefold().rstrip(".") not in absent)):
                yield start, token.end(), label, False
            continue
        end = number.end()
        if token and token.end() > end:
            tail = text[end:token.end()]
            if tail not in (".", ")", "]", "}", "»", '"', "'"):
                yield start, token.end(), label, False
                continue
        if end < len(text) and (text[end].isalnum() or text[end] in "_/\u200b\u200c\u200d\ufeff"):
            tail = _KZ_ID_TOKEN.match(text, end)
            yield start, tail.end() if tail else end + 1, label, False
            continue
        raw = number[0]
        # Повреждённая следующая группа не должна скрываться за частичной маской.
        follow = re.match(r"[ \u00a0\u202f]+([^ \t\r\n;,]+)", text[end:])
        if follow and any(c.isdecimal() for c in follow[1]) and any(c.isalpha() for c in follow[1]):
            yield start, end + follow.end(), label, False
            continue
        count = sum(c.isdecimal() for c in raw)
        grouped = any(not c.isdecimal() for c in raw)
        yield start, end, label, 1 <= count <= 20 and (not grouped or count <= 12)


@detector("kz_id")
def d_kz_id(text: str) -> Iterator[Span]:
    for start, end, label, safe in kz_id_fields(text):
        if safe:
            yield Span(start, end, label, text[start:end], 120)


def iin_check_digit(prefix: str) -> int | None:
    """МВД РК №521: математическая проверка 11 цифр, не проверка личности."""
    if len(prefix) != 11 or not prefix.isascii() or not prefix.isdecimal():
        raise ValueError("Для расчёта ИИН нужны 11 цифр ASCII")
    digits = [int(c) for c in prefix]
    first = sum(a*b for a,b in zip(digits, range(1,12))) % 11
    if first != 10:
        return first
    second = sum(a*b for a,b in zip(digits, (*range(3,12),1,2))) % 11
    return second if second != 10 else None


PHONE_CTX = ("тел", "phone", "моб", "факс", "fax", "whatsapp", "viber", "telegram", "звон", "call")
_PHONE_CAND = re.compile(r"(?<![\d\w])\+?[\d][\d \t\-()–—.]{7,22}\d(?![\d\w])")


@detector("phone")
def d_phone(text: str) -> Iterator[Span]:
    for m in _PHONE_CAND.finditer(text):
        raw = m.group(0)
        d = _digits(raw)
        if not 10 <= len(d) <= 15:
            continue
        plus = raw.lstrip().startswith("+")
        formatted = bool(re.search(r"[\s\-()]", raw.strip()))
        ru = len(d) == 11 and d[0] in "78"
        if not (plus or ru or (formatted and len(d) >= 10) or _has_context(text, m.start(), PHONE_CTX)):
            continue
        s, e = m.start(), m.end()
        while s < e and text[s] in " \t":
            s += 1
        yield Span(s, e, "PHONE", text[s:e], 88)


SNILS_RE = re.compile(r"(?<!\d)\d{3}[\- ]\d{3}[\- ]\d{3}[ \-]\d{2}(?!\d)|(?<!\d)\d{11}(?!\d)")
_SNILS_LATIN_CTX = re.compile(r"(?i)(?<!\w)SNILS[ \t]*(?:[_:\-][ \t]*)?\Z")


@detector("snils")
def d_snils(text: str) -> Iterator[Span]:
    for m in SNILS_RE.finditer(text):
        raw = m.group(0)
        ok = snils_ok(raw)
        # Латинская метка в начале отдельного поля, в том числе SNILS_...
        # или SNILS...; не считать частью метки более длинное слово.
        ctx = (_has_context(text, m.start(), ("снилс", "снилc", "страхов", "пенсион"))
               or bool(_SNILS_LATIN_CTX.search(text, max(0, m.start()-42), m.start())))
        formatted = bool(re.search(r"[\-\s]", raw))
        if ok and (formatted or ctx):
            yield Span(m.start(), m.end(), "SNILS", raw, 94)
        elif ctx:
            # ключевое слово важнее контрольной суммы — иначе номер уедет
            # в телефоны и потеряет правильную метку
            yield Span(m.start(), m.end(), "SNILS", raw, 92)


INN_RE = re.compile(r"(?<!\d)\d{10}(?!\d)|(?<!\d)\d{12}(?!\d)")


@detector("inn")
def d_inn(text: str) -> Iterator[Span]:
    for m in INN_RE.finditer(text):
        raw = m.group(0)
        ctx = _has_context(text, m.start(), ("инн", "inn", "налогоплат"))
        ok = inn_ok(raw)
        if ctx:
            # при явном ключевом слове маскируем даже если контрольная сумма
            # не сошлась: это всё равно чей-то идентификатор.
            yield Span(m.start(), m.end(), "INN", raw, 90 if ok else 75)
        elif ok and len(raw) == 12:
            yield Span(m.start(), m.end(), "INN", raw, 70)


OGRN_RE = re.compile(r"(?<!\d)\d{13}(?!\d)|(?<!\d)\d{15}(?!\d)")


@detector("ogrn")
def d_ogrn(text: str) -> Iterator[Span]:
    for m in OGRN_RE.finditer(text):
        ok = ogrn_ok(m.group(0))
        ctx = _has_context(text, m.start(), ("огрн", "ogrn"))
        if ok or ctx:
            # ключевое слово важнее контрольного разряда: опечатка в документе
            # не повод оставить регистрационный номер открытым
            yield Span(m.start(), m.end(), "OGRN", m.group(0), 90 if ok else 75)


@detector("kpp")
def d_kpp(text: str) -> Iterator[Span]:
    for m in re.finditer(r"(?<!\d)\d{9}(?!\d)", text):
        if _has_context(text, m.start(), ("кпп",)):
            yield Span(m.start(), m.end(), "KPP", m.group(0), 92)
        elif _has_context(text, m.start(), ("бик",)) or m.group(0).startswith("04"):
            yield Span(m.start(), m.end(), "BIK", m.group(0), 92)


@detector("account")
def d_account(text: str) -> Iterator[Span]:
    for m in re.finditer(r"(?<!\d)\d{20}(?!\d)|(?<!\d)(?:\d{4}[ \-]){4}\d{4}(?!\d)", text):
        d = _digits(m.group(0))
        if len(d) == 20:
            yield Span(m.start(), m.end(), "ACCOUNT", m.group(0), 90)


CARD_RE = re.compile(
    # Не захватываем 16 цифр из 20-значного номера с группировкой.
    r"(?<![\d\-])(?<!\d[ \t\-])(?:\d[ \t\-]?){12,18}\d(?![\d\-]|[ \t\-]\d)"
)
# Опечатка в номере карты не должна приводить к утечке. Контекст нужен,
# чтобы ошибочный Luhn не превращал любое длинное число в банковскую карту.
_CARD_CONTEXT_RE = re.compile(
    r"(?<!\w)(?:карт(?:а|ы|е|у|ой|ою)|card|pan)(?!\w)", re.IGNORECASE
)


def _card_has_context(text: str, start: int, end: int) -> bool:
    left = text[max(0, start - 64):start]
    right = text[end:end + 32]
    return bool(_CARD_CONTEXT_RE.search(left) or _CARD_CONTEXT_RE.search(right))


@detector("card")
def d_card(text: str) -> Iterator[Span]:
    for m in CARD_RE.finditer(text):
        d = _digits(m.group(0))
        if not 13 <= len(d) <= 19:
            continue
        valid = luhn_ok(d)
        if valid or _card_has_context(text, m.start(), m.end()):
            # Подтверждённая карта выше по приоритету, контекстная ниже.
            yield Span(m.start(), m.end(), "CARD", m.group(0), 93 if valid else 89)


IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b")


@detector("iban")
def d_iban(text: str) -> Iterator[Span]:
    for m in IBAN_RE.finditer(text):
        if iban_ok(m.group(0)):
            yield Span(m.start(), m.end(), "IBAN", m.group(0), 93)


PASSPORT_RE = re.compile(r"(?<!\d)(\d{2} ?\d{2}) ?(?:№ ?)?(\d{6})(?!\d)")


@detector("passport")
def d_passport(text: str) -> Iterator[Span]:
    ctx_words = ("паспорт", "серия", "серии", "passport", "удостоверя", "документ")
    for m in PASSPORT_RE.finditer(text):
        spaced = " " in m.group(0)
        if spaced or _has_context(text, m.start(), ctx_words, 60):
            yield Span(m.start(), m.end(), "PASSPORT", m.group(0), 91)
    for m in re.finditer(r"\b\d{9}\b", text):
        if _has_context(text, m.start(), ("загранпаспорт", "заграничн")):
            yield Span(m.start(), m.end(), "PASSPORT", m.group(0), 91)
    # код подразделения — такая же часть паспортных данных, как серия и номер
    for m in re.finditer(r"(?:код\s+подразделения|к/п)[ \t]*[:№]?[ \t]*(\d{3}[ \-]?\d{3})",
                         text, re.IGNORECASE):
        yield Span(m.start(1), m.end(1), "PASSPORT", m.group(1), 92)


@detector("policy_oms")
def d_policy(text: str) -> Iterator[Span]:
    for m in re.finditer(r"(?<!\d)\d{16}(?!\d)", text):
        if _has_context(text, m.start(), ("полис", "омс", "дмс")):
            yield Span(m.start(), m.end(), "POLICY", m.group(0), 90)


@detector("driver_license")
def d_license(text: str) -> Iterator[Span]:
    pat = re.compile(r"(?<![\w])\d{2} ?[А-ЯЁ0-9]{2} ?\d{6}(?![\w])")
    for m in pat.finditer(text):
        if _has_context(text, m.start(), ("вод", "прав", "удостоверен", "в/у", "license"), 50):
            yield Span(m.start(), m.end(), "LICENSE", m.group(0), 89)


# Документные номера лицензий (не путать с водительскими удостоверениями).
# Без явного контекста лицензии похожий номер не классифицируем.
_LICENCE_FIELD_RE = re.compile(
    r"(?iu)(?<!\w)(?:номер[ \t]+лицензи[а-яё]*[ \t]*[:№#]?[ \t]*"
    r"|лицензи[а-яё]*[ \t]*(?:№|номер|:)[ \t]*"
    r"|licen[cs]e[ \t]*(?:no\.?|number|#|:)[ \t]*)"
)
_LICENCE_ID_RE = re.compile(
    r"(?iu)(?P<id>(?:[А-ЯЁA-Z]{1,4}[-–])?"
    r"\d{2,14}(?:[-–/]\d{2,10}){0,5})(?![\w/\-–])"
)


@detector("licence_reference")
def d_licence_reference(text: str) -> Iterator[Span]:
    """Recognize only structured IDs immediately following a licence label.

    The label remains visible; the entire number becomes one LICENSE span.
    Unrecognized labelled numbers are handled by the separate review guard.
    """
    for field in _LICENCE_FIELD_RE.finditer(text):
        match = _LICENCE_ID_RE.match(text, field.end())
        if not match:
            continue
        value = match.group("id")
        digits = _digits(value)
        if not 5 <= len(digits) <= 32:
            continue
        yield Span(match.start("id"), match.end("id"), "LICENSE", value, 92)


PLATE_RE = re.compile(r"(?<![\wА-ЯЁ])[АВЕКМНОРСТУХ] ?\d{3} ?[АВЕКМНОРСТУХ]{2} ?\d{2,3}(?![\wА-ЯЁ])")


@detector("plate")
def d_plate(text: str) -> Iterator[Span]:
    for m in PLATE_RE.finditer(text):
        yield Span(m.start(), m.end(), "PLATE", m.group(0), 87)


_IPV4 = r"(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)"
IP_RE = re.compile(r"\b" + _IPV4 + r"\b")
# Явная метка IP без разделителя или с подчёркиванием. Старая грамматика
# IPv4 и её границы сохраняются; метка не включается в спан значения.
_IP_ATTACHED_RE = re.compile(r"(?i)(?<!\w)IP_?(?P<value>" + _IPV4 + r")\b")


@detector("ip")
def d_ip(text: str) -> Iterator[Span]:
    for m in IP_RE.finditer(text):
        yield Span(m.start(), m.end(), "IP", m.group(0), 80)
    for m in _IP_ATTACHED_RE.finditer(text):
        yield Span(m.start("value"), m.end("value"), "IP", m.group("value"), 80)


MONTHS = ("январ", "феврал", "март", "апрел", "мая", "мае", "июн", "июл", "август",
          "сентябр", "октябр", "ноябр", "декабр")
DATE_RE = re.compile(
    r"(?<![\d.])\d{1,2}[.\-/]\d{1,2}[.\-/]\d{2,4}(?!\.?\d)"
    r"|(?<!\d)\d{4}-\d{2}-\d{2}(?!\d)"
    r"|(?<![\w])\d{1,2}\s+(?:" + "|".join(MONTHS) + r")[а-яё]*\s+\d{4}(?:\s*г\.?(?:ода)?)?"
)


ISSUE_CONTEXT = ("выдан", "выдано", "выдана", "дата выдачи", "issued", "действителен до",
                 "срок действия", "зарегистрирован")


# Срок договора не является датой выдачи или действия удостоверяющего документа.
# Исключение относится только к непосредственно подписанной дате/диапазону.
_CONTRACT_TERM_CONTEXT = re.compile(
    r"(?<!\w)срок[ \t]+действия[ \t]+договора(?!\w)"
    r"[ \t]*(?:[:–—-][ \t]*)?"
    r"(?:(?:с[ \t]+(?:" + DATE_RE.pattern + r")[ \t]+(?:по|до)|с|до|по)[ \t]+)?\Z",
    re.IGNORECASE,
)


@detector("date")
def d_date(text: str) -> Iterator[Span]:
    for m in DATE_RE.finditer(text):
        after = text[m.end():m.end() + 30].lower()
        birth = (_has_context(text, m.start(), BIRTH_CONTEXT, 45)
                 or any(k in after[:18] for k in ("г.р", "года рожд", "г. р."))
                 or "рожд" in after[:22])
        if birth:
            yield Span(m.start(), m.end(), "BIRTHDATE", m.group(0), 86)
            continue
        # дата выдачи документа — часть паспортных данных, скрываем по умолчанию
        if _has_context(text, m.start(), ISSUE_CONTEXT, 90):
            contract = _CONTRACT_TERM_CONTEXT.search(text, max(0, m.start() - 90), m.start())
            if contract is None or any(c in contract[0] for c in "\r\n"):
                yield Span(m.start(), m.end(), "DOCDATE", m.group(0), 84)
                continue
        yield Span(m.start(), m.end(), "DATE", m.group(0), 20)


_GEO = (r"(?:г|гор|город|с|село|д|дер|пос|пгт|ст|обл|край|р-н|район|респ|мкр)(?:\.\s*|\s+)"
        r"[А-ЯЁ][а-яё]+(?:-[А-ЯЁа-яё][а-яё]+)*")
_INDEX = r"(?<!\d)\d{6}(?!\d)"
#: город и индекс могут идти в любом порядке и повторяться
_LEAD = r"(?:(?:" + _INDEX + r"|" + _GEO + r"),?\s*){0,4}"
_MARK = (r"(?:ул|улица|пр-т|пр-кт|просп|проспект|пр|пер|переулок|ш|шоссе|б-р|бульвар"
         r"|наб|набережная|пл|площадь|проезд|тупик|линия|аллея)")
#: маркер улицы бывает и до названия («ул. Синтетическая»), и после («Макетный проезд»)
_STREET = (r"(?:" + _MARK + r"\.?\s*[А-ЯЁ0-9][^,;\n]{0,45}?"
           r"|[А-ЯЁ][А-Яа-яёЁ0-9\- ]{1,40}?\s+" + _MARK + r"\.?)")
_HOUSE = r"(?:д|дом|влд|вл)\.?\s*\d+[а-яА-ЯёЁ]?(?:[/\-]\d+[а-яА-Я]?)?"
_UNITS = "|".join(sorted(
    ["квартира", "корпус", "строение", "строен", "помещение", "помещ", "литера",
     "корп", "стр", "лит", "кв", "оф", "офис", "пом", "эт", "этаж", "к",
     "комната", "комн", "секция", "подъезд"],
    key=len, reverse=True))
_EXTRA = (r"(?:,?\s*(?:" + _UNITS + r")\.?\s*"
          r"(?:\d+[а-яА-ЯёЁ]?|[А-ЯЁа-яё](?![а-яё])))*")
ADDRESS_RE = re.compile(r"(?<!\w)" + _LEAD + _STREET + r",?\s*" + _HOUSE + _EXTRA + r"(?!\w)")
# Short addresses must end at a real boundary, not the first letter of a
# lazy street-name match. Do not extend an unlabelled short address across
# lines or an arbitrary comma-separated field.
_ADDRESS_WORD = r"[А-ЯЁ0-9][А-Яа-яёЁ0-9-]{0,39}"
_STREET_WORDS = _ADDRESS_WORD + r"(?:[ \t]+[А-Яа-яёЁ0-9][А-Яа-яёЁ0-9-]{0,39}){0,5}"
_MARK_SEPARATOR = r"(?:\.[ \t]*|[ \t]+)"
_SHORT_STREET = (r"(?:" + _MARK + _MARK_SEPARATOR + _STREET_WORDS
                 + r"|" + _STREET_WORDS + r"[ \t]+" + _MARK + r"\.?)")
ADDRESS_SHORT_RE = re.compile(r"\b" + _INDEX + r",[ \t]*(?:" + _GEO + r",?[ \t]*){1,3}"
                              + _SHORT_STREET + r"(?=[ \t]*(?:[;\r\n]|$))")

# Require strong structural anchors for unlabelled wrapped names: index,
# locality marker, street marker, comma and explicit house marker.
_WRAP_NAME = _STREET_WORDS.replace(r"[ \t]+", r"(?:[ \t]+|[ \t]*\r?\n[ \t]*)")
ADDRESS_WRAP_RE = re.compile(_INDEX + r",\s*" + _GEO + r",\s*" + _MARK
                             + _MARK_SEPARATOR + _WRAP_NAME + r",\s*" + _HOUSE + _EXTRA)

# An explicit field permits additional, strictly bounded address grammars.
# Retain original offsets: normalize whitespace only for testing a candidate.
# No cross-unit concatenation, no inference from arbitrary preceding prose.
_ADDRESS_FIELD_RE = re.compile(
    r"(?im)^[ \t]*(?:(?:юридический|фактический|почтовый|контактный|регистрационный)[ \t]+адрес"
    r"|адрес(?:[ \t]+(?:организации|филиала|регистрации|местонахождения|доставки|проживания|"
    r"места[ \t]+(?:нахождения|жительства)|юридического[ \t]+лица))?"
    r"|место[ \t]+(?:нахождения|жительства)|местонахождение)"
    r"[ \t]*(?::[ \t]*(?:\r?\n[ \t]*)?|\r?\n[ \t]*)"
)
_FIELD_BOUNDARY = re.compile(r"[;\t]|(?<!\w)(?:ИНН|ИИН|ЖСН|IIN|БИН|БСН|BIN|КПП|ОГРН(?:ИП)?|БИК|Телефон|E-mail|Email|"
                             r"Назначение|Наименование|Руководитель|Должность|Сумма)\s*:", re.I)
_FIELD_LINE = re.compile(r"^[А-ЯЁа-яёA-Za-z][А-ЯЁа-яёA-Za-z \-]{0,59}:[ \t]*(?!//)")
# A missing house marker is acceptable only in an explicitly labelled field,
# after a comma. Unmarked city/street additionally require a postal index.
_HOUSE_NUMBER = r"\d{1,5}[а-яА-ЯёЁ]?(?:[/\-]\d{1,5}[а-яА-ЯёЁ]?)?"
_FIELD_MARKED_RE = re.compile(_LEAD + _SHORT_STREET + r",?\s*" + _HOUSE + _EXTRA)
_FIELD_NUMBER_RE = re.compile(_LEAD + _SHORT_STREET + r",\s*" + _HOUSE_NUMBER + _EXTRA)
_FIELD_UNMARKED_RE = re.compile(_INDEX + r",\s*" + _STREET_WORDS + r",\s*"
                                + _STREET_WORDS + r",\s*(?:" + _HOUSE + r"|" + _HOUSE_NUMBER + r")" + _EXTRA)
_FIELD_SHORT_RE = re.compile(_INDEX + r",\s*(?:" + _GEO + r",?\s*){1,3}" + _SHORT_STREET)
_ADDRESS_EMPTY_RE = re.compile(r"(?:не указан[оа]?|не предоставлен[оа]?|отсутствует|нет данных|[-–—])\.?", re.I)


# Address grammar on the original character stream, with explicit component
# boundaries. Whitespace normalization is only used for deciding candidate ends.
# A municipality/region is not arbitrary prose following a label: require a
# recognized administrative designator and comma-delimited components.
_ADDR_WORD = r"[А-ЯЁA-Z0-9][А-Яа-яЁёA-Za-z0-9-]{0,59}"
_ADDR_NAME = _ADDR_WORD + r"(?:\s+(?:(?:им\.|имени|на|и|де|лет)\s+)?" + _ADDR_WORD + r"){0,9}"
_ADDR_SEP = r"(?:\.\s*|\s+)"
_REGION = (r"(?:обл(?:асть)?|край|респ(?:ублика)?|автономн(?:ая\s+область|ый\s+округ))")
_LOCALITY = (r"(?:г(?:ор(?:од)?)?|с(?:ело)?|д(?:ер(?:евня)?)?|пос(?:[её]лок)?|пгт|ст(?:аница)?|х(?:утор)?|"
             r"р-н|район|мкр(?:-н)?|микрорайон)")
_MUNICIPAL = (r"(?:вн\s*\.\s*тер\s*\.\s*г\s*\.\s*|внутригородская\s+территория\s+)?"
              r"(?:(?:муниципальный|городской|внутригородской)\s+округ|"
              r"муниципальный\s+район|(?:городское|сельское)\s+поселение|м\.\s*о\.|г\.\s*о\.|м\.\s*р\.)")
_ADMIN = (r"(?:" + _INDEX + r"|(?i:Россия|Российская\s+Федерация|РФ)|(?i:" + _LOCALITY + r")" + _ADDR_SEP + _ADDR_NAME
          + r"|(?i:" + _REGION + r")" + _ADDR_SEP + _ADDR_NAME
          + r"|" + _ADDR_NAME + r"\s+(?i:" + _REGION + r"|район|р-н|округ)\.?"
          + r"|(?i:" + _MUNICIPAL + r")\s+" + _ADDR_NAME + r")")
_ADDR_STREET = (r"(?:(?i:" + _MARK + r")" + _ADDR_SEP + _ADDR_NAME
                + r"|" + _ADDR_NAME + r"\s+(?i:" + _MARK + r")\.?)")
_ADDR_HOUSE = (r"(?i:д|дом|влд|вл|владение|здание)" + _ADDR_SEP + _HOUSE_NUMBER)
_ADDR_EXTRA = (r"(?:\s*,?\s*(?i:" + _UNITS + r"|помещ\.?|помещени[ея])" + _ADDR_SEP
               + r"(?:[IVXLCDM]+|\d+[А-Яа-яЁёA-Za-z]?(?:[/\-]\d+[А-Яа-яЁёA-Za-z]?)?|[А-ЯЁа-яёA-Za-z]))*")
_ADDR_CORE = r"(?:" + _ADMIN + r"\s*,\s*){0,14}" + _ADDR_STREET
_ADDR_FULL = _ADDR_CORE + r"(?:\s*,\s*|\s+)" + _ADDR_HOUSE + _ADDR_EXTRA + r"(?!\w)"
_ADDRESS_COMPLETE = re.compile(_ADDR_FULL)
_ADDRESS_LABELLED_CASEFOLD = re.compile(_ADDR_FULL, re.I)
_ADDRESS_EXTENDED = re.compile(r"(?<!\w)" + _ADDR_FULL)
_ADDRESS_LABELLED_NUMBER = re.compile(_ADDR_CORE + r"\s*,\s*" + _HOUSE_NUMBER + _ADDR_EXTRA + r"(?!\w)")
# A bare address component is evidence of continuation; a heading without
# address syntax (including a wrapped heading) is not.
_ADDRESS_CONT = re.compile(r"(?:" + _ADMIN + r"\s*,?|" + _ADDR_STREET + r"\s*,?|"
                           + _ADDR_HOUSE + _ADDR_EXTRA + r"|" + _HOUSE_NUMBER + _ADDR_EXTRA
                           + r"|" + _ADDR_EXTRA + r")")
_ADDRESS_PREFIX = re.compile(r"(?:" + _INDEX + r"\s*,|(?i:" + _LOCALITY + r"|" + _MARK
                             + r"|" + _REGION + r")" + _ADDR_SEP + r"|(?i:" + _MUNICIPAL + r")\s+)")
def address_geometry_prefixes(value: str):
    """Word-boundary markers for geometry evidence, not editable spans.

    A single undotted letter can be a locality abbreviation, but not when
    it is merely the last letter of a word or a lower-case prose preposition.
    """
    for match in _ADDRESS_PREFIX.finditer(value):
        if match.start() and (value[match.start()-1].isalnum() or value[match.start()-1]=='_'):
            continue
        marker = match.group().strip()
        if len(marker)==1 and marker.isalpha() and not re.match(r"[А-ЯЁA-Z]",value[match.end():]):
            continue
        yield match


_ADDRESS_LIMIT = 2048
_ADDRESS_LINES = 32


_ADDRESS_HARD_BREAK = re.compile(r"\t|;|\r?\n[ \t]*\r?\n")
_ADMIN_COMPONENT = re.compile(_ADMIN)
_NAME_COMPONENT = re.compile(_ADDR_NAME)
_STREET_COMPONENT = re.compile(_ADDR_STREET)
_HOUSE_COMPONENT = re.compile(r"(?:" + _ADDR_HOUSE + r"|" + _HOUSE_NUMBER + r")" + _ADDR_EXTRA)
_EXTRA_COMPONENT = re.compile(_ADDR_EXTRA)


def _labelled_components(value: str) -> bool:
    """Strict ordered comma components with optional unmarked locality/street.

    At least an explicit index or marked street is required, together with a
    complete house component. Unknown prose is not accepted as a component.
    """
    parts = [part.strip() for part in value.split(',')]
    if len(parts) < 3 or len(parts) > 24 or any(not part for part in parts):
        return False
    has_index = any(re.fullmatch(_INDEX, part) for part in parts[:4])
    for house in range(1,len(parts)):
        if not _HOUSE_COMPONENT.fullmatch(parts[house]):
            continue
        if not all(_EXTRA_COMPONENT.fullmatch(x) and x for x in parts[house+1:]):
            continue
        street = parts[house-1]
        marked_street = bool(_STREET_COMPONENT.fullmatch(street))
        if not marked_street and not (has_index and _NAME_COMPONENT.fullmatch(street)):
            continue
        bare = 0
        for part in parts[:house-1]:
            if _ADMIN_COMPONENT.fullmatch(part):
                continue
            if has_index and _NAME_COMPONENT.fullmatch(part):
                bare += 1
                continue
            break
        else:
            if bare <= 1 and (has_index or marked_street and house > 1):
                return True
    return False


def _address_complete(value: str, *, short: bool = False) -> bool:
    if TAG_RE.search(value) or _ADDRESS_HARD_BREAK.search(value):
        return False
    # Keep offsets and the exact hyphen/line break in the eventual span.
    variants = [value]
    for separator in ('-', ''):
        folded = re.sub(r"(?<=[А-Яа-яЁёA-Za-z])-+[ \t]*\r?\n[ \t]*(?=[А-Яа-яЁёA-Za-z])", separator, value)
        if folded != value:
            variants.append(folded)
    for raw in variants:
        normalized = ' '.join(raw.split())
        if any(p.fullmatch(normalized) for p in (_ADDRESS_COMPLETE, _ADDRESS_LABELLED_NUMBER)):
            return True
        # All-lowercase labelled addresses with explicit components are
        # allowed, but do not case-fold a mixed-case wrapped heading into
        # a street name. The old permissive grammar is a single-line
        # compatibility fallback, never an arbitrary multi-line join.
        if normalized == normalized.lower() and _ADDRESS_LABELLED_CASEFOLD.fullmatch(normalized):
            return True
        if '\n' not in raw and any(p.fullmatch(normalized) for p in
                                   (_FIELD_MARKED_RE,_FIELD_NUMBER_RE,_FIELD_UNMARKED_RE)):
            return True
        if _labelled_components(normalized):
            return True
        if short and _FIELD_SHORT_RE.fullmatch(normalized):
            return True
    return False


def address_continuation(value: str) -> bool:
    """Strong syntactic evidence; never infer a continuation from mere proximity."""
    value = ' '.join(value.strip(' ,\t\r\n').split())
    if not value or TAG_RE.search(value):
        return False
    return bool(_ADDRESS_CONT.fullmatch(value) or _ADDRESS_PREFIX.match(value)
                or re.fullmatch(_ADDR_NAME + r",\s*" + _ADDR_HOUSE + _ADDR_EXTRA, value))


def address_value_evidence(value: str) -> bool:
    """Evidence for distinguishing a row value from a column header."""
    value = value.strip()
    return bool(value and (_ADDRESS_PREFIX.match(value) or _ADDRESS_EMPTY_RE.fullmatch(value)
                           or any(re.search(r"(?:#|\[\[|<)(?:ADDRESS|CUSTOM)_\d+",m.group(),re.I) for m in STRICT_TAG_RE.finditer(value)) or address_continuation(value)
                           or _address_complete(value, short=True)))


def is_address_header(text: str) -> bool:
    return bool(_ADDRESS_FIELD_RE.fullmatch(text.strip().rstrip(':') + '\n'))


def _address_line_ends(text: str, start: int):
    """Bounded physical lines; return source ends, not normalized strings."""
    cursor = start
    limit = min(len(text), start + _ADDRESS_LIMIT)
    for _ in range(_ADDRESS_LINES):
        if cursor >= len(text):
            return
        if cursor >= limit:
            yield cursor, cursor, True
            return
        newline = text.find('\n', cursor, limit + 1)
        end = len(text) if newline < 0 and limit == len(text) else (limit if newline < 0 else newline)
        truncated = newline < 0 and end < len(text)
        line = text[cursor:end].rstrip('\r')
        if not line.strip() or _FIELD_LINE.match(line.lstrip()) or is_address_header(line):
            return
        # A tab separates cells; a semicolon/new explicit field terminates.
        boundary = _FIELD_BOUNDARY.search(line)
        if boundary:
            line = line[:boundary.start()].rstrip(' ,')
        value_end = cursor + len(line.rstrip())
        if value_end > cursor:
            yield cursor, value_end, truncated
        if boundary or truncated or newline < 0:
            return
        cursor = newline + 1
    if cursor < len(text) and text[cursor:cursor+80].strip():
        yield cursor, cursor, True


def address_fields(text: str) -> Iterator[tuple[int, list[int], int, bool]]:
    """Explicit labelled fields with bounded, evidence-based endpoints.

    Never turn all following lines into a proposed replacement. Once a complete
    value (or an existing tag) ends, only address-shaped continuations remain
    candidates. An incomplete value with uncertain continuation remains review.
    """
    for header in _ADDRESS_FIELD_RE.finditer(text):
        start = header.end()
        rows = list(_address_line_ends(text, start))
        if not rows:
            continue
        first_end = rows[0][1]
        if first_end <= start:
            continue
        first = text[start:first_end]
        ends = []
        best = None
        truncated = False
        tagged = bool(TAG_RE.search(first))
        empty = bool(_ADDRESS_EMPTY_RE.fullmatch(first.strip()))
        review_end = first_end
        for i, (a, b, cut) in enumerate(rows):
            if b <= a:
                truncated |= cut and best is None and not tagged and not empty
                break
            if i and (tagged or empty or best is not None):
                if _address_complete(text[a:b]):
                    # A second independently complete address is a new value.
                    break
                if not address_continuation(text[a:b]):
                    # No address evidence in next line: treat it as a new field,
                    # not a continuation merely because the previous label was address.
                    break
            if i and TAG_RE.search(text[a:b]):
                # A following entity is not part of this address field unless
                # a continuous address prefix explicitly reaches that tag.
                if not address_continuation(text[a:b].split('#',1)[0]):
                    break
            value = text[start:b]
            if _address_complete(value):
                best = b
                ends.append(b)
                review_end = b
            elif i == 0 or address_continuation(text[a:b]):
                review_end = b
            if cut:
                truncated = True
                break
        # Keep a complete short address only if no additional address-shaped
        # text follows. It must not be a prefix of a longer, unsupported value.
        if best is None and len(rows) == 1 and _address_complete(first, short=True):
            remainder = text[first_end:first_end+_ADDRESS_LIMIT]
            # A tab immediately after the prefix is a structural boundary,
            # not evidence that the shorter value was the entire address.
            if not re.match(r"[ ,]*\t", remainder):
                ends.append(first_end)
        elif best is not None and review_end > best:
            # A complete prefix followed by an address-like but unsupported tail
            # is ambiguous. Do not mask the prefix alone in a labelled field.
            ends = []
        if review_end > start:
            yield start, ends, review_end, truncated


def _field_address_end(text: str, start: int, ends: list[int]) -> int | None:
    return max(ends, default=None)


@detector("address")
def d_address(text: str) -> Iterator[Span]:
    seen: list[tuple[int, int]] = []
    fields: list[tuple[int, int]] = []
    tagged = [(m.start(), m.end()) for m in STRICT_TAG_RE.finditer(text)]
    def overlaps(a, b, ranges):
        return any(a < e and s < b for s, e in ranges)
    for start, ends, review_end, truncated in address_fields(text):
        fields.append((start, review_end))
        end = None if truncated else _field_address_end(text, start, ends)
        if end is not None and not overlaps(start, end, tagged):
            seen.append((start, end))
            yield Span(start, end, "ADDRESS", text[start:end], 85, note="address:validated")
    for pattern, priority in ((_ADDRESS_EXTENDED, 84), (ADDRESS_WRAP_RE, 84), (ADDRESS_RE, 84), (ADDRESS_SHORT_RE, 82)):
        for m in pattern.finditer(text):
            a, b = m.span()
            if a and text[a-1].isalnum() and text[a].isalnum():
                continue
            if b < len(text) and text[b-1].isalnum() and text[b].isalnum():
                continue
            if _ADDRESS_HARD_BREAK.search(text[a:b]):
                continue
            if pattern is ADDRESS_WRAP_RE and not _address_complete(text[a:b]):
                continue
            if overlaps(a, b, seen + tagged + fields):
                continue
            # A postal-index anchored value must not be partially masked by a
            # suffix match when the preceding administrative grammar is unknown.
            line_start = text.rfind("\n", 0, a) + 1
            prefix = text[line_start:a].lstrip()
            if re.match(r"\d{6}\s*,", prefix) and not re.search(r"[;\t]", prefix):
                continue
            seen.append((a, b))
            yield Span(a, b, "ADDRESS", text[a:b], priority,
                       note="address:validated" if _address_complete(text[a:b]) else "")


# Сначала точный префикс формы, затем общий с Vault разбор кавычек.
ORG_RE = re.compile(r"\b(?:" + ORG_SHORT_FORM_PATTERN + r")\.?\s*(?=" +
                    ORG_OPEN_QUOTE_PATTERN + ")", re.IGNORECASE)
ORG_LONG_RE = re.compile(r"\b" + ORG_LONG_FORM_PATTERN + r"\.?\s*(?=" +
                         ORG_OPEN_QUOTE_PATTERN + ")", re.IGNORECASE)

# Старые, более широкие шаблоны оставляем как остаточный контроль: ошибочно
# захваченный полезный текст больше не удаляется автоматически, но прежняя
# потенциальная находка не превращается в молчаливое разрешение на отправку.
_FORMS = "|".join(sorted(set(LEGAL_FORMS), key=len, reverse=True))
_ORG_LEGACY_SHORT = re.compile(r"\b(?:" + _FORMS + r")\.?\s*[«\"'][^»\"'\n]{1,70}[»\"']")
_ORG_LEGACY_LONG = re.compile(
    r"(?:федеральн\w+|государственн\w+|муниципальн\w+|автономн\w+|бюджетн\w+|казённ\w+"
    r"|казенн\w+|обществ\w+|акционерн\w+|некоммерческ\w+|публичн\w+)"
    r"[^«»\n]{0,90}«[^»\n]{1,80}»", re.IGNORECASE)
# Без кавычек: один именной токен в явно обозначенном поле;
# LLP после одного латинского именного токена. Не поглощаем соседние суммы.
_KZ_ORG_FIELD = re.compile(
    r"(?<!\w)(?:Контрагент|Заказчик|Исполнитель|Поставщик|Организация|Мердігер|Тапсырыс беруші)"
    r"[ \t]*:[ \t]*(?P<value>(?:ТОО|ЖШС|LLP)[ \t]+(?P<name>[^\W\d_][\w-]{0,69}))"
    r"(?=[ \t]*(?:[;,\r\n]|$))", re.I)
_KZ_BARE_LLP = re.compile(r"(?<![\w-])(?P<name>[A-Z][A-Za-z0-9-]{1,69})[ \t]+LLP(?!\w)")
_KZ_QUOTE_START = re.compile(ORG_OPEN_QUOTE_PATTERN)
_KZ_ORG_FIELD_HEAD = re.compile(
    r"(?<!\w)(?:Контрагент|Заказчик|Исполнитель|Поставщик|Организация|Мердігер|Тапсырыс беруші)"
    r"[ \t]*:[ \t]*(?P<value>(?:ТОО|ЖШС|LLP)(?!\w)[ \t]+)", re.I)


def kz_org_fields(text: str):
    """Точные диапазоны либо неоднозначные фрагменты для остаточного контроля."""
    candidates = []
    prefix_positions = {m.end() for pattern in (ORG_RE, ORG_LONG_RE)
                        for m in pattern.finditer(text)}
    for m in KZ_ORG_PREFIX.finditer(text):
        parsed = read_org_quoted_name(text, m.end(), 80)
        form = " ".join(m["form"].casefold().split())
        if form == "жк" and (parsed is None or not KZ_SPECIFIC_LETTERS.search(parsed[0])):
            continue
        candidates.append((m.start(), parsed[1] if parsed else m.end()+1, parsed is not None))
    quote_ranges = []
    skip_until = 0
    for m in _KZ_QUOTE_START.finditer(text):
        if m.start() < skip_until:
            continue
        quoted = read_org_quoted_name(text, m.start(), 80)
        if quoted is not None:
            skip_until = quoted[1]
            quote_ranges.append((m.start(), skip_until))
        parsed = kz_quoted_suffix(text, m.start())
        if parsed is not None:
            candidates.append((m.start(), parsed[2], m.start() not in prefix_positions))
        elif quoted is None:
            fragment = re.match(r"[^;,\r\n]{1,80}", text[m.end():])
            if fragment and re.search(r"[ \t]+(?:ЖШС|ТОО|LLP|АҚ)(?!\w)", fragment[0]):
                candidates.append((m.start(), m.end()+fragment.end(), False))
    for m in _KZ_ORG_FIELD.finditer(text):
        name = m["name"]
        safe = name[0].isupper() and name.upper() not in ("ТОО","ЖШС","LLP","АҚ","ЖК")
        candidates.append((m.start("value"), m.end("value"), safe))
    for m in _KZ_ORG_FIELD_HEAD.finditer(text):
        if not any(a == m.start("value") for a,b,safe in candidates):
            tail = re.match(r"[^;,\r\n]+", text[m.end():])
            if tail:
                candidates.append((m.start("value"), m.end()+tail.end(), False))
    for m in _KZ_BARE_LLP.finditer(text):
        if any(a <= m.start() < b for a,b in quote_ranges):
            continue
        name = m["name"]
        if name in ("The","This","That","An","LLP","Inc","Ltd","What","About","For","And","Or"):
            continue
        # Многословное имя без ясной левой границы не маскируем частично.
        left = max(0, m.start()-80)
        previous = re.search(r"(?<![\w-])[A-Z][A-Za-z0-9-]+[ \t]+$", text[left:m.start()])
        candidates.append((left+previous.start() if previous else m.start(), m.end(), previous is None))
    for a,b,safe in dict.fromkeys(candidates):
        if any(a < d and c < b and (a,b) != (c,d) for c,d,_ in candidates):
            safe = False
        yield a,b,safe


@detector("org")
def d_org(text: str) -> Iterator[Span]:
    for pattern, limit, priority in ((ORG_RE, 70, 78), (ORG_LONG_RE, 80, 77)):
        for m in pattern.finditer(text):
            parsed = read_org_quoted_name(text, m.end(), limit)
            if parsed is not None:
                _, end = parsed
                yield Span(m.start(), end, "ORG", text[m.start():end], priority)
    for a,b,safe in kz_org_fields(text):
        if safe:
            yield Span(a,b,"ORG",text[a:b],85)


def ambiguous_org_candidates(text: str) -> Iterator[Span]:
    """Сомнительные формы/кавычки: не удалять текст и не считать проверенным."""
    candidates = [(m.start(), m.end()) for pattern in (_ORG_LEGACY_SHORT, _ORG_LEGACY_LONG)
                  for m in pattern.finditer(text)]
    candidates.extend((m.start(), m.end() + 1) for pattern in (ORG_RE, ORG_LONG_RE)
                      for m in pattern.finditer(text))
    if not candidates:
        return
    strict = list(d_org(text))
    seen = set()
    for start, end in candidates:
        key = (start, end)
        if key in seen or any(s.start <= start and end <= s.end for s in strict):
            continue
        seen.add(key)
        yield Span(start, end, "ORG", text[start:end], 76)


REGISTRY_KEYWORDS = (r"(?:ОКТМО|ОКПО|ОКАТО|ОКОГУ|ОКФС|ОКОПФ|ОКВЭД|ОКУД|КБК|УИН|УИП"
                     r"|л/с|лиц\.?\s*сч[её]т[а-я]*|лицев\w*\s+сч[её]т[а-я]*"
                     r"|рег\.?\s*№|регистрационн\w+\s+номер)")
_REGISTRY_RE = re.compile(REGISTRY_KEYWORDS + r"[ \t]*[:№#\-]?[ \t]*(\d[\d \t.\-]{3,28}\d)",
                          re.IGNORECASE)


@detector("registry_code")
def d_registry_code(text: str) -> Iterator[Span]:
    """Коды из реквизитов: ОКТМО, ОКПО, КБК, лицевой счёт и подобные.

    Сами по себе это не персональные данные, но в связке с организацией и
    счётом они идентифицируют сторону — и без них текст не проходит
    параноидальную проверку.
    """
    for m in _REGISTRY_RE.finditer(text):
        yield Span(m.start(1), m.end(1), "DOCNUM", m.group(1).strip(), 92)


# ------------------------------------------------- латиница и транслит ФИО

LATIN_STOP = {
    "The", "This", "That", "And", "For", "With", "From", "Company", "Ltd", "Inc",
    "Corp", "Group", "Bank", "Street", "Avenue", "Road", "City", "Region", "State",
    "Russia", "Moscow", "Saint", "Petersburg", "Kazan", "Minsk", "Kiev", "Kyiv",
    "Almaty", "Astana", "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December", "Monday",
    "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday",
    "Total", "Subject", "Date", "Number", "Address", "Phone", "Email", "Contract",
    "Agreement", "Attachment", "Note", "Page", "Section", "Article", "Chapter",
    "General", "Director", "Manager", "Chief", "Head", "Senior", "Junior", "Lead",
}
_TITLE = r"(?:Mr|Mrs|Ms|Miss|Dr|Prof|Sir)\.?"
_SLAVIC_TAIL = (r"(?:ovich|evich|ovna|evna|ich|ov|ova|ev|eva|yov|yova|in|ina|yn|yna"
                r"|sky|skiy|skaya|tsky|tskaya|enko|chuk|uk|yuk|yan|dze|shvili|adze)")
_LATIN_NAME_RUN = re.compile(r"\b[A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20}){1,2}\b")
_TITLED = re.compile(rf"\b{_TITLE}\s+[A-Z][a-z]{{1,20}}(?:\s+[A-Z][a-z]{{1,20}}){{0,2}}\b")
_TAIL_RE = re.compile(_SLAVIC_TAIL + r"$", re.IGNORECASE)


def _latin_key(words: list[str]) -> str:
    """Ключ склейки: слово со славянским исходом (обычно фамилия)."""
    for w in words:
        if _TAIL_RE.search(w) and not _TAIL_RE.fullmatch(w):
            return w.lower()
    return " ".join(w.lower() for w in words)


@detector("latin_person")
def d_latin_person(text: str) -> Iterator[Span]:
    seen: list[tuple[int, int]] = []
    for m in _TITLED.finditer(text):
        seen.append((m.start(), m.end()))
        words = re.sub(rf"^{_TITLE}\s+", "", m.group(0)).split()
        yield Span(m.start(), m.end(), "PERSON", m.group(0), 80,
                   note=repr(("latin", _latin_key(words), "", "")))
    for m in _LATIN_NAME_RUN.finditer(text):
        if any(a <= m.start() < b for a, b in seen):
            continue
        words = m.group(0).split()
        if any(w in LATIN_STOP for w in words):
            continue
        if not any(_TAIL_RE.search(w) for w in words):
            continue
        yield Span(m.start(), m.end(), "PERSON", m.group(0), 78,
                   note=repr(("latin", _latin_key(words), "", "")))


def custom_terms_detector(terms: list[str]) -> Detector:
    """Детектор пользовательских литералов (проектные имена, внутренние коды)."""
    cleaned = [t for t in (s.strip() for s in terms) if t]
    if not cleaned:
        return lambda text: iter(())
    pat = re.compile("|".join(re.escape(t) for t in sorted(cleaned, key=len, reverse=True)),
                     re.IGNORECASE)

    def _d(text: str) -> Iterator[Span]:
        for m in pat.finditer(text):
            yield Span(m.start(), m.end(), "CUSTOM", m.group(0), 99)
    return _d


# ------------------------------------------------------------------ разрешение


def resolve_overlaps(spans: list[Span]) -> list[Span]:
    """Убрать пересечения: сначала приоритет, затем длина, затем позиция."""
    ordered = sorted(spans, key=lambda s: (-s.priority, -len(s), s.start))
    kept: list[Span] = []
    for sp in ordered:
        if any(sp.start < k.end and k.start < sp.end for k in kept):
            continue
        kept.append(sp)
    kept.sort(key=lambda s: s.start)
    return kept

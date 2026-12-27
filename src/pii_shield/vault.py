# -*- coding: utf-8 -*-
"""Сейф соответствий «тег ↔ оригинал». Никогда не покидает локальную машину.

Файл сейфа пишется с правами 0600 и может быть зашифрован парольной фразой
(scrypt + Fernet). Без сейфа обратная подстановка невозможна — это и есть
точка, в которой персональные данные остаются под контролем.
"""
from __future__ import annotations

import base64
import json
import re
import os
import secrets
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .dictionaries import (ORG_FULL_FORMS, ORG_LONG_FORM_PATTERN,
                           ORG_SHORT_FORM_PATTERN, ORG_OPEN_QUOTE_PATTERN, read_org_quoted_name, kz_quoted_suffix, KZ_ORG_PREFIX, KZ_SPECIFIC_LETTERS)
from .tags import DEFAULT_STYLE, make_tag, tag_key

SCHEMA_VERSION = 2


_INITIAL_RE = re.compile(r"[А-ЯЁA-Z]\.")


def _hint_score(hint: str) -> tuple[int, int]:
    """Качество подсказки: сначала число полных слов, потом всего слов.

    Полная форма ФИО должна побеждать вариант той же фамилии с инициалами,
    иначе в ответ модели уедет форма с инициалами.
    """
    if not hint:
        return (0, 0)
    tokens = hint.split()
    full = sum(1 for t in tokens if not _INITIAL_RE.fullmatch(t))
    return (full, len(tokens))


# Консервативная нормализация организаций для ключа Vault.
# Совпадение требует одинакового типа организации И названия в кавычках.
# Не выполняем нечёткое сравнение, не удаляем части названия и не угадываем
# принадлежность организаций по похожим словам.
_ORG_IDENTITY_RE = re.compile(
    r"^\s*(?P<form>" + ORG_LONG_FORM_PATTERN + "|" + ORG_SHORT_FORM_PATTERN +
    r")\.?\s*(?=" + ORG_OPEN_QUOTE_PATTERN + ")", re.IGNORECASE,
)


def _org_identity_key(surface: str) -> str:
    """Только совпадающая юридическая форма и полное название в парных кавычках."""
    surface = surface.strip()
    match = _ORG_IDENTITY_RE.match(surface)
    if not match:
        candidate = KZ_ORG_PREFIX.match(surface)
        if candidate and candidate["form"].casefold() == "жк":
            parsed = read_org_quoted_name(surface, candidate.end())
            if parsed and parsed[1] == len(surface) and KZ_SPECIFIC_LETTERS.search(parsed[0]):
                return "org:quoted:v1:жк:" + " ".join(parsed[0].casefold().split())
    if not match:
        suffix = kz_quoted_suffix(surface, 0)
        if suffix is not None and suffix[2] == len(surface):
            form, name, _ = suffix
            return "org:quoted:v1:" + form + ":" + " ".join(name.casefold().split())
        return surface.lower()
    parsed = read_org_quoted_name(surface, match.end())
    if parsed is None or parsed[1] != len(surface):
        return surface.lower()
    form = " ".join(match.group("form").lower().split())
    legal_form = ORG_FULL_FORMS.get(form, form)
    name = " ".join(parsed[0].casefold().split())
    return "org:quoted:v1:" + legal_form + ":" + name


def _identity_key(label: str, surface: str) -> str:
    if label == "ORG":
        return _org_identity_key(surface)
    if label in ("IIN", "BIN"):
        digits = "".join(str(int(c)) for c in surface if c.isdecimal())
        if len(digits) == 12 and all(c.isdecimal() or c in " \u00a0\u202f-" for c in surface):
            return digits
    return surface.strip().lower()


def _prefer_attested_ka_nominative(current: str, proposed: str, surface: str) -> bool:
    """Very narrow correction: an observed -ка may outrank an observed -ке.

    Only if both mentions contain the same full given name and patronymic.
    Never invent a new spelling: `proposed` must be observed verbatim.
    This intentionally does *not* attempt general Russian declension.
    """
    old = current.split()
    new = proposed.split()
    literal = surface.split()
    if len(old) != 3 or len(new) != 3 or len(literal) != 3:
        return False
    if [part.casefold() for part in new] != [part.casefold() for part in literal]:
        return False
    if [part.casefold() for part in old[1:]] != [part.casefold() for part in new[1:]]:
        return False
    prev_surname = old[0].casefold().replace("ё", "е")
    next_surname = new[0].casefold().replace("ё", "е")
    return (prev_surname.endswith("ке") and next_surname.endswith("ка")
            and prev_surname[:-1] == next_surname[:-1])


@dataclass
class Entity:
    tag: str                      # PERSON_1
    label: str                    # PERSON
    canonical: str                # что подставлять обратно по умолчанию
    variants: list[str] = field(default_factory=list)
    count: int = 0
    #: реконструированная форма для подстановки в новый текст
    #: (для ФИО — именительный падеж). Пусто, если реконструкция не нужна.
    nominative: str = ""

    def observe(self, surface: str, hint: str = "") -> None:
        self.count += 1
        if surface not in self.variants:
            self.variants.append(surface)
        if hint and _hint_score(hint) > _hint_score(self.nominative):
            self.nominative = hint
        elif (self.label == "PERSON" and hint
              and _prefer_attested_ka_nominative(self.nominative, hint, surface)):
            # Сохраняем подтверждённые варианты канонической формы.
            # Не выводим личность из неподтверждённого примера.
            self.nominative = hint
        if self._score(surface) > self._score(self.canonical):
            self.canonical = surface

    def _score(self, surface: str) -> tuple:
        """Насколько форма годится в каноничные.

        Для ФИО берём вариант с наибольшим числом компонентов, а при равенстве —
        самый короткий: форма в именительном падеже часто короче той же
        формы в дательном падеже.
        Для остального просто самая полная запись.
        """
        if self.label == "PERSON":
            return (len(surface.split()), -len(surface))
        return (len(surface),)


class Vault:
    """Хранит соответствия и порядок вхождений."""

    def __init__(self, style: str = DEFAULT_STYLE) -> None:
        self.style = style
        self.entities: dict[str, Entity] = {}       # "PERSON_1" -> Entity
        self._by_key: dict[tuple[str, Any], str] = {}  # (label, key) -> "PERSON_1"
        # Два независимых индекса: старые Vault могли содержать разные теги
        # для написаний, которые новая нормализация признаёт эквивалентными.
        self._org_exact: dict[str, set[str]] = {}
        self._org_keys: dict[str, set[str]] = {}
        self._counters: dict[str, int] = {}
        self.occurrences: list[dict[str, str]] = []  # порядок замен в документе
        self.meta: dict[str, Any] = {}

    def _remember_org(self, surface: str, tag: str, normalized: str) -> None:
        self._org_exact.setdefault(surface, set()).add(tag)
        self._org_keys.setdefault(normalized, set()).add(tag)

    def _existing_org(self, surface: str, normalized: str) -> str | None:
        matches = self._org_exact.get(surface) or self._org_keys.get(normalized, set())
        if len(matches) > 1:
            raise ValueError("Неоднозначное соответствие организации в Vault")
        return next(iter(matches), None)

    # ---------------------------------------------------------------- запись
    def assign(self, label: str, surface: str, key: Any = None, hint: str = "") -> str:
        """Вернуть тег для значения, создав сущность при первой встрече."""
        label = label.upper()
        # ORG: одна сущность для ООО «Ромашка» и полной правовой формы.
        # PERSON и остальные метки продолжают использовать прежние ключи.
        auto_key = _identity_key(label, surface)
        k = (label, key if key is not None else auto_key)
        tkey = (self._existing_org(surface, auto_key) if label == "ORG" and key is None
                else self._by_key.get(k))
        if tkey is None:
            n = self._counters.get(label, 0) + 1
            self._counters[label] = n
            tkey = tag_key(label, n)
            self.entities[tkey] = Entity(tag=tkey, label=label, canonical=surface)
            self._by_key[k] = tkey
        ent = self.entities[tkey]
        ent.observe(surface, hint)
        if label == "ORG":
            self._remember_org(surface, tkey, auto_key)
        self.occurrences.append({"tag": tkey, "original": surface})
        return self.rendered(tkey)

    def rendered(self, tkey: str) -> str:
        """Render a token with its per-document scope when available.

        Scoping makes two documents' EMAIL_1 tokens non-interchangeable.
        This identifier is deliberately not secret; the encrypted Vault is
        still needed to recover any private value.
        """
        label, n = tkey.rsplit("_", 1)
        base = make_tag(label, int(n), self.style)
        scope = self.meta.get("tag_scope_v1")
        return base + "~p" + scope if scope else base

    # ---------------------------------------------------------------- чтение
    def canonical_of(self, label: str, n: int | str) -> str | None:
        """Форма для подстановки в новый текст (ответ модели)."""
        ent = self.entities.get(tag_key(label, int(n)))
        if ent is None:
            return None
        return ent.nominative or ent.canonical

    def review_person_nominatives(self, tags=None) -> list[dict[str, str]]:
        """Локальный предпросмотр исправлений; Vault не меняется.

        Возвращает только исправления и предупреждения. Значения содержат
        исходные ПД: не отправлять их в логи или внешние сервисы.
        """
        from .names_ru import review_nominative
        result = []
        for tag, ent in self.entities.items():
            if ent.label != "PERSON" or (tags is not None and tag not in tags):
                continue
            current = ent.nominative or ent.canonical
            status, proposal = review_nominative(ent.variants, current)
            if status != "unchanged":
                result.append({"tag": tag, "status": status,
                               "current": current, "proposed": proposal})
        return result

    def apply_person_nominative(self, tag: str, expected: str, proposed: str) -> None:
        """Применить только актуальное однозначное предложение после подтверждения.

        Не меняет тег, canonical (исходную форму), variants, occurrences,
        метаданные привязки и шифрование. Не сохраняет файл автоматически.
        """
        proposals = self.review_person_nominatives({tag})
        if proposals != [{"tag": tag, "status": "correction",
                          "current": expected, "proposed": proposed}]:
            raise ValueError("Каноническая форма: предложение устарело или неоднозначно")
        self.entities[tag].nominative = proposed

    def finalize_person_nominatives(self, tags: set[str]) -> None:
        """Новые сущности: применить доказанные формы, сохранить только коды предупреждений."""
        warnings = dict(self.meta.get("person_normalization_warnings_v1", {}))
        for tag in tags:
            warnings.pop(tag, None)
        for item in self.review_person_nominatives(tags):
            tag = item["tag"]
            if item["status"] == "correction":
                self.apply_person_nominative(tag, item["current"], item["proposed"])
            else:
                warnings[tag] = item["status"]
        if warnings:
            self.meta["person_normalization_warnings_v1"] = warnings
        else:
            self.meta.pop("person_normalization_warnings_v1", None)

    def stats(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for e in self.entities.values():
            out[e.label] = out.get(e.label, 0) + 1
        return dict(sorted(out.items()))

    def total_replacements(self) -> int:
        return len(self.occurrences)

    # --------------------------------------------------------- сериализация
    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA_VERSION,
            "style": self.style,
            "meta": self.meta,
            "entities": {k: asdict(v) for k, v in self.entities.items()},
            "occurrences": self.occurrences,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Vault":
        v = cls(style=data.get("style", DEFAULT_STYLE))
        v.meta = data.get("meta", {})
        for k, raw in data.get("entities", {}).items():
            ent = Entity(**raw)
            v.entities[k] = ent
            label, n = k.rsplit("_", 1)
            v._counters[label] = max(v._counters.get(label, 0), int(n))
            for surface in ent.variants or [ent.canonical]:
                # Восстановление индекса после расшифровки/загрузки Vault.
                lookup = _identity_key(label, surface)
                v._by_key.setdefault((label, lookup), k)
                if label == "ORG":
                    v._remember_org(surface, k, lookup)
        v.occurrences = data.get("occurrences", [])
        return v

    # ------------------------------------------------------------- файл/крипто
    def save(self, path: str | Path, passphrase: str | None = None) -> Path:
        """Always encrypt a persistent vault. Write atomically, not by truncating.

        A missing passphrase raises before touching the destination. Encryption
        must succeed before a temporary file is created. Passwords are never
        included in the vault metadata or exception messages.
        """
        if not isinstance(passphrase, str) or not passphrase.strip():
            raise ValueError("Для сохранения Vault необходим пароль шифрования")
        path = Path(path)
        payload = json.dumps(self.to_dict(), ensure_ascii=False, indent=1)
        blob = _encrypt(payload, passphrase)
        body = json.dumps({"pii_shield": SCHEMA_VERSION, "encrypted": True, **blob},
                          ensure_ascii=False, indent=1)
        path.parent.mkdir(parents=True, exist_ok=True)
        import tempfile
        fd, filename = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp",
                                        dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(body)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(filename, 0o600)
            os.replace(filename, path)
        finally:
            Path(filename).unlink(missing_ok=True)
        return path

    @classmethod
    def load(cls, path: str | Path, passphrase: str | None = None,
             *, allow_legacy_plaintext: bool = False) -> "Vault":
        """Reject old plaintext vaults unless explicitly opened for migration.

        Legacy import is read-only. Saving such an object still requires a
        password, so it cannot accidentally re-create a plaintext vault.
        """
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if raw.get("encrypted") is True:
            if not isinstance(passphrase, str) or not passphrase.strip():
                raise ValueError("Сейф зашифрован: необходим пароль")
            data = json.loads(_decrypt(raw, passphrase))
        elif raw.get("encrypted") is False and allow_legacy_plaintext:
            data = raw["data"]
        else:
            raise ValueError("Незашифрованный или неизвестный Vault запрещён. "
                             "Для миграции старого файла используйте явный импорт")
        return cls.from_dict(data)


def _kdf(passphrase: str, salt: bytes) -> bytes:
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    key = Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(passphrase.encode("utf-8"))
    return base64.urlsafe_b64encode(key)


def _encrypt(plaintext: str, passphrase: str) -> dict[str, str]:
    from cryptography.fernet import Fernet
    salt = secrets.token_bytes(16)
    token = Fernet(_kdf(passphrase, salt)).encrypt(plaintext.encode("utf-8"))
    return {"kdf": "scrypt-n32768-r8-p1",
            "salt": base64.b64encode(salt).decode(),
            "payload": token.decode()}


def _decrypt(blob: dict[str, Any], passphrase: str) -> str:
    from cryptography.fernet import Fernet, InvalidToken
    salt = base64.b64decode(blob["salt"])
    try:
        return Fernet(_kdf(passphrase, salt)).decrypt(blob["payload"].encode()).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("неверная парольная фраза для сейфа") from exc

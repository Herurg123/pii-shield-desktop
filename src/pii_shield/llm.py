# -*- coding: utf-8 -*-
"""Единственная точка выхода данных наружу.

Публичные сетевые точки входа send() и call_provider() проверяют текст
до вызова провайдера. Устаревший allow_unverified не отключает проверку.
Локальные операции маскирования и восстановления не вызывают провайдеров.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from .masker import DEFAULT_LABELS, LeakGuardError, MaskConfig, assert_clean

AUDIT_LOG = Path(os.environ.get("PII_SHIELD_LOG", Path.home() / ".pii_shield" / "egress.jsonl"))

DEFAULT_MODELS = {
    "anthropic": os.environ.get("PII_SHIELD_ANTHROPIC_MODEL", "claude-opus-5"),
    "openai": os.environ.get("PII_SHIELD_OPENAI_MODEL", "gpt-4o"),
    "deepseek": os.environ.get("PII_SHIELD_DEEPSEEK_MODEL", "deepseek-chat"),
    "ollama": os.environ.get("PII_SHIELD_OLLAMA_MODEL", "llama3.1"),
}

SYSTEM_PROMPT = (
    "Ты работаешь с документом, из которого предварительно удалены персональные "
    "данные. Вместо них стоят теги вида #PERSON_1#, #EMAIL_2#, #ADDRESS_1#. "
    "Каждый тег обозначает одну и ту же сущность по всему тексту.\n"
    "Правила:\n"
    "1. Сохраняй теги в ответе ДОСЛОВНО, символ в символ, включая решётки.\n"
    "2. Никогда не придумывай настоящие имена, адреса, телефоны вместо тегов.\n"
    "3. Не пытайся угадать, что скрыто за тегом.\n"
    "4. Если нужно сослаться на человека — используй его тег.\n"
    "Отвечай на русском языке, если пользователь не просит иного."
)


@dataclass
class LLMResponse:
    text: str
    provider: str
    model: str
    usage: dict[str, Any] = field(default_factory=dict)
    stop_reason: str | None = None


class ProviderError(RuntimeError):
    pass


# ------------------------------------------------------------------ провайдеры


def _anthropic(system: str, user: str, model: str, max_tokens: int,
               effort: str = "high") -> LLMResponse:
    try:
        import anthropic
    except ImportError as exc:  # pragma: no cover
        raise ProviderError("pip install anthropic") from exc
    if not (os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")
            or (Path.home() / ".config" / "anthropic").exists()):
        raise ProviderError(
            "нет учётных данных Anthropic: задайте ANTHROPIC_API_KEY или выполните `ant auth login`")
    client = anthropic.Anthropic()
    kwargs: dict[str, Any] = dict(
        model=model,
        max_tokens=max_tokens,
        system=system,
        messages=[{"role": "user", "content": user}],
        thinking={"type": "adaptive"},
        output_config={"effort": effort},
    )
    msg = None
    try:
        with client.beta.messages.stream(
            betas=["server-side-fallback-2026-07-01"], fallbacks="default", **kwargs
        ) as stream:
            msg = stream.get_final_message()
    except Exception:
        # аккаунт без беты server-side fallback — обычный путь
        with client.messages.stream(**kwargs) as stream:
            msg = stream.get_final_message()

    if getattr(msg, "stop_reason", None) == "refusal":
        details = getattr(msg, "stop_details", None)
        raise ProviderError(f"модель отклонила запрос: {getattr(details, 'category', 'refusal')}")
    text = "".join(b.text for b in msg.content if getattr(b, "type", None) == "text")
    usage = getattr(msg, "usage", None)
    return LLMResponse(text, "anthropic", model,
                       {"input": getattr(usage, "input_tokens", None),
                        "output": getattr(usage, "output_tokens", None)},
                       getattr(msg, "stop_reason", None))


def _openai_compatible(system: str, user: str, model: str, max_tokens: int,
                       provider: str, base_url: str | None, api_key: str | None) -> LLMResponse:
    try:
        from openai import OpenAI
    except ImportError as exc:  # pragma: no cover
        raise ProviderError("pip install openai") from exc
    if not api_key:
        raise ProviderError(f"нет API-ключа для {provider}")
    client = OpenAI(api_key=api_key, base_url=base_url) if base_url else OpenAI(api_key=api_key)
    resp = client.chat.completions.create(
        model=model,
        max_tokens=max_tokens,
        messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
    )
    choice = resp.choices[0]
    usage = resp.usage
    return LLMResponse(choice.message.content or "", provider, model,
                       {"input": getattr(usage, "prompt_tokens", None),
                        "output": getattr(usage, "completion_tokens", None)},
                       choice.finish_reason)


PROVIDERS = ("anthropic", "openai", "deepseek", "ollama")


def _dispatch_provider(provider: str, system: str, user: str, model: str | None = None,
                  max_tokens: int = 16000, effort: str = "high") -> LLMResponse:
    provider = provider.lower()
    model = model or DEFAULT_MODELS.get(provider)
    if provider == "anthropic":
        return _anthropic(system, user, model, max_tokens, effort)
    if provider == "openai":
        return _openai_compatible(system, user, model, max_tokens, "openai", None,
                                  os.environ.get("OPENAI_API_KEY"))
    if provider == "deepseek":
        return _openai_compatible(system, user, model, max_tokens, "deepseek",
                                  os.environ.get("DEEPSEEK_BASE_URL", "https://api.deepseek.com"),
                                  os.environ.get("DEEPSEEK_API_KEY"))
    if provider == "ollama":
        return _openai_compatible(system, user, model, max_tokens, "ollama",
                                  os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434/v1"),
                                  "ollama")
    raise ProviderError(f"неизвестный провайдер. Доступны: {', '.join(PROVIDERS)}")


# ------------------------------------------------------------------ шлюз


def _audit(entry: dict[str, Any]) -> None:
    AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
    with AUDIT_LOG.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


def assert_egress_clean(*texts: str, cfg: MaskConfig | None = None) -> None:
    """Проверка отправки: локальные исключения не ослабляют базовые детекторы.

    Дополнительные правила и контекст исходного документа сохраняются.
    Конфигурация вызывающего кода не изменяется. Исключения не содержат ПД.
    """
    try:
        strict = MaskConfig() if cfg is None else replace(
            cfg, labels=set(cfg.labels) | set(DEFAULT_LABELS), allowlist=[])
        for value in texts:
            if not isinstance(value, str):
                raise TypeError("expected text")
            assert_clean(value, strict, paranoid=True)
    except LeakGuardError:
        raise LeakGuardError("Передача заблокирована: обнаружены незамаскированные фрагменты") from None
    except Exception:
        raise LeakGuardError("Передача заблокирована: проверка текста не завершена") from None


def _audit_entry(provider: str, *, guard_passed: bool, status: str) -> dict[str, Any]:
    # Не сохранять пользовательские строки, произвольные имена моделей,
    # содержимое исключений или возвращённые провайдером метаданные.
    known = provider.lower() if isinstance(provider, str) else ""
    return {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "provider": known if known in PROVIDERS else "unknown",
        "guard_passed": guard_passed,
        "status": status,
    }


def _audit_blocked(provider: str) -> None:
    try:
        _audit(_audit_entry(provider, guard_passed=False, status="blocked"))
    except OSError:
        raise LeakGuardError("Передача заблокирована; не удалось записать журнал проверки") from None


def call_provider(provider: str, system: str, user: str, model: str | None = None,
                  max_tokens: int = 16000, effort: str = "high") -> LLMResponse:
    """Совместимый публичный API: прямой вызов также проходит шлюз."""
    try:
        assert_egress_clean(system, user)
    except LeakGuardError:
        _audit_blocked(provider)
        raise
    entry = _audit_entry(provider, guard_passed=True, status="pending")
    entry.update(chars=len(user),
                 sha256=hashlib.sha256(user.encode("utf-8")).hexdigest()[:16])
    # Отсутствие журнала не должно приводить к незарегистрированному запросу.
    try:
        _audit(entry)
    except OSError:
        raise ProviderError("Передача отменена: не удалось записать журнал отправок") from None
    started = time.monotonic()
    try:
        resp = _dispatch_provider(provider, system, user, model, max_tokens, effort)
    except Exception:
        entry.update(status="error", seconds=round(time.monotonic() - started, 2))
        try:
            _audit(entry)
        except OSError:
            raise ProviderError("Ошибка провайдера; не удалось записать итог в журнал") from None
        raise ProviderError("Ошибка вызова провайдера; детали запроса не выводятся") from None
    usage = resp.usage if isinstance(resp.usage, dict) else {}
    entry.update(status="ok", seconds=round(time.monotonic() - started, 2),
                 usage={k: usage[k] for k in ("input", "output")
                        if type(usage.get(k)) is int and usage[k] >= 0})
    try:
        _audit(entry)
    except OSError:
        raise ProviderError("Запрос выполнен; не удалось записать итог в журнал. Не повторяйте автоматически") from None
    return resp


def prepare_egress(masked_text: str, instruction: str,
                   cfg: MaskConfig | None = None,
                   system: str | None = None) -> tuple[str, str]:
    """Локальная подготовка запроса, одинаковая для send и CLI --dry-run."""
    system_text = SYSTEM_PROMPT if system is None or system == "" else system
    assert_egress_clean(masked_text, instruction, system_text, cfg=cfg)
    payload = f"{instruction.strip()}\n\n--- ДОКУМЕНТ ---\n{masked_text}"
    assert_egress_clean(payload, cfg=cfg)
    if cfg is not None:
        # Те же базовые проверки, что при прямом вызове call_provider.
        assert_egress_clean(system_text, payload)
    return system_text, payload


def send(masked_text: str, instruction: str, provider: str = "anthropic",
         model: str | None = None, cfg: MaskConfig | None = None,
         max_tokens: int = 16000, effort: str = "high",
         allow_unverified: bool = False, system: str | None = None) -> LLMResponse:
    """Отправить проверенный текст. allow_unverified сохранён без права обхода."""
    try:
        system_text, payload = prepare_egress(masked_text, instruction, cfg, system)
    except LeakGuardError:
        _audit_blocked(provider)
        raise
    return call_provider(provider, system_text, payload, model, max_tokens, effort)

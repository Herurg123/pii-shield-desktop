"""Локальная выдача результата подстановки как НЕПРОВЕРЕННОГО текста.

Не является безопасным экспортом исходного DOCX/PDF. В отличие от простого
копирования кеша проверяет сохранённый снимок исходника и привязку Vault,
сверяет файл ответа и повторяет подстановку. Файл оригинала на диске не нужен.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from .engine import (EngineIssue, PublicDocsMaskedProbe, fingerprint, read_document_bytes, parse_document_snapshot,
                     DocumentUnavailable, DocumentTooLarge, DocumentUnreadable)
from .manual_review import effective_analysis

RESTORED_WARNING = (
    "НЕПРОВЕРЕННЫЙ РЕЗУЛЬТАТ ОБРАТНОЙ ПОДСТАНОВКИ.\n"
    "Сведения восстановлены локально по данным локального хранилища, но полнота обезличивания "
    "и корректность значений НЕ ПОДТВЕРЖДЕНЫ.\n"
    "Сохранность структуры и оформления DOCX/PDF НЕ ПРОВЕРЕНА. "
    "Содержимое может включать реальные конфиденциальные данные.\n"
    "НЕ ОТПРАВЛЯТЬ ВО ВНЕШНИЕ НЕЙРОСЕТИ. "
    "Только локальная проверка.\n"
    "============================================================\n\n"
)


def checked_source_analysis(project):
    """Проверить зашифрованный снимок, не обращаясь к пути оригинала."""
    source = project.get("source") if isinstance(project, dict) else None
    if not isinstance(source, dict):
        raise EngineIssue("В проекте отсутствует сохранённый исходник из секции №2.")
    text, digest = source.get("text"), source.get("sha256")
    if (not isinstance(text, str) or not text
            or not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest)):
        raise EngineIssue("Повреждён сохранённый снимок исходника в локальном хранилище.")
    if source.get("format") == ".paste" and fingerprint(text.encode("utf-8")) != digest:
        raise EngineIssue("Контрольная сумма сохранённого исходного текста не совпала.")
    analysis, _ = effective_analysis(project)
    from pii_shield import Vault
    from .formatted_export import _check_exact_roundtrip
    try:
        _check_exact_roundtrip([text], [analysis["masked"]], Vault.from_dict(analysis["vault"]))
    except EngineIssue as exc:
        raise EngineIssue("Не подтверждена обратимость сохранённого исходника. "
                          "Проверьте локальное хранилище. Сохранение заблокировано.") from exc
    return source, analysis


def _validate_input(record: dict) -> None:
    section = "№4 «Файл из интернета»"
    role = "Файл ответа"
    if not isinstance(record, dict):
        raise EngineIssue(f"Не найден документ из секции {section}.")
    fmt = record.get("format")
    text = record.get("text")
    digest = record.get("sha256")
    if not isinstance(text, str) or not text or not isinstance(digest, str):
        raise EngineIssue(f"Повреждена сохранённая запись документа из секции {section}.")
    if fmt == ".paste":
        if fingerprint(text.encode("utf-8")) != digest:
            raise EngineIssue(f"Изменился вставленный текст в секции {section}. Повторите проверку.")
        return
    stored_path = record.get("path") or ""
    path = Path(stored_path)
    location = f"\n\nСохранённый путь: {stored_path or 'не указан'}"
    try:
        if not stored_path:
            raise DocumentUnavailable("Путь отсутствует.")
        if path.suffix.lower() != fmt:
            raise EngineIssue(f"Формат файла из секции {section} не совпадает с сохранённой записью." + location)
        raw = read_document_bytes(path)
    except DocumentUnavailable as exc:
        raise DocumentUnavailable(
            f"{role} из секции {section} не найден." + location + "\n\n"
            "Для сохранения необходимо повторно подтвердить этот документ. "
            "Верните файл по указанному пути или выберите его идентичную копию "
            "в соответствующей секции. Данные проекта не изменены."
        ) from exc
    except DocumentTooLarge as exc:
        raise DocumentTooLarge(
            f"{role} из секции {section} превышает лимит 12 МБ." + location +
            "\n\nСохранение заблокировано. Данные проекта не изменены."
        ) from exc
    except DocumentUnreadable as exc:
        raise DocumentUnreadable(
            f"Не удалось прочитать файл из секции {section}." + location +
            "\n\nПроверьте доступ к файлу. Данные проекта не изменены."
        ) from exc
    if fingerprint(raw) != digest:
        advice = "Повторно загрузите ответ в секцию №4."
        raise EngineIssue(f"{role} из секции {section} изменился после проверки." +
                          location + "\n\n" + advice + " Данные проекта не изменены.")
    fresh = parse_document_snapshot(path, raw, answer=True)
    if (fresh.get("text") != text or fresh.get("format") != fmt or
            any(fresh.get(k) != record[k] for k in ("units", "contexts") if k in record)):
        raise EngineIssue("Сохранённый снимок ответа из секции №4 не соответствует файлу." +
                          location + "\n\nПовторно загрузите ответ. Данные проекта не изменены.")


def checked_restored_text(project: dict | None, engine: PublicDocsMaskedProbe, *, content_only=False) -> str:
    """Повторно проверить подстановку; отдельно вернуть документ без служебного отчёта."""
    if not isinstance(project, dict) or not project.get("id"):
        raise EngineIssue("Проект не выбран.")
    if not isinstance(engine, PublicDocsMaskedProbe) or engine.production_export:
        raise EngineIssue("Неизвестная конфигурация движка.")
    _, analysis = checked_source_analysis(project)
    _validate_input(project.get("answer"))
    result = engine.restore(
        project["id"], analysis, project["answer"]["text"], mode="ai_answer"
    )
    saved = project.get("restoration")
    if not isinstance(saved, dict) or saved.get("restored") != result["restored"]:
        raise EngineIssue("Повторная подстановка не совпала с сохранённым результатом. "
                          "Повторно загрузите ответ в секцию №4 текущего проекта. "
                          "Сохранение заблокировано; данные проекта не изменены.")
    if (not result.get("local_draft_allowed") or not result["restored"]
            or (not result.get("substitutions_ok") and not result.get("partial_result"))):
        raise EngineIssue(
            "Подстановка содержит неизвестные, изменённые или непроверенные "
            "токены. Черновик не создаётся."
        )
    if content_only:
        # Не фильтруем сохранённый результат по маркерам: они могут быть
        # частью настоящего ответа. Повторяем те же подстановки без пометок.
        from pii_shield import Vault
        from .token_restore import restore_exact
        body, counts, unknown, altered = restore_exact(
            project["answer"]["text"], Vault.from_dict(analysis["vault"]), warnings=False)
        if (not body.strip() or dict(counts) != result["token_counts"]
                or sorted(unknown) != result["unknown_tokens"]
                or sorted(altered) != result["altered_tokens"]):
            raise EngineIssue("Содержимое документа не совпало с проверкой восстановления.")
        return body
    return RESTORED_WARNING + result["restored"]


def write_new_restored_txt(text: str, target: Path, store_root: Path,
                           paths_to_protect: tuple[str, ...]) -> Path:
    target = Path(target)
    if target.suffix.lower() != ".txt" or not target.parent.is_dir():
        raise EngineIssue("Непроверенное восстановление сохраняется только в TXT.")
    canonical = target.resolve()
    if canonical.is_relative_to(Path(store_root).resolve()):
        raise EngineIssue("Нельзя сохранять результат внутри локального хранилища.")
    if any(canonical == Path(p).resolve() for p in paths_to_protect if p):
        raise EngineIssue("Нельзя перезаписывать исходный документ или ответ.")
    if not text.startswith(RESTORED_WARNING):
        raise EngineIssue("Нет предупреждения о непроверенном восстановлении.")
    # Исключающее создание. Существующие файлы не перезаписываем.
    try:
        with open(target, "xb") as handle:
            handle.write(text.encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
    except FileExistsError as exc:
        raise EngineIssue("Файл уже существует: выберите новое имя.") from exc
    except OSError as exc:
        raise EngineIssue("Невозможно записать непроверенный результат.") from exc
    return target

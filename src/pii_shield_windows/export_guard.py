"""Строгий барьер ОГРАНИЧЕННОГО ТЕСТОВОГО экспорта только текста.

Разрешает сохранение/буфер исключительно экспериментальных TXT/MD/вставок
после повторного запуска обнаружения и сравнительной проверки Vault.
Этот режим НЕ подтверждает безопасность передачи реальных данных во внешние ИИ.
"""
from __future__ import annotations

from pii_shield import MaskConfig, verify
from .engine import EngineIssue, PublicDocsMaskedProbe, CURRENT_ADAPTERS, LEGACY_ADAPTER, fingerprint
from .review import inspect_masked
from pathlib import Path

TEST_FORMATS = frozenset({".txt", ".md", ".csv", ".paste"})


def checked_test_text(project: dict | None, engine: PublicDocsMaskedProbe) -> str:
    """Вернуть текст только если повторная проверка прошла; иначе исключение.

    Должна вызываться при каждой операции сохранения/копирования, а не
    полагаться на вычисленное ранее GUI-состояние кнопки.
    """
    if not isinstance(engine, PublicDocsMaskedProbe) or engine.production_export:
        raise EngineIssue("Неизвестная конфигурация тестового движка.")
    if project and project.get("review_decisions"):
        raise EngineIssue(
            "Результат изменён ручными решениями. Безопасный экспорт запрещён; "
            "используйте явно НЕПРОВЕРЕННЫЙ черновик для локальной доработки."
        )
    if not isinstance(project, dict) or not project.get("id"):
        raise EngineIssue("Выберите проект.")
    source = project.get("source")
    analysis = project.get("analysis")
    if not isinstance(source, dict) or not isinstance(analysis, dict):
        raise EngineIssue("Нет связанного документа или результата проверки.")
    if source.get("format") not in TEST_FORMATS:
        raise EngineIssue(
            "Тестовое копирование/сохранение доступно только для TXT, MD, CSV или вставленного текста. "
            "DOCX/PDF пока не разрешены."
        )
    if not isinstance(source.get("text"), str) or not source["text"].strip():
        raise EngineIssue("Пустой или повреждённый исходный текст.")
    if (analysis.get("project_id") != project["id"] or
            analysis.get("source_sha256") != source.get("sha256") or
            analysis.get("format") != source.get("format")):
        raise EngineIssue("Проект, документ и результаты проверки не совпадают.")
    if source["format"] == ".paste":
        if fingerprint(source["text"].encode("utf-8")) != source.get("sha256"):
            raise EngineIssue("Изменилось содержимое вставленного исходного текста.")
    else:
        path = Path(source.get("path") or "")
        if (not path.is_file() or path.suffix.lower() != source["format"] or
                fingerprint(path.read_bytes()) != source.get("sha256")):
            raise EngineIssue("Исходный файл был перемещён или изменился. Проверьте его повторно.")
    raw = analysis.get("vault")
    meta = raw.get("meta") if isinstance(raw, dict) else None
    if (not isinstance(meta, dict) or meta.get("project_id") != project["id"] or
            meta.get("source_sha256") != source.get("sha256") or
            meta.get("adapter") not in CURRENT_ADAPTERS or meta.get("adapter") != engine.adapter):
        raise EngineIssue("Для повторной проверки нужно локальное хранилище нового движка. Старый проект можно восстановить, но для повторной очистки создайте новый проект.")
    if analysis.get("residual") or not analysis.get("clean_text_only"):
        raise EngineIssue(
            "Экспорт заблокирован: после обезличивания остались подозрительные фрагменты."
        )
    # Создаём новый экземпляр анализа, а не доверяем полю export_allowed.
    fresh = engine.scan(project["id"], source)
    if (fresh.get("masked") != analysis.get("masked") or
            fresh.get("entities") != analysis.get("entities") or
            fresh.get("vault") != raw):
        raise EngineIssue("Результат или локальное хранилище изменились после проверки. Повторите обработку.")
    if not fresh["clean_text_only"] or fresh["residual"]:
        raise EngineIssue("Повторная проверка обнаружила подозрительные фрагменты.")
    if not fresh.get("entities"):
        raise EngineIssue(
            "Тестовый экспорт без хотя бы одного обнаруженного объекта пока не допускается."
        )
    text = fresh["masked"]
    if engine.partial_restoration:
        # Пока только тестовый обычный экспорт: структурные предупреждения
        # требуют явно непроверенного локального черновика.
        from .document_audit import audit_text, audit_messages
        record = dict(source)
        record["document_audit"] = audit_text(source["text"], source["format"], source["sha256"])
        if audit_messages(record):
            raise EngineIssue("!*!*! Обнаружены предупреждения структуры или разметки. Используйте локальный черновик.")
    cfg = MaskConfig()
    cfg.enable("URL")
    if verify(text, cfg=cfg, paranoid=True) or inspect_masked(text):
        raise EngineIssue(
            "После обезличивания обнаружены подозрительные фрагменты, "
            "в том числе возможные номера карт. Откройте «Просмотр» и устраните их."
        )
    # Проверяем, что точно известные из Vault оригиналы не остались в выводе.
    for entity in fresh["vault"]["entities"].values():
        for value in entity.get("variants", []):
            if value and value.casefold() in text.casefold():
                raise EngineIssue("Один из исходных вариантов всё ещё встречается в результате.")
    return text

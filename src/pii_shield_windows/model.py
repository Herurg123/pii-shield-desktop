"""Независимые от Qt модели и защита экспорта.

Экспорт в реальном режиме НЕ реализован. Decision является дополнительной
проверкой для будущего сервиса, а не разрешением GUI записывать файл.
"""
from dataclasses import dataclass
from enum import Enum
from uuid import uuid4


class Origin(str, Enum):
    DEMO = "demo"
    ENGINE = "engine"


@dataclass(frozen=True)
class Project:
    project_id: str
    display_name: str


class DemoProjectRegistry:
    """Только оперативная память. Никаких клиентских названий."""

    def __init__(self) -> None:
        self.projects: list[Project] = []

    def create(self) -> Project:
        project = Project(
            project_id=str(uuid4()),
            display_name=f"Демо-проект {len(self.projects) + 1}",
        )
        self.projects.append(project)
        return project


@dataclass(frozen=True)
class ScanEvidence:
    project_id: str
    origin: Origin
    clean: bool
    engine_export_allowed: bool
    vault_durable: bool
    project_binding_verified: bool
    checks_complete: bool
    findings: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()
    preview: str = ""


@dataclass(frozen=True)
class ExportDecision:
    allowed: bool
    reason: str


def evaluate_export(evidence: ScanEvidence | None, active_project_id: str) -> ExportDecision:
    """Все неопределённые случаи блокируются; запись файла здесь не производится."""
    if evidence is None:
        return ExportDecision(False, "Нет результата проверки.")
    if evidence.origin is not Origin.ENGINE:
        return ExportDecision(False, "Демонстрационный результат нельзя экспортировать.")
    if not active_project_id or evidence.project_id != active_project_id:
        return ExportDecision(False, "Результат относится к другому проекту.")
    if not evidence.clean or evidence.warnings or evidence.errors:
        return ExportDecision(False, "Документ содержит ошибки или непроверенные фрагменты.")
    if not evidence.checks_complete:
        return ExportDecision(False, "Не завершены обязательные проверки.")
    if not evidence.vault_durable:
        return ExportDecision(False, "Зашифрованное локальное хранилище не сохранено надёжно.")
    if not evidence.project_binding_verified:
        return ExportDecision(False, "Связь документа с проектом не подтверждена.")
    if not evidence.engine_export_allowed:
        return ExportDecision(False, "Движок запретил экспорт.")
    return ExportDecision(True, "Предварительные условия выполнены; требуется повторная проверка движком при экспорте.")

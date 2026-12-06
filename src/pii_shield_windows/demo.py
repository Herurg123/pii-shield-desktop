"""Синтетический адаптер: не читает файлы, не пишет Vault, не экспортирует."""
from .model import Origin, ScanEvidence


EXAMPLE_SOURCE = (
    "Договор заключили Иванов Иван Иванович и ООО «Ромашка».\n"
    "Контакт: ivanov@example.test.\n"
)
EXAMPLE_MASKED = (
    "Договор заключили [PERSON_001] и [ORG_001].\n"
    "Контакт: [EMAIL_001].\n"
)


class SyntheticDemoAdapter:
    def scan_example(self, project_id: str) -> ScanEvidence:
        if not project_id:
            raise ValueError("Сначала выберите проект.")
        return ScanEvidence(
            project_id=project_id,
            origin=Origin.DEMO,
            clean=False,
            engine_export_allowed=False,
            vault_durable=False,
            project_binding_verified=False,
            checks_complete=False,
            findings=("ФИО: Иванов Иван Иванович", "Организация: ООО «Ромашка»", "Email: ivanov@example.test"),
            warnings=("Распознавание показано на встроенном синтетическом примере.", "Экспорт запрещён: настоящий движок и защищённое локальное хранилище не подключены."),
            preview=EXAMPLE_MASKED,
        )

    def restore_example(self, project_id: str, mode: str) -> str:
        if not project_id:
            raise ValueError("Сначала выберите проект.")
        if mode not in ("original", "ai_answer"):
            raise ValueError("Неизвестный режим восстановления.")
        return (
            "ДЕМОНСТРАЦИОННЫЙ ОТЧЁТ\n"
            f"Режим: {'Исходный документ' if mode == 'original' else 'Новый ответ ИИ'}\n"
            "Проект: выбранный демонстрационный проект\n"
            "Локальное хранилище: отсутствует\n"
            "Подлинность псевдонимов: не проверена\n"
            "Восстановленных документов: 0\n"
            "Статус: ЗАБЛОКИРОВАНО\n"
            "Никакой пользовательский файл не читался и не сохранялся."
        )

    def export(self, *_args: object, **_kwargs: object) -> None:
        raise PermissionError("Демонстрационный адаптер никогда не разрешает экспорт.")

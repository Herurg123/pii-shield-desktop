"""Проверки действующего интерфейса на временном зашифрованном хранилище."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QMessageBox
from pii_shield_windows.delivery import prepare_masked
from pii_shield_windows.engine import fingerprint
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.ui import MainWindow


def record(text):
    return {"text": text, "sha256": fingerprint(text.encode("utf-8")),
            "format": ".paste", "path": ""}


class GuiSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        for name in ("warning", "critical", "information", "question"):
            guard = patch.object(QMessageBox, name,
                                 side_effect=AssertionError("Неожиданный диалог"))
            guard.start()
            self.addCleanup(guard.stop)
        self.store = PortableStore(Path(temp.name) / "vault", "synthetic-password")
        self.window = MainWindow(self.store)
        self.addCleanup(self.window.close)

    def test_sections_and_no_export_without_project(self):
        self.assertEqual(self.window.tabs.count(), 2)
        for name in ("projects", "source", "masked", "answer", "restored"):
            self.assertIsNotNone(getattr(self.window, name))
        self.assertFalse(self.window.masked.buttons["Сохранить"].isEnabled())
        self.assertFalse(self.window.restored.buttons["Сохранить"].isEnabled())

    def test_projects_and_synthetic_scan(self):
        self.window.create_project("Первый синтетический проект")
        first = self.store.current()["id"]
        self.window._source_input(record("Почта: sample@example.test"))
        project = self.store.current()
        analysis = project["analysis"]
        self.assertNotIn("sample@example.test", analysis["masked"])
        self.assertTrue(any(x["label"] == "EMAIL" for x in analysis["entities"]))
        self.assertFalse(prepare_masked(project, self.window.engine).external_allowed)
        self.window.create_project("Второй синтетический проект")
        self.assertNotEqual(self.store.current()["id"], first)
        self.assertFalse(self.store.current().get("analysis"))
        self.assertEqual(self.window.projects.objects.count(), 2)

    def test_unknown_answer_cannot_be_confirmed_for_export(self):
        self.window.create_project("Синтетика")
        self.window._source_input(record("Почта: sample@example.test"))
        self.assertTrue(self.window._answer_input(record("#EMAIL_999#")))
        result = self.store.current()["restoration"]
        self.assertFalse(result["substitutions_ok"])
        self.assertFalse(result["export_allowed"])
        self.assertTrue(result["unknown_tokens"])
        self.assertNotIn("sample@example.test", result["restored"])


if __name__ == "__main__":
    unittest.main()

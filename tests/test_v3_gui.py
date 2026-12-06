"""Видимый ввод ответа, сценарий реального токена и GUI-блокировки."""
import os
import tempfile
import unittest
from pathlib import Path
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication
from pii_shield_windows.engine import PublicDocsMaskedProbe, fingerprint
from pii_shield_windows.export_guard import checked_test_text
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.ui import MainWindow


class VisibleAnswerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = PortableStore(Path(self.temp.name), "t")
        self.window = MainWindow(self.store, PublicDocsMaskedProbe())
        self.window.create_project("Синтетика")
        raw = "Почта: person@example.test"
        self.window._source_input({"text":raw,"sha256":fingerprint(raw.encode("utf-8")),
                                   "format":".paste","path":""})

    def tearDown(self):
        self.window.close()
        self.temp.cleanup()

    def test_answer_text_is_visible_and_tokens_checked(self):
        self.window.answer_editor.setPlainText("Новый ответ: #EMAIL_1#")
        self.window._commit_answer_editor()
        saved = self.store.current()["answer"]["text"]
        self.assertIn("#EMAIL_1#", saved)
        self.assertIn("#EMAIL_1#", self.window.answer_editor.toPlainText())
        self.assertTrue(self.store.current()["restoration"]["used_tokens"])

    def test_test_export_is_possible_but_restoration_still_locked(self):
        self.assertIn("#EMAIL_1#", checked_test_text(self.store.current(),self.window.engine))
        self.assertTrue(self.window.masked.buttons["Сохранить"].isEnabled())
        self.assertFalse(self.window.restored.buttons["Сохранить"].isEnabled())
        self.assertFalse(self.window.restored.buttons["Копировать"].isEnabled())


if __name__ == "__main__":
    unittest.main()

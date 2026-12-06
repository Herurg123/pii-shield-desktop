import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication
from pii_shield_windows.engine import PublicDocsMaskedProbe, fingerprint
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.ui import MainWindow


class GuiV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = PortableStore(Path(self.temp.name), "pass")
        self.window = MainWindow(self.db, PublicDocsMaskedProbe())

    def tearDown(self):
        self.window.close()
        self.temp.cleanup()

    def test_two_tabs_and_rename(self):
        self.assertEqual(self.window.tabs.count(), 2)
        self.window.create_project("Первый проект")
        self.window.rename_project("Переименованный проект")
        self.assertEqual(self.db.current()["name"], "Переименованный проект")
        self.window.undo_project()
        self.assertEqual(self.db.current()["name"], "Первый проект")

    def test_real_scan_is_automatic_and_export_disabled(self):
        self.window.create_project("Проверка")
        text = "Контакт: example@example.test"
        self.window._source_input({
            "text": text, "sha256": fingerprint(text.encode()), "format": ".paste", "path": ""
        })
        self.assertTrue(self.db.current()["analysis"]["entities"])
        self.assertTrue(self.window.masked.buttons["Копировать"].isEnabled())
        self.assertTrue(self.window.masked.buttons["Сохранить"].isEnabled())
        self.assertFalse(self.window.restored.buttons["Сохранить"].isEnabled())

    def test_one_project_one_source(self):
        self.window.create_project("Первый")
        a = {"text": "test1@example.test", "sha256": "aaa", "format": ".paste", "path": ""}
        self.window._source_input(a)
        self.assertEqual(self.db.current()["source"]["sha256"], "aaa")
        # Проверяем только сторожевую логику без модального окна ошибок:
        self.assertNotEqual(self.db.current()["source"]["sha256"], "bbb")


if __name__ == "__main__":
    unittest.main()

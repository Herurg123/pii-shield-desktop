"""Начальный фокус при открытии проекта; только синтетические данные."""
import tempfile
import unittest
from pathlib import Path
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication
from pii_shield_windows.engine import fingerprint
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.ui import MainWindow


def record(text):
    return {"text": text, "sha256": fingerprint(text.encode("utf-8")),
            "format": ".paste", "path": ""}


class InitialFocus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = PortableStore(Path(temp.name) / "vault", "synthetic-password")
        self.w = MainWindow(self.store)
        self.addCleanup(lambda: self.w.close())
        self.w.show()
        self.w.activateWindow()
        self.app.processEvents()
        self.w.create_project("Только исходник")
        self.source_id = self.store.current()["id"]
        self.w._source_input(record("Почта: sample@example.test"))
        self.w.create_project("С ответом")
        self.answer_id = self.store.current()["id"]
        self.w._source_input(record("Почта: sample@example.test"))
        masked = self.store.current()["analysis"]["masked"]
        self.assertTrue(self.w._answer_input(record(masked + "\n#EMAIL_X#")))
        self.w.create_project("Пустой")
        self.empty_id = self.store.current()["id"]

    def check_focus(self, section):
        self.app.processEvents()
        self.assertEqual(bool(self.w.source.property("paste_focus_active")), section == 2)
        self.assertEqual(bool(self.w.answer.property("paste_focus_active")), section == 4)
        self.assertIs(self.app.focusWidget(),
                      self.w.source.objects if section == 2 else self.w.answer_rich)

    def select(self, key):
        items = self.w.projects.objects
        item = next(items.item(i) for i in range(items.count())
                    if items.item(i).data(Qt.ItemDataRole.UserRole) == key)
        QTest.mouseClick(items.viewport(), Qt.MouseButton.LeftButton,
                         pos=items.visualItemRect(item).center())
        self.app.processEvents()
        self.assertEqual(self.store.current()["id"], key)

    def test_select_and_create(self):
        self.check_focus(2)
        before = self.store.snapshot()["projects"]
        for key, section in [(self.answer_id, 4), (self.source_id, 2),
                             (self.empty_id, 2), (self.answer_id, 4)]:
            self.select(key)
            self.check_focus(section)
        self.assertEqual(self.store.snapshot()["projects"], before)
        self.w.create_project("Ещё один пустой")
        self.check_focus(2)

    def test_first_show_with_saved_project(self):
        for key, section in [(self.answer_id, 4), (self.source_id, 2),
                             (self.empty_id, 2)]:
            self.w.close()
            self.store.select(key)
            before = self.store.snapshot()
            self.w = MainWindow(self.store)
            self.w.show()
            self.w.activateWindow()
            self.check_focus(section)
            self.assertEqual(self.store.snapshot(), before)

    def test_refresh_does_not_steal_focus(self):
        self.select(self.answer_id)
        self.w.source.search.setFocus()
        self.app.processEvents()
        before = self.store.snapshot()
        self.w._refresh_all()
        self.app.processEvents()
        self.assertIs(self.app.focusWidget(), self.w.source.search)
        self.assertFalse(self.w.source.property("paste_focus_active"))
        self.assertFalse(self.w.answer.property("paste_focus_active"))
        self.w.source.objects.setFocus()
        self.w._refresh_all()
        self.check_focus(2)
        self.assertEqual(self.store.snapshot(), before)

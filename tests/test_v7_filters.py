"""Единый поиск по вхождению, без коллизий с подсветкой связей."""
import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from pii_shield_windows.engine import PublicDocsMaskedProbe, fingerprint
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.ui import MainWindow, Pane


class FilterWidgetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_all_panes_hide_nonmatches_and_style_active_filter(self):
        for title in ("1. Проекты", "2. Исходный", "3. Обезличенный",
                      "4. Ответ", "5. Итог"):
            with self.subTest(pane=title):
                pane = Pane(title, [])
                pane.show_objects(["ORG: Example", "PERSON: Ivan", "ORG: Another"],
                                  "Синтетика")
                self.assertFalse(pane.reset_filter.isEnabled())
                pane.search.setText("org")
                visible = [pane.objects.item(i).text()
                           for i in range(pane.objects.count())
                           if not pane.objects.item(i).isHidden()]
                self.assertEqual(visible, ["ORG: Example", "ORG: Another"])
                self.assertTrue(pane.reset_filter.isEnabled())
                self.assertIn("font-weight: bold", pane.search.styleSheet())
                self.assertIn("#B9DEFF", pane.search.styleSheet())
                pane.reset_filter.click()
                self.assertTrue(all(
                    not pane.objects.item(i).isHidden()
                    for i in range(pane.objects.count())
                ))
                self.assertFalse(pane.reset_filter.isEnabled())
                self.assertFalse(pane.search.styleSheet())
                pane.close()

    def test_filter_is_case_insensitive_by_substring(self):
        pane=Pane("3", [])
        pane.show_objects(
            ["ООО «ИТ-ЭКСПЕРТИЗА»", "ООО Ромашка", "Иванов Иван"], "Синтетика"
        )
        pane.search.setText("экс")
        self.assertFalse(pane.objects.item(0).isHidden())
        self.assertTrue(pane.objects.item(1).isHidden())
        self.assertTrue(pane.objects.item(2).isHidden())
        pane.close()

    def test_filter_never_overwrites_orange_linked_item(self):
        from PySide6.QtGui import QBrush, QColor
        pane=Pane("2", [])
        pane.show_objects(["ORG: Example", "PERSON: Иван"], "Синтетика")
        pane.objects.item(0).setBackground(QBrush(QColor("#FFBB65")))
        pane.search.setText("person")
        self.assertTrue(pane.objects.item(0).isHidden())
        pane.search.clear()
        self.assertFalse(pane.objects.item(0).isHidden())
        self.assertEqual(pane.objects.item(0).background().color().name(), "#ffbb65")
        pane.close()

    def test_filter_clears_hidden_selection_of_object(self):
        pane = Pane("2", [])
        pane.show_objects(["ORG: Example", "EMAIL: Tester"], "Синтетика")
        pane.objects.setCurrentRow(0)
        self.assertTrue(pane.objects.selectedItems())
        pane.search.setText("email")
        self.assertFalse(pane.objects.selectedItems())
        pane.close()

    def test_filter_is_reapplied_after_refresh(self):
        pane=Pane("2", [])
        pane.search.setText("org")
        pane.show_objects(["ORG: One", "EMAIL: Example"], "Тест")
        self.assertFalse(pane.objects.item(0).isHidden())
        self.assertTrue(pane.objects.item(1).isHidden())
        pane.show_objects(["EMAIL: Another", "ORG: Two"], "Тест")
        self.assertTrue(pane.objects.item(0).isHidden())
        self.assertFalse(pane.objects.item(1).isHidden())
        pane.close()


class FullGUIFilterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_project_filter_and_entity_filter_are_independent(self):
        with tempfile.TemporaryDirectory() as tmp:
            store=PortableStore(Path(tmp), "synthetic-password")
            gui=MainWindow(store, PublicDocsMaskedProbe())
            gui.create_project("Тестовый")
            raw="ФИО Иван Иванов, почта tester@example.test"
            gui._source_input({
                "text": raw, "sha256": fingerprint(raw.encode("utf-8")),
                "format": ".paste", "path": "",
            })
            gui.create_project("Второй")
            gui.projects.search.setText("тест")
            self.assertTrue(gui.projects.reset_filter.isEnabled())
            self.assertEqual(sum(not gui.projects.objects.item(i).isHidden()
                                 for i in range(gui.projects.objects.count())), 1)
            gui.projects.search.clear()
            gui.store.select(gui.store.state["projects"][0]["id"])
            gui._refresh_all()
            gui.source.search.setText("person")
            gui.masked.search.setText("email")
            self.assertFalse(gui.projects.reset_filter.isEnabled())
            self.assertTrue(gui.source.reset_filter.isEnabled())
            self.assertTrue(gui.masked.reset_filter.isEnabled())
            gui.close()


if __name__ == "__main__":
    unittest.main()

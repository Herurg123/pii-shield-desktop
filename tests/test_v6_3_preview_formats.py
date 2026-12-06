"""Регрессия: предпросмотр DOCX/CSV должен открываться при реальной обработке.

Данные полностью вымышленные, в репозиторий не попадают документы клиентов.
"""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtWidgets import QApplication, QDialog, QPlainTextEdit, QMessageBox
from PySide6.QtCore import Qt
from PySide6.QtGui import QTextCursor
from docx import Document

from pii_shield_windows.portable import PortableStore
from pii_shield_windows.engine import load_document, PublicDocsMaskedProbe
from pii_shield_windows.ui import MainWindow


class PreviewFormatsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = PortableStore(self.root / "state", "synthetic-test")
        self.win = MainWindow(self.store, PublicDocsMaskedProbe())
        self.win.create_project("Синтетический проект")

    def tearDown(self):
        self.win.close()
        self.tmp.cleanup()

    def _open_and_assert(self, path):
        self.win.load_source_path(str(path))
        current = self.store.current()
        self.assertIsNotNone(current["analysis"])
        self.assertTrue(current["analysis"]["masked"])
        seen = []

        def inspect(dialog):
            editors = dialog.findChildren(QPlainTextEdit, "masked_preview_text")
            self.assertEqual(len(editors), 1)
            self.assertTrue(editors[0].toPlainText())
            seen.append(dialog.windowTitle())
            return 0

        with patch("pii_shield_windows.ui.QDialog.exec", inspect):
            with patch.object(self.win, "_error") as fail:
                self.win.preview_masked()
                fail.assert_not_called()
        self.assertEqual(len(seen), 1)

    def test_docx_with_table_and_soft_break(self):
        path = self.root / "synthetic.docx"
        doc = Document()
        doc.add_paragraph("Контакт: synthetic@example.test")
        doc.add_paragraph("Телефон +7 000 123 45 67; карта 0000 0011 1178 1325")
        para = doc.add_paragraph("Строка")
        para.add_run().add_break()
        para.add_run("с продолжением")
        table = doc.add_table(rows=1, cols=2)
        table.cell(0, 0).text = "Лицензия"
        table.cell(0, 1).text = "ЛС00000001 / 00000002"
        doc.save(path)
        self._open_and_assert(path)

    def test_csv_utf8_windows_crlf(self):
        path = self.root / "synthetic.csv"
        path.write_bytes((
            "Почта;Телефон;Код\r\n"
            "synthetic@example.test;+7 000 123 45 67;0000001\r\n"
            "другая@example.test;тест;00000002\r\n"
        ).encode("utf-8-sig"))
        self._open_and_assert(path)

    def test_csv_excel_cp1251_windows_crlf(self):
        path = self.root / "classic-excel.csv"
        path.write_bytes((
            "Почта;Телефон;Примечание\r\n"
            "synthetic@example.test;+7 000 123 45 67;Пример\r\n"
            "ещё@example.test;нет;код 00000002\r\n"
        ).encode("cp1251"))
        self._open_and_assert(path)

    def test_docx_preview_can_mask_card_like_number(self):
        from PySide6.QtWidgets import QListWidget, QPushButton
        from pii_shield_windows.manual_review import effective_analysis

        path = self.root / "synthetic-card.docx"
        doc = Document()
        doc.add_paragraph("Почта: synthetic@example.test")
        doc.add_paragraph("Код 0000 0011 1178 1325")
        doc.save(path)
        self.win.load_source_path(str(path))
        performed = []

        def interact(dialog):
            issues = dialog.findChild(QListWidget, "review_issues")
            button = dialog.findChild(QPushButton, "manual_mask")
            ix = next(i for i in range(issues.count())
                      if issues.item(i).data(Qt.ItemDataRole.UserRole+2)["kind"] == "card-like:unchecked")
            issues.setCurrentRow(ix)
            self.assertFalse(button.isEnabled())
            editor = dialog.findChild(QPlainTextEdit, "masked_preview_text")
            self.assertFalse(editor.textCursor().hasSelection())
            entry = issues.item(ix)
            cursor = editor.textCursor()
            cursor.setPosition(entry.data(Qt.ItemDataRole.UserRole))
            cursor.setPosition(entry.data(Qt.ItemDataRole.UserRole+1), QTextCursor.MoveMode.KeepAnchor)
            editor.setTextCursor(cursor)
            with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
                dialog.findChild(QPushButton, "manual_selection").click()
            performed.append(True)
            return 0

        with patch("pii_shield_windows.ui.QDialog.exec", interact):
            with patch.object(self.win, "_error") as fail:
                self.win.preview_masked()
                fail.assert_not_called()
        self.assertEqual(performed, [True])
        self.assertEqual(self.store.current()["review_decisions"][0]["action"], "mask")
        analysis, issues = effective_analysis(self.store.current())
        self.assertIn("#CUSTOM_1#", analysis["masked"])
        self.assertNotIn("0000 0011 1178 1325", analysis["masked"])

    def test_excel_csv_preview_can_mask_suspicious_number(self):
        from PySide6.QtWidgets import QListWidget, QPushButton
        from pii_shield_windows.manual_review import effective_analysis

        path = self.root / "synthetic-excel.csv"
        path.write_bytes((
            "Почта;Лицензия\r\n"
            "synthetic@example.test;0000001\r\n"
        ).encode("cp1251"))
        self.win.load_source_path(str(path))
        performed = []

        def interact(dialog):
            issues = dialog.findChild(QListWidget, "review_issues")
            button = dialog.findChild(QPushButton, "manual_mask")
            ix = next(i for i in range(issues.count())
                      if "0000001" in issues.item(i).text())
            issues.setCurrentRow(ix)
            self.assertFalse(button.isEnabled())
            editor = dialog.findChild(QPlainTextEdit, "masked_preview_text")
            self.assertFalse(editor.textCursor().hasSelection())
            entry = issues.item(ix)
            cursor = editor.textCursor()
            cursor.setPosition(entry.data(Qt.ItemDataRole.UserRole))
            cursor.setPosition(entry.data(Qt.ItemDataRole.UserRole+1), QTextCursor.MoveMode.KeepAnchor)
            editor.setTextCursor(cursor)
            with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
                dialog.findChild(QPushButton, "manual_selection").click()
            performed.append(True)
            return 0

        with patch("pii_shield_windows.ui.QDialog.exec", interact):
            with patch.object(self.win, "_error") as fail:
                self.win.preview_masked()
                fail.assert_not_called()
        self.assertEqual(performed, [True])
        analysis, issues = effective_analysis(self.store.current())
        self.assertIn("#CUSTOM_1#", analysis["masked"])
        self.assertNotIn("0000001", analysis["masked"])

    def test_bad_qt_mapping_keeps_preview_visible_but_blocks_manual_changes(self):
        from PySide6.QtWidgets import QPushButton, QLabel, QListWidget
        path = self.root / "mapping-edge.csv"
        path.write_bytes((
            "Почта;Код\r\n"
            "synthetic@example.test;0000001\r\n"
        ).encode("utf-8"))
        self.win.load_source_path(str(path))
        read_only_popup = []

        def inspect(dialog):
            editors = dialog.findChildren(QPlainTextEdit, "masked_preview_text")
            self.assertEqual(len(editors), 1)
            self.assertTrue(editors[0].toPlainText())
            mask = dialog.findChild(QPushButton, "manual_mask")
            ignore = dialog.findChild(QPushButton, "manual_ignore")
            self.assertFalse(mask.isEnabled())
            self.assertFalse(ignore.isEnabled())
            self.assertFalse(any(
                b.isEnabled() for b in dialog.findChildren(QPushButton)
                if b.text() in ("Копировать НЕПРОВЕРЕННОЕ", "Сохранить ЧЕРНОВИК")
            ))
            texts = " ".join(x.text() for x in dialog.findChildren(QLabel))
            self.assertIn("PREVIEW-MAP", texts)
            read_only_popup.append(True)
            return 0

        with patch("pii_shield_windows.ui.project_review_spans",
                   side_effect=ValueError("synthetic QPlainTextEdit mismatch")):
            with patch("pii_shield_windows.ui.QDialog.exec", inspect):
                with patch.object(self.win, "_error") as fail:
                    self.win.preview_masked()
                    fail.assert_not_called()
        self.assertEqual(read_only_popup, [True])
        self.assertFalse(self.store.current().get("review_decisions"))

    def test_csv_multiline_quoted_cell(self):
        path = self.root / "multiline.csv"
        path.write_bytes((
            "Почта;Примечание\r\n"
            'synthetic@example.test;"Многострочное поле\r\n'
            'код 00000002"\r\n'
        ).encode("utf-8-sig"))
        self._open_and_assert(path)


if __name__ == "__main__":
    unittest.main()

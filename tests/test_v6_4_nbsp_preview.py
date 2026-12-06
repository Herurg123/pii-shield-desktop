"""Регрессия по реальной проблеме Word: неразрывные пробелы U+00A0.

Пользовательский DOCX НИКОГДА не сохраняется в репозиторий.
Создаём только вымышленные данные с той же особенностью Unicode.
"""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtGui import QTextCursor
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QDialog, QPlainTextEdit, QListWidget, QPushButton
from docx import Document

from pii_shield_windows.text_coordinates import _qt_normalize, project_review_spans
from pii_shield_windows.engine import PublicDocsMaskedProbe
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.ui import MainWindow


class WordNbspRegression(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_qt_replaces_word_nbsp_but_original_issue_is_preserved(self):
        phone = "+7\u00a0903\u00a0199 00 01"
        original = "Начало 🎯\r\nКонтакт: " + phone + "\r\nЛицензия 0015747"
        area = QPlainTextEdit()
        area.setPlainText(original)
        displayed = area.toPlainText()
        self.assertIn("\u00a0", original)
        self.assertNotIn("\u00a0", displayed)
        self.assertEqual(displayed, _qt_normalize(original))
        position = original.index(phone)
        issue = {
            "kind": "PHONE", "value": phone,
            "position": position, "length": len(phone),
        }
        matched = project_review_spans(original, displayed, [issue])
        self.assertEqual(matched[0][0]["value"], phone)
        start, end = matched[0][1:]
        cursor = QTextCursor(area.document())
        cursor.setPosition(start)
        cursor.setPosition(end, QTextCursor.MoveMode.KeepAnchor)
        self.assertEqual(_qt_normalize(cursor.selectedText()), _qt_normalize(phone))

    def test_qt_unicode_separators_are_mapped_but_not_deleted_in_vault(self):
        original = "Перед\u2028Раздел\u2029контакт 0015747"
        area = QPlainTextEdit()
        area.setPlainText(original)
        displayed = area.toPlainText()
        self.assertEqual(displayed, _qt_normalize(original))
        pos = original.index("0015747")
        finding = {"kind":"paranoid:long-digit-run","value":"0015747",
                   "position":pos,"length":7}
        linked = project_review_spans(original, displayed, [finding])
        self.assertEqual(linked[0][0]["value"], "0015747")

    def test_word_docx_nbsp_preview_is_usable(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "synthetic-word-nbsp.docx"
            doc = Document()
            doc.add_paragraph(
                "Примечание\u00a0с\u00a0неразрывными пробелами. "
                "Телефон +7\u00a0903\u00a0199 00 01."
            )
            doc.add_paragraph("Лицензия 0015747. Почта: demo@example.test")
            doc.save(path)

            store = PortableStore(Path(root) / "state", "synthetic-password")
            win = MainWindow(store, PublicDocsMaskedProbe())
            win.create_project("Синтетика")
            win.load_source_path(str(path))
            inspected = []

            def inspect(dialog):
                editor = dialog.findChild(QPlainTextEdit, "masked_preview_text")
                issues = dialog.findChild(QListWidget, "review_issues")
                mask = dialog.findChild(QPushButton, "manual_mask")
                self.assertIsNotNone(editor)
                self.assertIsNotNone(issues)
                self.assertNotIn("PREVIEW-MAP",
                                 " ".join(b.text() for b in dialog.findChildren(QPushButton)))
                self.assertGreater(issues.count(), 0)
                selected = issues.currentItem().data(Qt.ItemDataRole.UserRole + 2)
                if not selected["replaceable"]:
                    self.assertFalse(mask.isEnabled())
                self.assertTrue(dialog.findChild(QPushButton,"manual_selection").isEnabled())
                self.assertIn("неразрывными пробелами", editor.toPlainText())
                inspected.append(True)
                return 0

            with patch("pii_shield_windows.ui.QDialog.exec", inspect):
                with patch.object(win, "_error") as err:
                    win.preview_masked()
                    err.assert_not_called()
            self.assertEqual(inspected, [True])
            win.close()

    def test_changed_text_still_rejected_not_bypassed(self):
        original = "Контакт +7\u00a0903\u00a0199 00 01"
        displayed = _qt_normalize(original).replace("903", "904")
        finding = {"kind": "PHONE", "value": "+7\u00a0903\u00a0199 00 01",
                   "position": original.index("+7"), "length": len("+7\u00a0903\u00a0199 00 01")}
        with self.assertRaises(ValueError):
            project_review_spans(original, displayed, [finding])


if __name__ == "__main__":
    unittest.main()

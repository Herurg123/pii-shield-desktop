"""Штатное сохранение без дублирующих кнопок; исключительно синтетика."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from docx import Document
from PySide6.QtWidgets import QApplication, QDialog, QFileDialog, QMessageBox, QPushButton
from pii_shield_windows.engine import load_document
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.ui import MainWindow


class UnifiedSave(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_one_save_button_and_docx(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "synthetic.docx"
            doc = Document()
            doc.add_heading("Отчёт", 1)
            doc.add_table(rows=1, cols=1).cell(0,0).text = "sample@example.test"
            doc.save(source)
            store = PortableStore(root / "store", "synthetic-password")
            window = MainWindow(store)
            try:
                window.create_project("Синтетика")
                window._source_input(load_document(source))
                self.assertIn("Сохранить", window.masked.buttons)
                self.assertNotIn("Тестовый DOCX/PDF", window.masked.buttons)
                self.assertNotIn("Сохранить формат (тест)", window.masked.buttons)
                def inspect(dialog):
                    names = [b.text() for b in dialog.findChildren(QPushButton)]
                    self.assertEqual(names.count("Сохранить"), 1)
                    self.assertNotIn("Тестовый DOCX/PDF", names)
                    self.assertNotIn("Сохранить формат (тест)", names)
                    return 0
                with patch.object(QDialog, "exec", inspect):
                    window.preview_masked()
                target = root / "result.docx"
                with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes), \
                     patch.object(QMessageBox, "information"), \
                     patch.object(QFileDialog, "getSaveFileName", return_value=(str(target), "")):
                    window.masked.buttons["Сохранить"].click()
                self.assertTrue(target.is_file())
                saved = Document(target)
                self.assertEqual(len(saved.tables), 1)
                self.assertEqual(saved.paragraphs[0].style.name, "Heading 1")
                self.assertIn("#EMAIL_1#", saved.tables[0].cell(0,0).text)
                self.assertNotIn("sample@example.test", saved.tables[0].cell(0,0).text)
            finally:
                window.close()

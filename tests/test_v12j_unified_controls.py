"""Регрессии объединения штатных команд. Только синтетика."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from docx import Document
from PySide6.QtWidgets import QApplication, QDialog, QFileDialog, QMessageBox, QPushButton
from pii_shield_windows.engine import fingerprint, load_document
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.ui import MainWindow
from pii_shield_windows.clipboard_views import restored_clipboard, COPY_FALLBACK

class UnifiedControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = PortableStore(self.root / "vault", "synthetic-password")
        self.window = MainWindow(self.store)
        self.window.create_project("Синтетика")
        src = self.root / "source.docx"
        doc = Document()
        doc.add_heading("Сводка",1)
        doc.add_table(rows=1,cols=1).cell(0,0).paragraphs[0].add_run("sample@example.test").bold = True
        doc.save(src)
        self.window._source_input(load_document(src))
        self.token = self.store.current()["analysis"]["entities"][0]["token"]

    def tearDown(self):
        self.window.close()
        self.temp.cleanup()

    def answer(self, fmt):
        if fmt == ".docx":
            path = self.root / "answer.docx"
            doc = Document()
            doc.add_heading("Сводка",1)
            doc.add_table(rows=1,cols=1).cell(0,0).paragraphs[0].add_run(self.token).bold = True
            doc.save(path)
            record = load_document(path,answer=True)
        else:
            raw = "# Сводка\n\n**" + self.token + "**"
            record = {"format":".paste","path":"","text":raw,"sha256":fingerprint(raw.encode())}
        self.window._answer_input(record)

    def test_controls_and_preview(self):
        self.answer(".docx")
        self.assertEqual(set(self.window.restored.buttons),{"Просмотр","Копировать","Сохранить"})
        self.assertNotIn("Копировать оформление (тест)",self.window.masked.buttons)
        self.assertNotIn("Сохранить MD/DOCX (тест)",self.window.masked.buttons)
        def inspect(dialog):
            from pii_shield_windows.section_help import StatusLine
            status = dialog.findChild(StatusLine,"restored_preview_status")
            self.assertIsNotNone(status)
            self.assertFalse(status.label.wordWrap())
            self.assertIn("Подстановка:",status.text())
            self.assertIn("Форма ФИО:",status.text())
            self.assertIn("Полная безопасность и структура",status.text())
            self.assertIn("Показан сохранённый результат",status.text())
            names = [b.text() for b in dialog.findChildren(QPushButton)]
            self.assertIn("Копировать",names)
            self.assertIn("Сохранить",names)
            self.assertNotIn("Копировать НЕПРОВЕРЕННОЕ",names)
            self.assertNotIn("Восстановить файл (тест)",names)
            return 0
        with patch.object(QDialog,"exec",inspect):
            self.window.preview_restored()

    def test_single_copy_both_forms(self):
        for fmt in (".docx",".paste"):
            with self.subTest(fmt=fmt):
                self.answer(fmt)
                with patch.object(self.window,"_confirm_restoration_risk",return_value=True), \
                     patch.object(QMessageBox,"information") as notice:
                    self.window.restored.buttons["Копировать"].click()
                notice.assert_called_once()
                self.assertIn("!*!*! ",self.window.restored.status.text())
                self.assertIn("Служебные предупреждения только в приложении",self.window.restored.status.text())
                mime = QApplication.clipboard().mimeData()
                self.assertIn("sample@example.test",mime.text())
                self.assertNotIn(self.token,mime.text())
                self.assertNotIn("**sample",mime.text())
                self.assertNotIn("!*!*! ",mime.text())
                self.assertNotIn("!*!*! ",mime.html())
                self.assertNotIn("НЕПРОВЕРЕННЫЙ РЕЗУЛЬТАТ",mime.text())
                self.assertNotIn(COPY_FALLBACK,self.window.restored.status.text())
                self.assertIn("sample@example.test",mime.html())
                if fmt == ".docx":
                    self.assertIn("<table",mime.html())
        with patch.object(QMessageBox,"question",return_value=QMessageBox.StandardButton.Yes):
            self.window.masked.buttons["Копировать"].click()
        mime = QApplication.clipboard().mimeData()
        self.assertIn(self.token,mime.text())
        self.assertIn("<table",mime.html())
        self.assertNotIn("sample@example.test",mime.text())
        self.assertNotIn("!*!*! ",mime.text())
        self.assertNotIn("!*!*! ",mime.html())
        self.assertIn("!*!*! ",self.window.masked.status.text())

    def test_cancel_does_not_copy(self):
        self.answer(".docx")
        QApplication.clipboard().setText("sentinel")
        with patch.object(self.window,"_confirm_restoration_risk",return_value=False):
            self.window.restored.buttons["Копировать"].click()
        self.assertEqual(QApplication.clipboard().text(),"sentinel")

    def test_single_save_all_formats(self):
        self.answer(".paste")
        for ext in (".docx",".pdf",".md",".txt"):
            with self.subTest(ext=ext):
                out = self.root / ("result"+ext)
                with patch.object(QMessageBox,"question",return_value=QMessageBox.StandardButton.Yes), \
                     patch.object(QMessageBox,"information"), \
                     patch.object(QFileDialog,"getSaveFileName",return_value=(str(out),"")):
                    self.window.restored.buttons["Сохранить"].click()
                self.assertTrue(out.is_file())
                text = load_document(out,answer=True)["text"]
                self.assertIn("sample@example.test",text)
                self.assertNotIn("!*!*! ",text)
                self.assertNotIn("НЕПРОВЕРЕННЫЙ РЕЗУЛЬТАТ",text)
                self.assertIn("!*!*! ",self.window.restored.status.text())

    def test_fallback_is_explicit(self):
        self.answer(".docx")
        messages = []
        with patch("pii_shield_windows.clipboard_views.restored_html",side_effect=ValueError("test")):
            plain, html = restored_clipboard(self.store.current(),self.window.engine,
                                             warnings_out=messages)
        self.assertNotIn(COPY_FALLBACK,plain)
        self.assertIn("sample@example.test",plain)
        self.assertNotIn(COPY_FALLBACK,html)
        self.assertIn(COPY_FALLBACK,messages)

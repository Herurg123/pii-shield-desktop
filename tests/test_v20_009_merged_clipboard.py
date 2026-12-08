"""Регрессии объединённых ячеек; только синтетические данные."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from docx import Document
from PySide6.QtCore import QMimeData
from PySide6.QtWidgets import QApplication, QMessageBox
from pii_shield_windows.engine import EngineIssue, load_document
from pii_shield_windows.clipboard_views import masked_clipboard
from pii_shield_windows.delivery import prepare_masked
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.rich_clipboard import (
    MergedClipboardCells, MERGED_TEXT_WARNING, from_mime,
    merged_clipboard_markdown, mime_for, _LocalDocument,
)
from pii_shield_windows.ui import MainWindow


class MergedClipboard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_strict_conversion_and_verified_text(self):
        token = "#EMAIL_1#~p" + "a" * 24
        html = ("<html><body><table><tr><td colspan='2'>Сводка</td></tr>"
                "<tr><td>Почта</td><td>" + token + "</td></tr></table>"
                "<p>!*!*! Синтетическое предупреждение.</p></body></html>")
        doc = _LocalDocument()
        doc.setHtml(html)
        mime = mime_for(doc.toPlainText(), html)
        with self.assertRaises(MergedClipboardCells):
            from_mime(mime)
        text = merged_clipboard_markdown(mime)
        self.assertIn(mime.text(), text)
        self.assertEqual(text.count(token), 1)
        self.assertIn(MERGED_TEXT_WARNING, text)
        self.assertIn("!*!*! Синтетическое предупреждение.", text)

    def test_unverified_fallback_rejected(self):
        html = "<table><tr><td colspan='2'>Сводка</td></tr></table>"
        doc = _LocalDocument()
        doc.setHtml(html)
        plain = doc.toPlainText()
        for bad in [
            mime_for("Другое содержимое", html),
            mime_for(plain, html + "<img src='https://example.test/hidden'>"),
            mime_for(plain, html + "<a href='https://example.test/hidden'>ссылка</a>"),
            mime_for(plain, html.replace("'2'", "'999'")),
        ]:
            with self.assertRaises(EngineIssue):
                merged_clipboard_markdown(bad)
        missing = QMimeData()
        missing.setHtml(html)
        with self.assertRaises(EngineIssue):
            merged_clipboard_markdown(missing)

    def test_real_docx_copy_cancel_and_restore(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "synthetic.docx"
            doc = Document()
            table = doc.add_table(rows=2, cols=2)
            table.cell(0, 0).merge(table.cell(0, 1)).text = "Сводка"
            table.cell(1, 0).text = "Почта"
            table.cell(1, 1).text = "sample@example.test"
            doc.save(source)
            store = PortableStore(root / "vault", "synthetic-password")
            w = MainWindow(store)
            try:
                w.create_project("Синтетика")
                w._source_input(load_document(source))
                p = store.current()
                delivery = prepare_masked(p, w.engine)
                plain, html = masked_clipboard(p, w.engine, delivery, local=True)
                self.assertIn('colspan="2"', html)
                self.assertNotIn("sample@example.test", plain + html)
                mime = mime_for(plain, html)
                before = store.snapshot()
                with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.No):
                    w._drop_answer(mime)
                self.assertEqual(store.snapshot(), before)
                with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes), patch.object(w, "_error") as error:
                    w._drop_answer(mime)
                    error.assert_not_called()
                after = store.current()
                self.assertEqual(after["analysis"], p["analysis"])
                self.assertEqual(after["source"], p["source"])
                from pii_shield_windows.document_audit import audit_messages
                self.assertNotIn(MERGED_TEXT_WARNING, after["answer"]["text"])
                self.assertIn(MERGED_TEXT_WARNING, audit_messages(after["answer"]))
                self.assertIn("sample@example.test", after["restoration"]["restored"])
                self.assertEqual(after["restoration"]["token_occurrences"], 1)
                self.assertFalse(prepare_masked(after, w.engine).external_allowed)
            finally:
                w.close()

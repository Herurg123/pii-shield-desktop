"""Сквозная выдача: настоящие GUI, Vault и документы, только синтетика."""
import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import fitz
from docx import Document
from openpyxl import Workbook, load_workbook
from PySide6.QtWidgets import QApplication, QDialog, QFileDialog, QMessageBox, QPushButton, QInputDialog, QPlainTextEdit

from pii_shield_windows.delivery import LOCAL_MASK, _append_report, prepare_masked
from pii_shield_windows.engine import EngineIssue, load_document
from pii_shield_windows.pdf_text import write_local_pdf
from pii_shield_windows.pdf_formatted import FALLBACK_WARNING
from pii_shield_windows.clipboard_views import COPY_FALLBACK
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.token_restore import WARNING_MARKER
from pii_shield_windows.ui import MainWindow

EMAIL = "sample@example.test"
BODY = "Contact " + EMAIL
LITERAL = WARNING_MARKER + "Literal document text."


def norm(text):
    return " ".join(text.split())


class CleanDeliveryGUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = PortableStore(self.root / "vault", "synthetic-password")
        self.w = MainWindow(self.store)
        self.addCleanup(self.w.close)

    def source(self, ext, *, literal=False):
        self.w.create_project("Synthetic " + ext)
        path = self.root / ("source" + ext)
        body = BODY + ("\n" + LITERAL if literal else "")
        if ext == ".pdf":
            write_local_pdf([body], path)
        elif ext == ".docx":
            doc = Document()
            doc.add_heading("Synthetic", 1)
            doc.add_table(rows=1, cols=1).cell(0, 0).paragraphs[0].add_run(body).bold = True
            doc.save(path)
        elif ext == ".xlsx":
            book = Workbook()
            book.active.title = "Synthetic"
            book.active["A1"] = "Contact"
            book.active["B1"] = EMAIL
            book.save(path)
            book.close()
        elif ext == ".csv":
            path.write_text("Contact;Value\nSynthetic;" + EMAIL + "\n", encoding="utf-8")
        else:
            path.write_text(body, encoding="utf-8")
        with patch.object(self.w, "_error", side_effect=AssertionError), patch.object(
                QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
            self.w.load_source_path(str(path))
        p = self.store.current()
        self.assertTrue(p["analysis"]["entities"])
        return path, p["analysis"]["entities"][0]["token"]

    def load_answer(self, path):
        with patch.object(self.w, "_error", side_effect=AssertionError), patch.object(
                QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
            self.w.load_answer_path(str(path))
        self.assertTrue(self.store.current()["restoration"]["substitutions_ok"])

    def save(self, pane, path, *, preview=False, cancel_report=False, legacy=None):
        questions = []
        errors = []

        def question(parent, title, message, *args, **kwargs):
            self.assertFalse(path.exists(), "publication before confirmation")
            questions.append((title, message))
            if cancel_report and title == "Отчёт перед сохранением":
                return QMessageBox.StandardButton.No
            return QMessageBox.StandardButton.Yes

        def dialog_exec(dialog):
            buttons = {b.text(): b for b in dialog.findChildren(QPushButton)}
            if dialog.windowTitle() == "Возможный отчёт прежней версии":
                self.assertIsNotNone(legacy)
                view = dialog.findChild(QPlainTextEdit)
                self.assertIn(LOCAL_MASK, norm(view.toPlainText()))
                self.assertIn("Legacy report 9", view.toPlainText())
                buttons[legacy].click()
            else:
                self.assertTrue(preview)
                buttons["Сохранить"].click()
            return 0

        with patch.object(QMessageBox, "question", side_effect=question), patch.object(
                QMessageBox, "information"), patch.object(
                QFileDialog, "getSaveFileName", return_value=(str(path), "")), patch.object(
                QInputDialog, "getText", return_value=("РИСК", True)), patch.object(
                QDialog, "exec", dialog_exec), patch.object(self.w, "_error", side_effect=errors.append):
            pane.buttons["Просмотр" if preview else "Сохранить"].click()
        self.assertEqual(errors, [])
        self.assertEqual(path.exists(), not cancel_report)
        return questions

    def copy_result(self, pane, *, preview=False, cancel=False):
        notices = []
        errors = []
        clipboard = QApplication.clipboard()
        clipboard.setText("clipboard sentinel")

        def question(parent, title, message, *args, **kwargs):
            self.assertEqual(clipboard.text(), "clipboard sentinel")
            notices.append(message)
            return QMessageBox.StandardButton.No if cancel else QMessageBox.StandardButton.Yes

        def risk(parent, title, message, *args, **kwargs):
            self.assertEqual(clipboard.text(), "clipboard sentinel")
            notices.append(message)
            return "РИСК", not cancel

        def dialog_exec(dialog):
            self.assertTrue(preview)
            next(b for b in dialog.findChildren(QPushButton) if b.text() == "Копировать").click()
            return 0

        with patch.object(QMessageBox, "question", side_effect=question), patch.object(
                QMessageBox, "information"), patch.object(QInputDialog, "getText", side_effect=risk), patch.object(
                QDialog, "exec", dialog_exec), patch.object(self.w, "_error", side_effect=errors.append):
            pane.buttons["Просмотр" if preview else "Копировать"].click()
        self.assertEqual(errors, [])
        if cancel:
            self.assertEqual(clipboard.text(), "clipboard sentinel")
        else:
            self.assertTrue(clipboard.mimeData().hasHtml())
            self.assertTrue(clipboard.mimeData().hasText())
        return clipboard.text(), clipboard.mimeData().html(), notices

    def pdf_text(self, path, pages=1):
        with fitz.open(path) as doc:
            self.assertEqual(len(doc), pages)
            return norm("\n".join(page.get_text("text") for page in doc))

    def test_pdf_roundtrip_preview_and_both_clipboard_forms(self):
        original, token = self.source(".pdf")
        p = self.store.current()
        delivery = prepare_masked(p, self.w.engine)
        self.assertTrue(delivery.warnings)
        self.assertFalse(delivery.eligible)
        masked = self.root / "masked.pdf"
        questions = self.save(self.w.masked, masked, preview=True)
        self.assertTrue(any(title == "Отчёт перед сохранением" and LOCAL_MASK in text
                            for title, text in questions))
        self.assertEqual(self.pdf_text(masked), BODY.replace(EMAIL, token))
        self.assertIn(LOCAL_MASK, self.w.masked.status.text())
        plain, html, notices = self.copy_result(self.w.masked, preview=True)
        self.assertEqual(norm(plain), BODY.replace(EMAIL, token))
        self.assertIn(token, html)
        self.assertNotIn(WARNING_MARKER, html)
        self.assertTrue(any(LOCAL_MASK in text for text in notices))
        self.load_answer(masked)
        self.assertIn(LOCAL_MASK, self.w.masked.status.text())
        before = copy.deepcopy(self.store.current())
        restored = self.root / "restored.pdf"
        questions = self.save(self.w.restored, restored, preview=True)
        self.assertTrue(any(title == "Отчёт перед сохранением" and WARNING_MARKER in text
                            for title, text in questions))
        self.assertEqual(self.pdf_text(restored), BODY)
        self.assertIn(WARNING_MARKER, self.w.restored.status.text())
        self.w._refresh_all()
        self.assertIn(WARNING_MARKER, self.w.restored.status.text())
        plain, html, notices = self.copy_result(self.w.restored, preview=True)
        self.assertEqual(norm(plain), BODY)
        self.assertIn(EMAIL, html)
        self.assertNotIn(WARNING_MARKER, html)
        self.assertTrue(any(WARNING_MARKER in text for text in notices))
        self.assertEqual(self.store.current(), before)
        self.assertEqual(self.pdf_text(original), BODY)

    def test_native_formats_roundtrip(self):
        for ext in (".docx", ".xlsx", ".csv", ".md", ".txt"):
            with self.subTest(ext=ext):
                original, token = self.source(ext)
                expected = norm(load_document(original)["text"])
                masked = self.root / ("masked" + ext)
                self.save(self.w.masked, masked)
                self.assertEqual(norm(load_document(masked, answer=True)["text"]),
                                 expected.replace(EMAIL, token))
                self.load_answer(masked)
                restored = self.root / ("restored" + ext)
                self.save(self.w.restored, restored)
                self.assertEqual(norm(load_document(restored, answer=True)["text"]), expected)
                for path, value in ((masked, token), (restored, EMAIL)):
                    if ext == ".docx":
                        doc = Document(path)
                        self.assertEqual(len(doc.tables), 1)
                        self.assertEqual(doc.tables[0].cell(0, 0).text, BODY.replace(EMAIL, value))
                        self.assertEqual(doc.paragraphs[0].text, "Synthetic")
                    elif ext == ".xlsx":
                        book = load_workbook(path)
                        try:
                            self.assertEqual(book.sheetnames, ["Synthetic"])
                            self.assertEqual(book.active["B1"].value, value)
                        finally:
                            book.close()
                plain, html, _ = self.copy_result(self.w.restored)
                self.assertIn(EMAIL, plain)
                self.assertNotIn(WARNING_MARKER, plain)
                self.assertNotIn(WARNING_MARKER, html)

    def test_actual_pdf_fallback_and_cancel_before_publication(self):
        _, token = self.source(".pdf")
        with patch("pii_shield_windows.pdf_formatted.save_formatted_pdf",
                   side_effect=EngineIssue("Synthetic formatting failure")):
            cancelled = self.root / "cancelled.pdf"
            questions = self.save(self.w.masked, cancelled, cancel_report=True)
            self.assertTrue(any(FALLBACK_WARNING in msg for _, msg in questions))
            masked = self.root / "fallback.pdf"
            questions = self.save(self.w.masked, masked)
            self.assertTrue(any(FALLBACK_WARNING in msg for _, msg in questions))
            self.assertEqual(self.pdf_text(masked), BODY.replace(EMAIL, token))
            self.load_answer(masked)
            restored = self.root / "restored-fallback.pdf"
            questions = self.save(self.w.restored, restored)
            self.assertTrue(any(FALLBACK_WARNING in msg for _, msg in questions))
            self.assertEqual(self.pdf_text(restored), BODY)
        with patch("pii_shield_windows.pdf_layout.checked_pdf_html",
                   side_effect=EngineIssue("Synthetic clipboard formatting failure")):
            for pane, expected in ((self.w.masked, BODY.replace(EMAIL, token)), (self.w.restored, BODY)):
                plain, html, notices = self.copy_result(pane)
                self.assertEqual(norm(plain), expected)
                self.assertNotIn(WARNING_MARKER, html)
                self.assertTrue(any(COPY_FALLBACK in msg for msg in notices))
                self.copy_result(pane, cancel=True)

    def test_legacy_report_confirmed_separation_and_keep(self):
        _, token = self.source(".pdf")
        old = self.root / "legacy.pdf"
        # Точный прежний способ добавления отдельной служебной страницы.
        write_local_pdf([BODY.replace(EMAIL, token)], old)
        _append_report(old, [LOCAL_MASK] + [WARNING_MARKER + f"Legacy report {i}" for i in range(1, 10)])
        self.assertIn("Legacy report 9", self.pdf_text(old, pages=2))
        old_bytes = old.read_bytes()
        self.load_answer(old)
        before = copy.deepcopy(self.store.current())
        restored = self.root / "restored-clean.pdf"
        questions = self.save(self.w.restored, restored, legacy="Отделить отчёт")
        self.assertEqual(self.pdf_text(restored), BODY)
        self.assertTrue(any("Legacy report 9" in msg for _, msg in questions))
        self.assertIn("Legacy report 9", self.w.restored.status.text())
        kept = self.root / "restored-keep.pdf"
        self.save(self.w.restored, kept, legacy="Оставить как текст")
        self.assertIn("Legacy report 9", load_document(kept, answer=True)["text"])
        self.assertEqual(self.store.current(), before)
        self.assertEqual(old.read_bytes(), old_bytes)

    def test_literal_marker_survives_without_report_confirmation(self):
        _, token = self.source(".pdf", literal=True)
        masked = self.root / "literal-mask.pdf"
        self.save(self.w.masked, masked)
        self.assertEqual(self.pdf_text(masked), norm(BODY.replace(EMAIL, token) + "\n" + LITERAL))
        self.load_answer(masked)
        restored = self.root / "literal-restored.pdf"
        self.save(self.w.restored, restored)
        self.assertEqual(self.pdf_text(restored), norm(BODY + "\n" + LITERAL))
        plain, html, _ = self.copy_result(self.w.restored)
        self.assertEqual(norm(plain), norm(BODY + "\n" + LITERAL))
        self.assertEqual(html.count(WARNING_MARKER), 1)

    def test_wrong_vault_binding_blocks_both_outputs(self):
        self.source(".pdf")
        masked = self.root / "masked.pdf"
        self.save(self.w.masked, masked)
        self.load_answer(masked)
        project_id = self.store.current()["id"]

        def corrupt(state):
            next(p for p in state["projects"] if p["id"] == project_id)["analysis"]["vault"]["meta"]["project_id"] = "foreign"

        self.store.mutate(corrupt)
        before = copy.deepcopy(self.store.current())
        clipboard = QApplication.clipboard()
        clipboard.setText("sentinel")
        for pane in (self.w.masked, self.w.restored):
            with patch.object(self.w, "_error") as error, patch.object(
                    QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes), patch.object(
                    QInputDialog, "getText", return_value=("РИСК", True)), patch.object(
                    QFileDialog, "getSaveFileName", return_value=(str(self.root / "blocked.pdf"), "")):
                pane.buttons["Копировать"].click()
                pane.buttons["Сохранить"].click()
            self.assertGreaterEqual(error.call_count, 2)
            self.assertEqual(clipboard.text(), "sentinel")
            self.assertFalse((self.root / "blocked.pdf").exists())
            self.assertEqual(self.store.current(), before)


if __name__ == "__main__":
    unittest.main()

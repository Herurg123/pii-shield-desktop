"""Синтетические проверки локальной выдачи с маркером."""
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from docx import Document
from PySide6.QtWidgets import QApplication, QPlainTextEdit, QPushButton, QDialog
from openpyxl import Workbook, load_workbook
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.ui import MainWindow
from pii_shield_windows.pdf_text import write_local_pdf
from pii_shield_windows.engine import ScopedDocsMaskedProbe, EngineIssue, fingerprint, load_document
from pii_shield_windows.formatted_restore import save_formatted_restoration
from pii_shield_windows.restoration_draft import checked_restored_text
from pii_shield_windows.rich_clipboard import formatted_answer
from pii_shield_windows.clipboard_save import save_clipboard_document
from pii_shield_windows.token_restore import WARNING_MARKER


class PartialRestore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.engine = ScopedDocsMaskedProbe()
        raw = "Почта: sample@example.test"
        self.source = {"format": ".paste", "path": "", "text": raw, "sha256": fingerprint(raw.encode())}
        self.analysis = self.engine.scan("p", self.source)
        self.good = self.analysis["entities"][0]["token"]
        self.bad = self.good + "a"
        self.foreign = self.engine.scan("q", self.source)["entities"][0]["token"]

    def tearDown(self):
        self.temp.cleanup()

    def project(self, answer):
        if isinstance(answer, str):
            answer = {"format": ".paste", "path": "", "text": answer, "sha256": fingerprint(answer.encode())}
        return {"id": "p", "source": self.source, "analysis": self.analysis, "answer": answer,
                "restoration": self.engine.restore("p", self.analysis, answer["text"])}

    def test_partial_exact_and_markers(self):
        p = self.project(self.good + " / " + self.bad + " / " + self.foreign)
        r = p["restoration"]
        self.assertTrue(r["local_draft_allowed"])
        self.assertFalse(r["substitutions_ok"])
        self.assertFalse(r["export_allowed"])
        self.assertEqual(r["restored"].count("sample@example.test"), 1)
        self.assertEqual(r["restored"].count(WARNING_MARKER), 2)
        self.assertIn(self.bad, r["restored"])
        self.assertIn(self.foreign, r["restored"])
        self.assertIn(WARNING_MARKER, checked_restored_text(p, self.engine))

    def test_no_tokens_is_marked(self):
        p = self.project("Обычный ответ")
        self.assertTrue(p["restoration"]["partial_result"])
        self.assertIn(WARNING_MARKER, checked_restored_text(p, self.engine))

    def test_docx_preserves_partial_markers(self):
        answer = self.root / "reply.docx"
        doc = Document()
        for value in (self.good, self.bad, self.foreign):
            doc.add_paragraph(value)
        doc.save(answer)
        p = self.project(load_document(answer, answer=True))
        out = self.root / "result.docx"
        save_formatted_restoration(p, self.engine, out, self.root / "vault")
        text = "\n".join(x.text for x in Document(out).paragraphs)
        self.assertEqual(text.count(WARNING_MARKER), 2)
        self.assertEqual(text.count("sample@example.test"), 1)

    def test_rich_clipboard_and_word(self):
        p = self.project("**" + self.good + "** / " + self.bad + " / " + self.foreign)
        plain, html = formatted_answer(p, self.engine)
        self.assertEqual(plain.count(WARNING_MARKER), 2)
        self.assertEqual(html.count(WARNING_MARKER), 2)
        out = self.root / "result.docx"
        save_clipboard_document(p, self.engine, out, self.root / "vault", restored=True)
        text = "\n".join(x.text for x in Document(out).paragraphs)
        self.assertEqual(text.count(WARNING_MARKER), 2)
        self.assertEqual(text.count("sample@example.test"), 1)

    def test_wrong_vault_never_returns_real_data(self):
        p = self.project(self.good)
        p["analysis"]["vault"]["meta"]["project_id"] = "q"
        with self.assertRaises(EngineIssue):
            checked_restored_text(p, self.engine)

    def test_text_formats_and_pdf(self):
        for suffix in (".txt", ".md", ".csv", ".pdf", ".xlsx"):
            with self.subTest(suffix=suffix):
                src = self.root / ("answer" + suffix)
                out = self.root / ("result" + suffix)
                raw = "Почта: " + self.good + "\nПроверка: " + self.bad
                if suffix == ".pdf":
                    write_local_pdf([raw], src)
                elif suffix == ".xlsx":
                    wb = Workbook()
                    wb.active.append([self.good, self.bad])
                    wb.save(src)
                elif suffix == ".csv":
                    src.write_text(self.good + ";" + self.bad + "\n", encoding="utf-8")
                else:
                    src.write_text(raw, encoding="utf-8")
                project = self.project(load_document(src, answer=True))
                save_formatted_restoration(project, self.engine, out, self.root / "vault")
                text = load_document(out, answer=True)["text"]
                self.assertIn(WARNING_MARKER, text)
                self.assertEqual(text.count("sample@example.test"), 1)
                self.assertIn(self.bad, text)

    def test_gui_preview_next_warning_and_normal_buttons(self):
        store = PortableStore(self.root / "store", "synthetic-password")
        window = MainWindow(store)
        try:
            window.create_project("Синтетика")
            window._source_input(self.source)
            token = store.current()["analysis"]["entities"][0]["token"]
            answer = token + " / " + token + "a"
            window._answer_input({"format": ".paste", "path": "", "text": answer, "sha256": fingerprint(answer.encode())})
            self.assertTrue(window.restored.buttons["Копировать"].isEnabled())
            self.assertTrue(window.restored.buttons["Сохранить"].isEnabled())

            def inspect(dialog):
                area = dialog.findChild(QPlainTextEdit, "restored_preview_text")
                button = dialog.findChild(QPushButton, "next_restoration_warning")
                self.assertIsNotNone(area)
                self.assertIsNotNone(button)
                self.assertTrue(button.isEnabled())
                button.click()
                self.assertEqual(area.textCursor().selectedText(), WARNING_MARKER)
                return 0
            with patch.object(QDialog, "exec", inspect):
                window.preview_restored()
        finally:
            window.close()

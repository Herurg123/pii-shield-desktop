"""Синтетические регрессии предпросмотра и конверсии."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from docx import Document
from PySide6.QtCore import QMimeData
from PySide6.QtWidgets import QApplication, QDialog, QTextBrowser
from pii_shield_windows.engine import ScopedDocsMaskedProbe, fingerprint, load_document
from pii_shield_windows.delivery import LOCAL_MASK, save_local_delivery
from pii_shield_windows.format_views import CONVERT_WARNING
from pii_shield_windows.pdf_formatted import LAYOUT_WARNING, FALLBACK_WARNING
from pii_shield_windows.token_restore import WARNING_MARKER
from pii_shield_windows.format_views import save_choices, restored_html
from pii_shield_windows.rich_clipboard import from_mime, _render
from pii_shield_windows.ui import MainWindow, AnswerRichView
from pii_shield_windows.portable import PortableStore


class FormatViews(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.engine = ScopedDocsMaskedProbe()

    def tearDown(self):
        self.temp.cleanup()

    def project(self):
        raw = "Почта: sample@example.test"
        source = {"format": ".paste", "path": "", "text": raw, "sha256": fingerprint(raw.encode())}
        return {"id": "p", "source": source, "analysis": self.engine.scan("p", source)}

    def test_formats(self):
        for fmt in (".docx", ".paste", ".xlsx", ".txt"):
            preferred, filters = save_choices(fmt)
            for ext in (".docx", ".pdf", ".md", ".txt"):
                self.assertIn("*" + ext, filters)
            self.assertEqual(preferred, ".docx" if fmt == ".paste" else fmt)
        p = self.project()
        for ext in (".docx", ".pdf", ".md", ".txt"):
            out = self.root / ("masked" + ext)
            messages = []
            approved = []
            def approve(report):
                self.assertFalse(out.exists())
                approved.extend(report)
                self.assertIn(LOCAL_MASK, report)
                return True
            save_local_delivery(p, self.engine, out, self.root / "vault",
                                restored=False, warnings_out=messages, approve=approve)
            text = load_document(out)["text"]
            token = p["analysis"]["entities"][0]["token"]
            self.assertIn(token, text)
            self.assertNotIn("sample@example.test", text)
            self.assertEqual(" ".join(text.split()), "Почта: " + token)
            self.assertNotIn(WARNING_MARKER, text)
            self.assertEqual(messages, approved)
            self.assertIn(LOCAL_MASK, messages)
            if ext == ".pdf":
                self.assertNotIn("При конвертации", text)
                self.assertTrue(LAYOUT_WARNING in messages or
                                (CONVERT_WARNING in messages and FALLBACK_WARNING in messages))

    def test_docx_views(self):
        p = self.project()
        token = p["analysis"]["entities"][0]["token"]
        doc = Document()
        doc.add_paragraph("Сводка", style="Title")
        doc.add_heading("Реквизиты", 1)
        doc.add_table(rows=1,cols=1).cell(0,0).paragraphs[0].add_run(token).bold = True
        doc.add_paragraph("Проверить", style="List Bullet")
        answer = self.root / "reply.docx"
        doc.save(answer)
        p["answer"] = load_document(answer, answer=True)
        p["restoration"] = self.engine.restore("p", p["analysis"], p["answer"]["text"])
        view = AnswerRichView()
        self.assertTrue(view.show_answer(p["answer"]))
        self.assertIn("<table", view.toHtml())
        self.assertIn(token, view.toPlainText())
        html = restored_html(p, self.engine)
        self.assertIn("<h1>Сводка</h1>", html)
        self.assertIn("<table", html)
        self.assertIn("<ul>", html)
        self.assertIn("sample@example.test", html)
        self.assertNotIn(token, html)

    def test_word_clipboard_title_emphasis(self):
        mime = QMimeData()
        mime.setHtml('<p class="MsoTitle">Сводка</p><p><strong>Вывод.</strong>Далее.</p>'
                     '<p style="mso-list:l0 level1 lfo1"><span style="mso-list:Ignore">·</span>Проверить</p>')
        md, _ = from_mime(mime)
        view = AnswerRichView()
        view.setHtml(_render(md))
        self.assertIn("# Сводка", md)
        self.assertNotIn("**", view.toPlainText())
        self.assertIn("Вывод. Далее.", view.toPlainText())
        self.assertIn("<ul", view.toHtml())

    def test_restored_gui_rich_view(self):
        store = PortableStore(self.root / "store", "synthetic-password")
        window = MainWindow(store)
        try:
            window.create_project("Синтетика")
            raw = "Почта: sample@example.test"
            window._source_input({"format": ".paste", "path": "", "text": raw, "sha256": fingerprint(raw.encode())})
            token = store.current()["analysis"]["entities"][0]["token"]
            md = "# Сводка\n\n| A | B |\n| --- | --- |\n| Почта | " + token + " |\n"
            window._answer_input({"format": ".paste", "path": "", "text": md, "sha256": fingerprint(md.encode())})
            def inspect(dialog):
                view = dialog.findChild(QTextBrowser, "restored_preview_rich")
                self.assertIsNotNone(view)
                self.assertIn("<table", view.toHtml())
                self.assertIn("sample@example.test", view.toPlainText())
                return 0
            with patch.object(QDialog, "exec", inspect):
                window.preview_restored()
        finally:
            window.close()

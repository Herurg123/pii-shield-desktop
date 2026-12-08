"""Регрессии по ручной проверке GUI v0.11a4; только синтетика."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from docx import Document
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.opc.constants import RELATIONSHIP_TYPE as RT
from PySide6.QtCore import QMimeData, Qt
from PySide6.QtGui import QKeyEvent
from PySide6.QtWidgets import QApplication, QDialog, QTextBrowser

from pii_shield_windows.delivery import save_local_delivery, DOCX_FALLBACK, DOCX_TEXT_ONLY
from pii_shield_windows.engine import ScopedDocsMaskedProbe, EngineIssue, load_document, fingerprint
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.ui import MainWindow


class RichAndDocx(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.engine = ScopedDocsMaskedProbe()

    def tearDown(self):
        self.temp.cleanup()

    def project(self, source):
        return {"id": "p", "source": source, "analysis": self.engine.scan("p", source)}

    def test_native_docx_failure_returns_verified_text(self):
        src = self.root / "source.docx"
        doc = Document()
        doc.add_paragraph("Почта: sample@example.test")
        doc.save(src)
        p = self.project(load_document(src))
        original = src.read_bytes()
        out = self.root / "result.docx"
        messages = []
        with patch("pii_shield_windows.delivery.save_formatted_mask",
                   side_effect=EngineIssue("После записи потеряны текстовые единицы.")):
            save_local_delivery(p, self.engine, out, self.root / "vault", restored=False, warnings_out=messages)
        text = load_document(out)["text"]
        self.assertNotIn(DOCX_FALLBACK, text)
        self.assertIn(DOCX_FALLBACK, messages)
        self.assertIn(p["analysis"]["entities"][0]["token"], text)
        self.assertNotIn("sample@example.test", text)
        self.assertEqual(src.read_bytes(), original)

    def test_hyperlink_docx_preserves_format(self):
        src = self.root / "link.docx"
        doc = Document()
        paragraph = doc.add_paragraph()
        link = OxmlElement("w:hyperlink")
        link.set(qn("r:id"), paragraph.part.relate_to("https://example.test/SECRET", RT.HYPERLINK, is_external=True))
        run = OxmlElement("w:r")
        node = OxmlElement("w:t")
        node.text = "sample@example.test"
        properties = OxmlElement("w:rPr")
        properties.append(OxmlElement("w:b"))
        run.append(properties)
        run.append(node)
        link.append(run)
        paragraph._p.append(link)
        doc.save(src)
        p = self.project(load_document(src))
        self.assertIn("sample@example.test", p["source"]["text"])
        out = self.root / "link-result.docx"
        messages = []
        save_local_delivery(p, self.engine, out, self.root / "vault", restored=False, warnings_out=messages)
        text = load_document(out)["text"]
        self.assertNotIn(DOCX_FALLBACK, text)
        self.assertNotIn(DOCX_FALLBACK, messages)
        self.assertIn(p["analysis"]["entities"][0]["token"], text)
        self.assertNotIn("sample@example.test", text)
        result = Document(out)
        # С 0.18.040 активная ссылка удаляется, её видимый run
        # и жирность остаются. Предупреждение исходного аудита сохранено.
        self.assertFalse(result.paragraphs[0].hyperlinks)
        self.assertTrue(result.paragraphs[0].runs[0].bold)
        self.assertNotIn("Внешние гиперссылки удалены",text)
        self.assertTrue(any("Внешние гиперссылки удалены" in x for x in messages))
        self.assertNotIn("внешние ссылки", text)
        self.assertTrue(any("внешние ссылки" in x for x in messages))

    def test_text_only_docx_keeps_lines(self):
        src = self.root / "source.docx"
        doc = Document()
        doc.add_paragraph("sample@example.test")
        doc.add_paragraph("Строка 2")
        doc.save(src)
        p = self.project(load_document(src))
        out = self.root / "text.docx"
        messages = []
        save_local_delivery(p, self.engine, out, self.root / "vault",
                            restored=False, text_only_docx=True, warnings_out=messages)
        text = load_document(out)["text"]
        self.assertNotIn(DOCX_TEXT_ONLY, text)
        self.assertIn(DOCX_TEXT_ONLY, messages)
        self.assertIn("Строка 2", text)

    def test_rich_answer_and_separate_preview(self):
        store = PortableStore(self.root / "store", "synthetic-password")
        window = MainWindow(store)
        try:
            window.create_project("Синтетика")
            raw = "Почта: sample@example.test"
            window._source_input({"format": ".paste", "path": "", "text": raw,
                                  "sha256": fingerprint(raw.encode("utf-8"))})
            token = store.current()["analysis"]["entities"][0]["token"]
            mime = QMimeData()
            mime.setHtml("<h1>Отчёт</h1><p><strong>" + token +
                         "</strong></p><table><tr><th>Поле</th><th>Значение</th></tr>"
                         "<tr><td>Почта</td><td>" + token + "</td></tr></table>")
            QApplication.clipboard().setMimeData(mime)
            window.answer_rich.keyPressEvent(QKeyEvent(QKeyEvent.Type.KeyPress, Qt.Key.Key_V,
                                                       Qt.KeyboardModifier.ControlModifier))
            answer = store.current()["answer"]["text"]
            self.assertIn("**" + token + "**", answer)
            self.assertIs(window.answer_stack.currentWidget(), window.answer_rich)
            self.assertIn("<table", window.answer_rich.toHtml())
            self.assertNotIn("**", window.answer_rich.toPlainText())
            self.assertEqual(window.answer_rich.toPlainText().count(token), 2)
            self.assertEqual(store.current()["restoration"]["token_occurrences"], 2)

            def inspect(dialog):
                view = dialog.findChild(QTextBrowser, "answer_preview_rich")
                self.assertIsNotNone(view)
                self.assertIn("<table", view.toHtml())
                self.assertEqual(view.toPlainText().count(token), 2)
                self.assertFalse(view.openExternalLinks())
                return 0
            with patch.object(QDialog, "exec", inspect):
                window.preview_answer()
            window.answer_edit_button.setChecked(True)
            self.assertIs(window.answer_stack.currentWidget(), window.answer_editor)
            self.assertIn("**", window.answer_editor.toPlainText())
            window.answer_edit_button.setChecked(False)
            self.assertIs(window.answer_stack.currentWidget(), window.answer_rich)
        finally:
            window.close()

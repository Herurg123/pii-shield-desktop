"""Регрессии форматированного буфера, исключительно вымышленные значения."""
import os
import unittest
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import QMimeData
from PySide6.QtGui import QTextDocument
from PySide6.QtWidgets import QApplication
from pii_shield_windows.rich_clipboard import from_mime, formatted_answer, formatted_mask, mime_for
from pii_shield_windows.engine import EngineIssue, PublicDocsMaskedProbe, fingerprint


class ClipboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_html_headings_styles_lists_table_tokens(self):
        mime = QMimeData()
        mime.setHtml(
            "<html><head><style>body{color:red}</style></head><body>"
            "<h1>Отчёт</h1><p><strong>#EMAIL_1#</strong> "
            "<span style='font-style:italic'>Курсив</span></p>"
            "<ul><li>Первый</li><li>Второй</li></ul>"
            "<table><tr><th>Название</th><th>Значение</th></tr>"
            "<tr><td>Почта</td><td>#EMAIL_1#</td></tr></table></body></html>"
        )
        md, links = from_mime(mime)
        self.assertFalse(links)
        self.assertIn("# Отчёт", md)
        self.assertIn("**#EMAIL_1#**", md)
        self.assertRegex(md, r"\*Курсив\*|_Курсив_")
        self.assertIn("Первый", md)
        self.assertIn("Второй", md)
        self.assertIn("|", md)
        self.assertEqual(md.count("#EMAIL_1#"), 2)
        self.assertNotIn("color:red", md)

    def test_plain_markdown_unchanged(self):
        mime = QMimeData()
        md = "# Заголовок\n- **#EMAIL_1#**\n"
        mime.setText(md)
        self.assertEqual(from_mime(mime), (md, False))

    def test_links_drop_address_and_images_rejected(self):
        mime = QMimeData()
        mime.setHtml('<p><a href="https://example.test/SECRET">видимая ссылка</a></p>')
        md, links = from_mime(mime)
        self.assertTrue(links)
        self.assertIn("видимая ссылка", md)
        self.assertNotIn("SECRET", md)
        mime.setHtml('<p>Тест<img src="https://example.test/SECRET"></p>')
        with self.assertRaises(EngineIssue):
            from_mime(mime)

    def project(self):
        engine = PublicDocsMaskedProbe()
        raw = "# Отчёт\n\n- **tester@example.test**\n"
        source = {"format": ".paste", "text": raw, "path": "",
                  "sha256": fingerprint(raw.encode())}
        analysis = engine.scan("synthetic-v10", source)
        answer_text = "# Ответ\n\n- **#EMAIL_1#**\n\n| Поле | Значение |\n|---|---|\n| Почта | #EMAIL_1# |\n"
        answer = {"format": ".paste", "text": answer_text, "path": "",
                  "sha256": fingerprint(answer_text.encode())}
        return engine, {"id": "synthetic-v10", "source": source, "analysis": analysis,
                         "answer": answer, "restoration": engine.restore("synthetic-v10", analysis, answer_text)}

    def test_formatted_mask_and_restoration(self):
        engine, p = self.project()
        plain, html = formatted_mask(p, engine)
        self.assertIn("#EMAIL_1#", plain)
        self.assertNotIn("tester@example.test", plain + html)
        self.assertIn("#EMAIL_1#", html)
        plain, html = formatted_answer(p, engine)
        mime = mime_for(plain, html)
        self.assertTrue(mime.hasHtml())
        self.assertTrue(mime.hasText())
        self.assertIn("НЕПРОВЕРЕННЫЙ", mime.text())
        doc = QTextDocument()
        doc.setHtml(mime.html())
        self.assertEqual(doc.toPlainText().count("tester@example.test"), 2)
        self.assertIn("<table", mime.html())
        self.assertRegex(mime.html(), r"font-weight:[ ]*(700|bold)")
        self.assertNotIn("#EMAIL_1#", mime.html())

    def test_unknown_tag_disallows_formatted_copy(self):
        engine, p = self.project()
        text = p["answer"]["text"] + "#EMAIL_999#"
        p["answer"].update(text=text, sha256=fingerprint(text.encode()))
        p["restoration"] = engine.restore(p["id"], p["analysis"], text)
        with self.assertRaises(EngineIssue):
            formatted_answer(p, engine)


if __name__ == "__main__":
    unittest.main()

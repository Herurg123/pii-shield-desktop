"""Синтетический PDF: таблица, заголовок, подстановка, проверенный fallback."""
import tempfile
import unittest
from pathlib import Path
import fitz
from bs4 import BeautifulSoup
from docx import Document
from PySide6.QtWidgets import QApplication
from pii_shield_windows.engine import ScopedDocsMaskedProbe, EngineIssue, load_document
from pii_shield_windows.pdf_layout import checked_pdf_html, PDF_LAYOUT_WARNING
from pii_shield_windows.clipboard_views import masked_clipboard, restored_clipboard, COPY_FALLBACK
from pii_shield_windows.delivery import prepare_masked, save_local_delivery
from pii_shield_windows.format_views import restored_html, conversion_markdown

EMAIL = "sample@example.test"


def make_pdf(path, value, *, column_order=False):
    with fitz.open() as doc:
        page = doc.new_page()
        page.insert_text((50,45), "Synthetic report", fontsize=20, fontname="hebo", color=(.1,.2,.4))
        rows = [["Field","Value"],["Email",value],["Repeat",value]]
        for i in range(3):
            for j in range(2):
                x,y = 50+j*240,80+i*30
                page.draw_rect((x,y,x+240,y+30))
        indices = [(i,j) for i in range(3) for j in range(2)]
        if column_order:
            indices = [(i,j) for j in range(2) for i in range(3)]
        for i,j in indices:
            x,y = 50+j*240,80+i*30
            page.insert_text((x+5,y+18), rows[i][j], fontsize=10,
                             fontname="hebo" if i==0 else "helv")
        doc.save(path)


class PdfLayout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.engine = ScopedDocsMaskedProbe()
        self.src = self.root / "source.pdf"
        make_pdf(self.src, EMAIL)
        source = load_document(self.src)
        a = self.engine.scan("p", source)
        self.p = {"id":"p","source":source,"analysis":a}
        self.token = a["entities"][0]["token"]

    def tearDown(self):
        self.temp.cleanup()

    def reply(self, *, column_order=False):
        path = self.root / "answer.pdf"
        make_pdf(path, self.token, column_order=column_order)
        a = load_document(path, answer=True)
        self.p.update(answer=a, restoration=self.engine.restore("p",self.p["analysis"],a["text"]))

    def assert_table(self, html, value):
        soup = BeautifulSoup(html, "html.parser")
        self.assertEqual(len(soup.find_all("table")),1)
        self.assertEqual([[c.get_text() for c in r.find_all(["td","th"])] for r in soup.find_all("tr")],
                         [["Field","Value"],["Email",value],["Repeat",value]])
        self.assertEqual(soup.h1.get_text(),"Synthetic report")

    def test_masked_clipboard_and_word(self):
        d = prepare_masked(self.p,self.engine)
        self.assertFalse(d.external_allowed)
        html = checked_pdf_html(self.p,self.engine,restored=False)
        self.assert_table(html,self.token)
        self.assertNotIn(EMAIL,html)
        messages = []
        plain, rich = masked_clipboard(self.p,self.engine,d,local=True,warnings_out=messages)
        self.assert_table(rich,self.token)
        self.assertNotIn(EMAIL,plain)
        self.assertNotIn(PDF_LAYOUT_WARNING,plain)
        self.assertIn(PDF_LAYOUT_WARNING,messages)
        out = self.root / "masked.docx"
        messages = []
        save_local_delivery(self.p,self.engine,out,self.root/"vault",restored=False,warnings_out=messages)
        self.assertIn(PDF_LAYOUT_WARNING,messages)
        doc = Document(out)
        self.assertEqual(len(doc.tables),1)
        self.assertEqual(doc.tables[0].cell(1,1).text,self.token)
        self.assertEqual(doc.tables[0].cell(2,1).text,self.token)
        self.assertNotIn(EMAIL,"\n".join(p.text for p in doc.paragraphs))
        self.assertTrue(any(p.style.name == "Heading 1" for p in doc.paragraphs))

    def test_restored_clipboard_preview_and_word_without_original(self):
        self.reply()
        self.src.unlink()
        self.assert_table(restored_html(self.p,self.engine),EMAIL)
        messages = []
        plain,html = restored_clipboard(self.p,self.engine,warnings_out=messages)
        self.assert_table(html,EMAIL)
        self.assertNotIn(self.token,plain)
        self.assertNotIn(PDF_LAYOUT_WARNING,plain)
        self.assertIn(PDF_LAYOUT_WARNING,messages)
        out = self.root / "restored.docx"
        messages = []
        save_local_delivery(self.p,self.engine,out,self.root/"vault",restored=True,warnings_out=messages)
        doc = Document(out)
        self.assertIn(PDF_LAYOUT_WARNING,messages)
        self.assertNotIn(PDF_LAYOUT_WARNING,"\n".join(p.text for p in doc.paragraphs))
        self.assertEqual(len(doc.tables),1)
        self.assertEqual(doc.tables[0].cell(1,1).text,EMAIL)
        self.assertEqual(doc.tables[0].cell(2,1).text,EMAIL)
        heading = next(p for p in doc.paragraphs if p.style.name == "Heading 1")
        self.assertEqual(heading.text,"Synthetic report")
        self.assertTrue(any(r.bold for r in heading.runs))
        self.assertTrue(any(r.font.size and r.font.size.pt == 20 for r in heading.runs))
        self.assertTrue(any(str(r.font.color.rgb) == "193366" or str(r.font.color.rgb) == "1A3366"
                            for r in heading.runs))

    def test_rectangular_markdown_retains_table(self):
        self.reply()
        md, structured = conversion_markdown(self.p,self.engine,restored=True)
        self.assertTrue(structured)
        self.assertIn("|",md)
        self.assertEqual(md.count(EMAIL),2)

    def test_ambiguous_reading_order_falls_back(self):
        self.reply(column_order=True)
        with self.assertRaises(EngineIssue):
            checked_pdf_html(self.p,self.engine,restored=True)
        messages = []
        plain,html = restored_clipboard(self.p,self.engine,warnings_out=messages)
        self.assertNotIn(COPY_FALLBACK,plain)
        self.assertIn(COPY_FALLBACK,messages)
        self.assertNotIn("<table",html)
        self.assertEqual(plain.count(EMAIL),2)

    def test_modified_answer_is_blocked(self):
        self.reply()
        Path(self.p["answer"]["path"]).write_bytes(b"synthetic replacement")
        with self.assertRaises(EngineIssue):
            checked_pdf_html(self.p,self.engine,restored=True)

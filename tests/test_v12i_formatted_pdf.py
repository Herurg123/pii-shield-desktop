"""Форматированный PDF, синтетические данные."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import fitz
from docx import Document
from PySide6.QtWidgets import QApplication
from pii_shield_windows.engine import ScopedDocsMaskedProbe, EngineIssue, load_document, fingerprint
from pii_shield_windows.delivery import save_local_delivery
from pii_shield_windows.pdf_formatted import write_formatted_html, LAYOUT_WARNING, FALLBACK_WARNING

class FormattedPDF(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.engine = ScopedDocsMaskedProbe()

    def tearDown(self):
        self.temp.cleanup()

    def check_layout(self, path, value, *, restored=False):
        with fitz.open(path) as doc:
            page = doc[0]
            text = page.get_text()
            self.assertIn(value, text)
            self.assertIn("10 000 ₽", text)
            self.assertGreater(len(page.get_drawings()), 0)
            sizes = {round(s["size"]) for b in page.get_text("dict")["blocks"] if b["type"] == 0
                     for line in b["lines"] for s in line["spans"]}
            self.assertGreater(len(sizes), 1)
            self.assertFalse(page.get_image_info())
            self.assertFalse(page.get_links())
            full = "\n".join(p.get_text() for p in doc)
            self.assertNotIn("сохранено базовое оформление", full)
            self.assertNotIn("НЕПРОВЕРЕННЫЙ РЕЗУЛЬТАТ", full)

    def test_masked_docx_and_restored_markdown(self):
        src = self.root / "source.docx"
        doc = Document()
        doc.add_heading("Сводка", 1)
        table = doc.add_table(rows=2, cols=2)
        table.cell(0,0).text = "Поле"
        table.cell(0,1).text = "Значение"
        table.cell(1,0).text = "Почта"
        table.cell(1,1).paragraphs[0].add_run("sample@example.test").bold = True
        doc.add_paragraph("Сумма: 10 000 ₽")
        doc.save(src)
        source = load_document(src)
        p = {"id":"p","source":source,"analysis":self.engine.scan("p",source)}
        token = p["analysis"]["entities"][0]["token"]
        out = self.root / "masked.pdf"
        messages = []
        save_local_delivery(p,self.engine,out,self.root/"vault",restored=False,warnings_out=messages)
        self.assertTrue(any("сохранено базовое оформление" in x for x in messages))
        self.assertNotIn(FALLBACK_WARNING,messages)
        self.check_layout(out,token)
        self.assertNotIn("sample@example.test",load_document(out)["text"])
        text = "# Сводка\n\n| Поле | Значение |\n| --- | --- |\n| Почта | " + token + " |\n\n**Сумма:** 10 000 ₽\n\n- Проверить"
        p["answer"] = {"format":".paste","path":"","text":text,"sha256":fingerprint(text.encode())}
        p["restoration"] = self.engine.restore("p",p["analysis"],text)
        out = self.root / "restored.pdf"
        messages = []
        save_local_delivery(p,self.engine,out,self.root/"vault",restored=True,warnings_out=messages)
        self.check_layout(out,"sample@example.test",restored=True)
        self.assertTrue(any("сохранено базовое оформление" in x for x in messages))
        self.assertNotIn(FALLBACK_WARNING,messages)
        result = load_document(out)["text"]
        self.assertNotIn(token,result)
        self.assertNotIn("| --- |",result)

    def test_unicode_and_rejected_resources(self):
        token = "#PERSON_1#~p" + "0"*24
        out = self.root / "unicode.pdf"
        html = "<h1>Сводка</h1><p>10\u00a0000 ₽; № 1 — пример.</p><table><tr><td>" + token + "</td></tr></table>"
        write_formatted_html(html,out,expected_tokens=token)
        self.assertIn(token,load_document(out)["text"])
        bad = self.root / "bad.pdf"
        with self.assertRaises(EngineIssue):
            write_formatted_html('<p>Текст</p><img src="file:///not-allowed">',bad)
        self.assertFalse(bad.exists())

    def test_mismatch_and_fallback(self):
        out = self.root/"bad.pdf"
        with self.assertRaises(EngineIssue):
            write_formatted_html("<p>Текст</p>",out,expected_visible="Другой текст")
        self.assertFalse(out.exists())
        text = "# Сводка\n\nПочта: sample@example.test"
        src = {"format":".paste","path":"","text":text,"sha256":fingerprint(text.encode())}
        p = {"id":"p","source":src,"analysis":self.engine.scan("p",src)}
        messages = []
        with patch("pii_shield_windows.pdf_formatted.save_formatted_pdf",side_effect=EngineIssue("Тест")):
            save_local_delivery(p,self.engine,out,self.root/"vault",restored=False,warnings_out=messages)
        self.assertNotIn("Не удалось подтвердить форматированный PDF",load_document(out)["text"])
        self.assertIn(FALLBACK_WARNING,messages)

    def test_scoped_tokens_with_ff_keep_pdf_text_and_table(self):
        for scope in ("f"*24,"bcffbda407286ce5dca4ede8","ff"+"0123456789abcdef"+"abcdef"):
            with self.subTest(scope=scope):
                token="#EMAIL_1#~p"+scope
                out=self.root/(scope+".pdf")
                html=("<h1>Сводка</h1><table><tr><td>Поле</td><td>Значение</td></tr>"
                      "<tr><td>Почта</td><td><strong>"+token+"</strong></td></tr></table>"
                      "<p>Сумма: 10 000 ₽</p>")
                write_formatted_html(html,out,expected_tokens=token)
                with fitz.open(out) as doc:
                    self.assertIn(token,doc[0].get_text())
                    self.assertTrue(doc[0].get_drawings())
                self.assertIn(token,load_document(out)["text"])


    def test_docx_grid_retry_preserves_table_and_exact_text(self):
        token = "#EMAIL_1#~p" + "0"*24
        html = ("<h1>Сводка</h1><table><tr><td>Поле</td><td>Значение</td></tr>"
                "<tr><td>Почта</td><td>"+token+"</td></tr></table><p>Конец</p>")
        out = self.root / "grid-retry.pdf"
        with patch("pii_shield_windows.pdf_formatted._render_story",side_effect=EngineIssue("Тест")):
            write_formatted_html(html,out,expected_tokens=token,retry_grid=True)
        with fitz.open(out) as doc:
            self.assertIn(token,doc[0].get_text())
            self.assertTrue(doc[0].get_drawings())


    def test_adjacent_long_tokens_remain_contiguous_in_pdf_table(self):
        # Два исторических псевдонима без промежутка в одной ячейке.
        token = "#CUSTOM_" + "9"*39 + "#~p" + "1"*24 + "#ADDRESS_2#~p" + "1"*24
        html = ("<h1>Сводка</h1><table><tr><td>Поле</td><td>Значение</td></tr>"
                "<tr><td>Адрес</td><td>"+token+"</td></tr>"
                "<tr><td>Следующее поле</td><td>Обычный текст</td></tr></table>")
        out = self.root / "adjacent.pdf"
        with patch("pii_shield_windows.pdf_formatted._render_story",side_effect=EngineIssue("Тест")):
            write_formatted_html(html,out,expected_tokens=token,retry_grid=True)
        with fitz.open(out) as doc:
            text="\n".join(p.get_text() for p in doc)
            self.assertIn(token,text)
            self.assertIn("Обычный текст",text)
            self.assertTrue(doc[0].get_drawings())


    def test_docx_horizontal_merge_preserved_in_checked_pdf_grid(self):
        from bs4 import BeautifulSoup
        from pii_shield_windows.docx_preview import masked_docx_html
        from pii_shield_windows.manual_review import effective_analysis
        src=self.root/"merged.docx"
        doc=Document()
        table=doc.add_table(rows=3,cols=2)
        table.cell(0,0).merge(table.cell(0,1)).text="Общее поле"
        table.cell(1,0).text="Почта"
        table.cell(1,1).text="sample@example.test"
        table.cell(2,0).text="Примечание"
        table.cell(2,1).text="Синтетический текст"
        doc.save(src)
        source=load_document(src)
        p={"id":"p","source":source,"analysis":self.engine.scan("p",source)}
        before=src.read_bytes()
        effective,_=effective_analysis(p)
        html=masked_docx_html(source,p,effective)
        merged=BeautifulSoup(html,"html.parser").find("td",colspan="2")
        self.assertIsNotNone(merged)
        self.assertEqual(merged.get_text(),"Общее поле")
        out=self.root/"merged.pdf"
        messages = []
        save_local_delivery(p,self.engine,out,self.root/"vault",restored=False,warnings_out=messages)
        self.assertNotIn(FALLBACK_WARNING,messages)
        text=load_document(out)["text"]
        self.assertNotIn(FALLBACK_WARNING," ".join(text.split()))
        self.assertNotIn("sample@example.test",text)
        self.assertEqual(text.count("Общее поле"),1)
        self.assertIn("Синтетический текст",text)
        with fitz.open(out) as rendered:
            self.assertTrue(rendered[0].get_drawings())
        self.assertEqual(src.read_bytes(),before)

    def test_pdf_fallback_report_contains_safe_diagnostic_not_exception(self):
        from pii_shield_windows.pdf_formatted import PdfFormatIssue
        text="# Синтетическая сводка"
        src={"format":".paste","path":"","text":text,"sha256":fingerprint(text.encode())}
        p={"id":"p","source":src,"analysis":self.engine.scan("p",src)}
        out=self.root/"diagnostic.pdf"
        messages = []
        with patch("pii_shield_windows.pdf_formatted.save_formatted_pdf",
                   side_effect=PdfFormatIssue("PDF-GRID","SYNTHETIC_PRIVATE_DETAIL")):
            save_local_delivery(p,self.engine,out,self.root/"vault",restored=False,warnings_out=messages)
        saved=" ".join(load_document(out)["text"].split())
        self.assertNotIn(FALLBACK_WARNING,saved)
        self.assertNotIn("PDF-GRID",saved)
        self.assertIn(FALLBACK_WARNING,messages)
        self.assertTrue(any("PDF-GRID" in x for x in messages))
        self.assertNotIn("SYNTHETIC_PRIVATE_DETAIL"," ".join(messages))
        self.assertNotIn("SYNTHETIC_PRIVATE_DETAIL",saved)

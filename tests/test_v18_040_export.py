"""Синтетические регрессии выдачи DOCX и Markdown, без пользовательских данных."""
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile
from docx import Document
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.opc.constants import RELATIONSHIP_TYPE as RT
from PySide6.QtWidgets import QApplication
from pii_shield_windows.engine import ScopedDocsMaskedProbe, load_document
from pii_shield_windows.delivery import save_local_delivery
from pii_shield_windows.format_views import MD_LAYOUT_WARNING, CONVERT_WARNING

class ExportRegression(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.engine=ScopedDocsMaskedProbe()

    def tearDown(self):
        self.temp.cleanup()

    def project(self,path):
        source=load_document(path)
        return {"id":"p","source":source,"analysis":self.engine.scan("p",source)}

    def test_merged_title_and_multiline_table(self):
        path=self.root/"source.docx"
        doc=Document()
        doc.add_heading("Сводка",1)
        table=doc.add_table(rows=3,cols=2)
        table.cell(0,0).merge(table.cell(0,1)).text="Последние изменения"
        table.cell(1,0).text="Почта"
        table.cell(1,1).paragraphs[0].add_run("sample@example.test")
        table.cell(1,1).add_paragraph("Сведения получены")
        table.cell(2,0).text="Сумма"
        table.cell(2,1).text="10 000 ₽"
        doc.save(path)
        p=self.project(path)
        token=p["analysis"]["entities"][0]["token"]
        out=self.root/"masked.md"
        messages = []
        save_local_delivery(p,self.engine,out,self.root/"vault",restored=False,warnings_out=messages)
        text=out.read_text(encoding="utf-8")
        self.assertIn("# Сводка",text)
        self.assertIn("| Последние изменения",text.replace("**",""))
        self.assertIn(token,text)
        self.assertIn("Сведения получены",text)
        self.assertIn("10 000 ₽",text)
        self.assertNotIn(MD_LAYOUT_WARNING,text)
        self.assertIn(MD_LAYOUT_WARNING,messages)
        self.assertNotIn(CONVERT_WARNING,text)
        self.assertNotIn(CONVERT_WARNING,messages)
        self.assertNotIn("sample@example.test",text)

    def test_explicit_full_width_middle_row_markdown(self):
        from pii_shield_windows.format_views import _markdown_table_html
        from pii_shield_windows.engine import EngineIssue
        from bs4 import BeautifulSoup
        html = ('<table><tr><td>Поле</td><td>Значение</td></tr>'
                '<tr><td colspan="2">Общая строка</td></tr>'
                '<tr><td>Почта</td><td>Синтетика</td></tr></table>')
        normalized = BeautifulSoup(_markdown_table_html(html),"html.parser")
        cells = normalized.find_all("tr")[1].find_all("td",recursive=False)
        self.assertEqual([x.get_text(strip=True) for x in cells],["Общая строка",""])
        self.assertFalse(normalized.find(attrs={"colspan":True}))
        with self.assertRaises(EngineIssue):
            _markdown_table_html(html.replace('colspan="2"','colspan="3"'))

    def test_external_hyperlink_removed_from_masked_docx(self):
        path=self.root/"source.docx"
        doc=Document()
        doc.add_heading("Сводка",1)
        para=doc.add_paragraph("Контакт: ")
        url="https://example.test/?text=synthetic-secret"
        rid=para.part.relate_to(url,RT.HYPERLINK,is_external=True)
        link=OxmlElement("w:hyperlink")
        link.set(qn("r:id"),rid)
        run=OxmlElement("w:r")
        text=OxmlElement("w:t")
        text.text="sample@example.test"
        run.append(text)
        link.append(run)
        para._p.append(link)
        table=doc.add_table(rows=1,cols=2)
        table.cell(0,0).text="Поле"
        table.cell(0,1).text="Значение"
        doc.save(path)
        original=path.read_bytes()
        p=self.project(path)
        token=p["analysis"]["entities"][0]["token"]
        out=self.root/"masked.docx"
        messages = []
        save_local_delivery(p,self.engine,out,self.root/"vault",restored=False,warnings_out=messages)
        self.assertEqual(path.read_bytes(),original)
        result=Document(out)
        self.assertEqual(len(result.tables),1)
        visible=load_document(out,answer=True)["text"]
        self.assertIn(token,visible)
        self.assertNotIn("sample@example.test",visible)
        self.assertNotIn("Внешние гиперссылки удалены",visible)
        self.assertTrue(any("Внешние гиперссылки удалены" in x for x in messages))
        with ZipFile(out) as package:
            for name in package.namelist():
                if name.endswith((".xml",".rels")):
                    self.assertNotIn(b"synthetic-secret",package.read(name))

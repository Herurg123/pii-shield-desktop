"""19.11c: фактические ячейки, символьная граница, точная обратимость."""
import tempfile
import unittest
from pathlib import Path
import fitz
from bs4 import BeautifulSoup
from docx import Document
from PySide6.QtWidgets import QApplication
from pii_shield_windows.engine import ScopedDocsMaskedProbe, EngineIssue, load_document
from pii_shield_windows.pdf_layout import checked_pdf_html, extract_layout
from pii_shield_windows.pdf_text import read_pdf_units
from pii_shield_windows.delivery import prepare_masked, save_local_delivery
from pii_shield_windows.clipboard_views import restored_clipboard
from pii_shield_windows.manual_review import effective_analysis,set_decision

EMAIL="sample@example.test"


def fixture(path,value,*,merged=True):
    with fitz.open() as doc:
        page=doc.new_page()
        page.insert_text((50,40),"Synthetic table",fontsize=20,fontname="hebo")
        rows=[(60,90,160,"First",value),(90,120,190,"Repeat",value),
              (120,150,None,"Full width",None),(150,180,160,"Last",value)]
        for top,bottom,split,left,right in rows:
            if split is None:
                page.draw_rect((50,top,545,bottom))
                page.insert_text((55,top+18),left,fontsize=10)
            else:
                page.draw_rect((50,top,split,bottom))
                page.draw_rect((split,top,545,bottom))
                page.insert_text((55,top+18),left,fontsize=10)
                page.insert_text((split+5,top+18),right,fontsize=10)
        page=doc.new_page()
        page.draw_rect((50,60,160,90))
        page.draw_rect((160,60,545,90))
        page.insert_text((55,78),"Tail",fontsize=10)
        page.insert_text((165,78),value,fontsize=10)
        doc.save(path)


class ComplexCells(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=QApplication.instance() or QApplication([])

    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.engine=ScopedDocsMaskedProbe()
        self.src=self.root/"source.pdf"
        fixture(self.src,EMAIL)
        source=load_document(self.src)
        self.p={"id":"p","source":source,"analysis":self.engine.scan("p",source)}
        self.token=self.p["analysis"]["entities"][0]["token"]

    def tearDown(self):
        self.tmp.cleanup()

    def assert_shape(self,html,value):
        soup=BeautifulSoup(html,"html.parser")
        tables=soup.find_all("table")
        self.assertEqual(len(tables),2)
        rows=[[[c.get_text() for c in row.find_all(["td","th"],recursive=False)]
               for row in table.find_all("tr")] for table in tables]
        self.assertEqual(rows,[[["First",value],["Repeat",value],["Full width"],["Last",value]],
                               [["Tail",value]]])
        self.assertEqual(tables[0].find_all("tr")[2].find(["td","th"])["colspan"],"2")

    def test_masked_word_real_merged_cells(self):
        html=checked_pdf_html(self.p,self.engine,restored=False)
        self.assert_shape(html,self.token)
        self.assertNotIn(EMAIL,html)
        out=self.root/"masked.docx"
        save_local_delivery(self.p,self.engine,out,self.root/"vault",restored=False)
        doc=Document(out)
        self.assertEqual(len(doc.tables),2)
        self.assertEqual(len(doc.tables[0].rows[2]._tr.tc_lst),1)
        self.assertEqual(doc.tables[0].cell(2,0).grid_span,2)
        self.assertEqual(doc.tables[0].cell(2,0).text,"Full width")
        self.assertEqual(doc.tables[0].cell(1,1).text,self.token)
        self.assertEqual(doc.tables[1].cell(0,1).text,self.token)

    def test_restore_merged_html_without_original(self):
        reply=self.root/"answer.pdf"
        fixture(reply,self.token)
        answer=load_document(reply,answer=True)
        self.p.update(answer=answer,restoration=self.engine.restore("p",self.p["analysis"],answer["text"]))
        self.src.unlink()
        plain,html=restored_clipboard(self.p,self.engine)
        self.assert_shape(html,EMAIL)
        self.assertEqual(plain.count(EMAIL),4)

    def test_combined_raw_line_split_at_space(self):
        path=self.root/"joined.pdf"
        with fitz.open() as doc:
            p=doc.new_page()
            for r in ((50,50,100,80),(100,50,545,80)):
                p.draw_rect(r)
            # Same text object: a single raw line crosses the column boundary.
            p.insert_text((55,68),"Label"+" "*18+EMAIL,fontsize=10,fontname="cour")
            doc.save(path)
        data=path.read_bytes()
        units=read_pdf_units(data)
        self.assertEqual(len(units[0].splitlines()),1)
        pages=extract_layout(data,units)
        self.assertEqual(len(pages[0].lines),2)
        self.assertEqual([x.text for x in pages[0].lines],["Label",EMAIL])
        source=load_document(path)
        p={"id":"p2","source":source,"analysis":self.engine.scan("p2",source)}
        token=p["analysis"]["entities"][0]["token"]
        html=checked_pdf_html(p,self.engine,restored=False)
        self.assertEqual([c.get_text() for c in BeautifulSoup(html,"html.parser").find_all("td")],["Label",token])

    def test_cross_cell_manual_replacement_rejected(self):
        path=self.root/"joined.pdf"
        with fitz.open() as doc:
            p=doc.new_page()
            for r in ((50,50,100,80),(100,50,545,80)):
                p.draw_rect(r)
            p.insert_text((55,68),"Alpha"+" "*18+"Beta",fontsize=10,fontname="cour")
            doc.save(path)
        source=load_document(path)
        p={"id":"p2","source":source,"analysis":self.engine.scan("p2",source)}
        import copy
        from unittest.mock import patch
        issue={"kind":"manual:selection","value":source["text"].strip()}
        before=copy.deepcopy(p)
        with self.assertRaisesRegex(EngineIssue,"границу ячейки"):
            set_decision(p,issue,"mask")
        self.assertEqual(p,before)
        # Архив старой версии: прежние теги остаются читаемыми,
        # но ошибочная структура по-прежнему не экспортируется.
        with patch("pii_shield_windows.pdf_layout.validate_pdf_selection"):
            legacy=set_decision(p,issue,"mask")
        with self.assertRaises(EngineIssue):
            checked_pdf_html(legacy,self.engine,restored=False)

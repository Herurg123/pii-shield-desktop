"""Синтетика: точный многострочный выбор и запрет соседней ячейки."""
import copy
import tempfile
import unittest
from pathlib import Path
import fitz
from bs4 import BeautifulSoup
from PySide6.QtWidgets import QApplication
from pii_shield_windows.engine import ScopedDocsMaskedProbe,EngineIssue,load_document
from pii_shield_windows.manual_review import set_decision,effective_analysis
from pii_shield_windows.pdf_layout import checked_pdf_html
from pii_shield_windows.delivery import save_local_delivery
from pii_shield import Vault,unmask_text


class PdfSelection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=QApplication.instance() or QApplication([])

    def test_selection_inside_cell_and_reject_neighbor(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            path=root/"source.pdf"
            with fitz.open() as doc:
                page=doc.new_page()
                for rect in ((40,50,160,100),(160,50,555,100),(40,100,160,140),(160,100,555,140)):
                    page.draw_rect(rect)
                for xy,value in [((45,68),"Label"),((165,68),"Alpha note"),
                                 ((165,88),"Beta note"),((45,118),"Next field"),
                                 ((165,118),"sample@example.test")]:
                    page.insert_text(xy,value,fontsize=10)
                doc.save(path)
            engine=ScopedDocsMaskedProbe()
            src=load_document(path)
            p={"id":"p","source":src,"analysis":engine.scan("p",src)}
            value="Alpha note\nBeta note"
            self.assertIn(value+"\nNext field",src["text"])
            before=copy.deepcopy(p)
            with self.assertRaisesRegex(EngineIssue,"границу ячейки"):
                set_decision(p,{"kind":"manual:pdf-cell","value":value+"\nNext field"},"mask")
            self.assertEqual(p,before)
            updated=set_decision(p,{"kind":"manual:pdf-cell","value":value},"mask")
            analysis,_=effective_analysis(updated)
            token=next(e["token"] for e in analysis["entities"] if e.get("manual"))
            html=checked_pdf_html(updated,engine,restored=False)
            cells=[x.get_text() for x in BeautifulSoup(html,"html.parser").find_all("td")]
            self.assertEqual(cells[:3],["Label",token,"Next field"])
            self.assertNotIn("Alpha note",html)
            out=root/"result.docx"
            save_local_delivery(updated,engine,out,root/"vault",restored=False)
            from docx import Document
            self.assertEqual(Document(out).tables[0].cell(0,1).text,token)
            path.unlink()
            self.assertEqual(effective_analysis(updated)[0],analysis)
            self.assertEqual(engine.restore("p",analysis,token)["restored"],value)

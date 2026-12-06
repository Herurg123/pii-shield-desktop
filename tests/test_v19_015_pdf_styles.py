"""19.11d: сохранность соседних стилей и буквальных маркеров."""
import tempfile
import unittest
from pathlib import Path
import fitz
from bs4 import BeautifulSoup
from docx import Document
from PySide6.QtWidgets import QApplication
from pii_shield_windows.engine import ScopedDocsMaskedProbe,load_document
from pii_shield_windows.pdf_layout import checked_pdf_html,Line,_project_styles
from pii_shield_windows.delivery import save_local_delivery
from pii_shield_windows.manual_review import effective_analysis,set_decision

EMAIL="sample@example.test"


def fixture(path,value):
    with fitz.open() as doc:
        page=doc.new_page()
        page.insert_text((50,40),"Synthetic report",fontsize=20,fontname="hebo")
        x=50
        for text,font,color in (("Bold: ","hebo",(.1,.2,.4)),(value,"helv",(0,0,0)),
                                (" italic","heit",(.3,.1,.1))):
            page.insert_text((x,80),text,fontsize=10,fontname=font,color=color)
            x+=fitz.get_text_length(text,fontname=font,fontsize=10)
        page.insert_text((50,105),"1. Check result",fontsize=10)
        page.insert_text((50,125),"2. Save result",fontsize=10)
        doc.save(path)


class PdfStyles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=QApplication.instance() or QApplication([])

    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.engine=ScopedDocsMaskedProbe()
        self.src=self.root/"source.pdf"
        fixture(self.src,EMAIL)
        s=load_document(self.src)
        self.p={"id":"p","source":s,"analysis":self.engine.scan("p",s)}
        self.token=self.p["analysis"]["entities"][0]["token"]

    def tearDown(self):
        self.tmp.cleanup()

    def check_html(self,html,value):
        soup=BeautifulSoup(html,"html.parser")
        para=next(p for p in soup.find_all("p") if "Bold:" in p.get_text())
        self.assertIn(value,para.get_text())
        self.assertEqual("".join(x.get_text() for x in para.find_all("strong")),"Bold: ")
        self.assertEqual("".join(x.get_text() for x in para.find_all("em"))," italic")
        value_span=next(s for s in para.find_all("span") if value in s.get_text())
        self.assertFalse(value_span.find(["strong","em"]))
        for text in ("1. Check result","2. Save result"):
            p=next(p for p in soup.find_all("p") if p.get_text()==text)
            self.assertEqual(p["style"],"margin-left:14pt;text-indent:-10pt")

    def test_mask_and_restore_mixed_style_word(self):
        self.check_html(checked_pdf_html(self.p,self.engine,restored=False),self.token)
        reply=self.root/"answer.pdf"
        fixture(reply,self.token)
        a=load_document(reply,answer=True)
        self.p.update(answer=a,restoration=self.engine.restore("p",self.p["analysis"],a["text"]))
        self.src.unlink()
        self.check_html(checked_pdf_html(self.p,self.engine,restored=True),EMAIL)
        out=self.root/"result.docx"
        save_local_delivery(self.p,self.engine,out,self.root/"vault",restored=True)
        doc=Document(out)
        para=next(p for p in doc.paragraphs if "Bold:" in p.text)
        self.assertEqual("".join(r.text for r in para.runs if r.bold),"Bold: ")
        self.assertEqual("".join(r.text for r in para.runs if r.italic)," italic")
        self.assertEqual("".join(r.text for r in para.runs if not r.bold and not r.italic),EMAIL)
        numbered=next(p for p in doc.paragraphs if p.text=="1. Check result")
        self.assertEqual(numbered.paragraph_format.left_indent.pt,14)
        self.assertEqual(numbered.paragraph_format.first_line_indent.pt,-10)

    def test_cross_style_replacement_is_atomic(self):
        # Independent exact style oracle: replaced 2..6 spans two runs.
        bold=(10,16,0)
        italic=(10,2,0)
        plain=(10,0,0)
        line=Line("ABcdefGH",(0,0,100,10),10,False,False,0,0,8,
                  ((0,3,bold),(3,6,italic),(6,8,plain)))
        runs=_project_styles(line,"AB#CUSTOM_123#GH",[(2,6,2,14)])
        self.assertEqual(runs,(("AB#CUSTOM_123#",bold),("GH",plain)))

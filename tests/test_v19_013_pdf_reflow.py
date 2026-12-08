"""19.11b: синтетическая проверка формы PDF и длинных тегов."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import fitz
from PySide6.QtWidgets import QApplication
from docx import Document
from bs4 import BeautifulSoup
from pii_shield_windows.clipboard_views import masked_clipboard
from pii_shield_windows.delivery import prepare_masked
from pii_shield_windows.engine import ScopedDocsMaskedProbe, EngineIssue, load_document
from pii_shield_windows.manual_review import effective_analysis, set_decision
from pii_shield_windows.delivery import save_local_delivery
from pii_shield_windows.pdf_layout import PDF_LAYOUT_WARNING
from pii_shield_windows.pdf_formatted import FALLBACK_WARNING


def make_pdf(path, rows):
    with fitz.open() as doc:
        page = doc.new_page()
        page.insert_text((50,45),"Synthetic report",fontsize=20,fontname="hebo",color=(.1,.2,.4))
        for i,row in enumerate(rows):
            y=80+i*30
            for j,value in enumerate(row):
                x,right = (50,170) if j==0 else (170,545)
                page.draw_rect((x,y,right,y+30),fill=(.1,.2,.4) if i==0 else None)
                page.insert_text((x+5,y+18),value,fontsize=10,fontname="hebo" if i==0 else "helv",
                                 color=(1,1,1) if i==0 else (0,0,0))
        doc.set_metadata({"title":"Synthetic metadata not for export"})
        doc.embfile_add("synthetic-attachment.txt",b"synthetic hidden attachment")
        doc.save(path)


class PdfReflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=QApplication.instance() or QApplication([])

    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.engine=ScopedDocsMaskedProbe()
        self.src=self.root/"source.pdf"
        self.rows=[["Field","Value"]]+[[f"Item {i}","sample@example.test" if i%2 else "synthetic note"]
                                     for i in range(1,14)]
        make_pdf(self.src,self.rows)
        source=load_document(self.src)
        self.p={"id":"p","source":source,"analysis":self.engine.scan("p",source)}
        self.token=self.p["analysis"]["entities"][0]["token"]

    def tearDown(self):
        self.tmp.cleanup()

    def assert_layout(self,path,expected,*,restored=False):
        with fitz.open(path) as doc:
            text="\n".join(p.get_text() for p in doc)
            normalized = " ".join(text.split())
            self.assertNotIn(PDF_LAYOUT_WARNING,normalized)
            self.assertNotIn("НЕПРОВЕРЕННЫЙ РЕЗУЛЬТАТ",normalized)
            self.assertNotIn(FALLBACK_WARNING,normalized)
            # Независимое чтение текста внутри каждой геометрической
            # ячейки, без сортировки отдельных подчёркиваний Table.extract().
            actual=[[[p.get_text("text",clip=fitz.Rect(c)) for c in row.cells]
                     for row in t.rows] for p in doc for t in p.find_tables().tables]
            norm=lambda rows:[[" ".join((c or "").split()) for c in r] for r in rows]
            self.assertEqual([norm(t) for t in actual],[norm(expected)])
            self.assertEqual(doc.embfile_count(),0)
            self.assertFalse(any(p.get_links() or p.get_image_info() for p in doc))
            self.assertNotEqual(doc.metadata.get("title"),"Synthetic metadata not for export")
            headings=[s for p in doc for b in p.get_text("dict")["blocks"] if b["type"]==0
                      for line in b["lines"] for s in line["spans"] if "Synthetic report" in s["text"]]
            self.assertTrue(headings)
            self.assertGreater(headings[0]["size"],15)
            self.assertNotEqual(headings[0]["color"],0)
            header=[s for p in doc for b in p.get_text("dict")["blocks"] if b["type"]==0
                    for line in b["lines"] for s in line["spans"] if s["text"].strip() in {"Field","Value"}]
            self.assertEqual(len(header),2)
            for s in header:
                self.assertLessEqual(max((s["color"] >> shift) & 255 for shift in (16,8,0)),128)
            return text

    def test_masked_pdf_preserves_table_and_long_manual_token(self):
        self.p=set_decision(self.p,{"kind":"manual:selection","value":"synthetic note"},"mask")
        effective,_=effective_analysis(self.p)
        manual=next(e["token"] for e in effective["entities"] if e.get("manual"))
        self.assertGreater(len(manual),65)
        expected=[[c.replace("sample@example.test",self.token).replace("synthetic note",manual)
                   for c in row] for row in self.rows]
        out=self.root/"masked.pdf"
        messages = []
        save_local_delivery(self.p,self.engine,out,self.root/"vault",restored=False,warnings_out=messages)
        self.assertIn(PDF_LAYOUT_WARNING,messages)
        self.assertNotIn(FALLBACK_WARNING,messages)
        text=self.assert_layout(out,expected)
        self.assertNotIn("sample@example.test",text)
        self.assertNotIn("synthetic note",text)
        self.assertEqual(text.count(manual),6)
        self.assertEqual(text.count(self.token),7)

    def test_restored_pdf_preserves_table_without_original(self):
        reply=self.root/"answer.pdf"
        make_pdf(reply,[[c.replace("sample@example.test",self.token) for c in row] for row in self.rows])
        answer=load_document(reply,answer=True)
        self.p.update(answer=answer,restoration=self.engine.restore("p",self.p["analysis"],answer["text"]))
        self.src.unlink()
        out=self.root/"restored.pdf"
        messages = []
        save_local_delivery(self.p,self.engine,out,self.root/"vault",restored=True,warnings_out=messages)
        self.assertIn(PDF_LAYOUT_WARNING,messages)
        self.assertNotIn(FALLBACK_WARNING,messages)
        text=self.assert_layout(out,self.rows,restored=True)
        self.assertNotIn(self.token,text)
        self.assertEqual(text.count("sample@example.test"),7)

    def test_white_table_header_is_readable_in_word_and_clipboard(self):
        delivery=prepare_masked(self.p,self.engine)
        _,html=masked_clipboard(self.p,self.engine,delivery,local=True)
        soup=BeautifulSoup(html,"html.parser")
        cells=soup.table.find_all("tr")[0].find_all(["th","td"])
        self.assertEqual([c.get_text() for c in cells],["Field","Value"])
        for cell in cells:
            color=cell.span["style"].split("color:#")[1]
            self.assertLessEqual(max(int(color[i:i+2],16) for i in (0,2,4)),128)
        out=self.root/"header.docx"
        save_local_delivery(self.p,self.engine,out,self.root/"vault",restored=False)
        doc=Document(out)
        self.assertEqual(len(doc.tables),1)
        for cell in doc.tables[0].rows[0].cells:
            runs=[r for p in cell.paragraphs for r in p.runs if r.text.strip()]
            self.assertTrue(runs)
            for r in runs:
                self.assertIsNotNone(r.font.color.rgb)
                self.assertLessEqual(max(r.font.color.rgb),128)

    def test_failed_geometry_verification_explicit_fallback(self):
        out=self.root/"fallback.pdf"
        messages = []
        with patch("pii_shield_windows.pdf_formatted._check_pdf_structure",side_effect=EngineIssue("synthetic")) as verifier:
            save_local_delivery(self.p,self.engine,out,self.root/"vault",restored=False,warnings_out=messages)
            verifier.assert_called_once()
        text=load_document(out)["text"]
        self.assertNotIn(FALLBACK_WARNING," ".join(text.split()))
        self.assertIn(FALLBACK_WARNING,messages)
        self.assertEqual(text.count(self.token),7)
        self.assertNotIn("sample@example.test",text)

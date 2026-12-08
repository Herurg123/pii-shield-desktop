"""Точные правки DOCX в штатном GUI, синтетика."""
import tempfile
import unittest
from pathlib import Path
from bs4 import BeautifulSoup
from docx import Document
from PySide6.QtWidgets import QApplication
from pii_shield import Vault
from pii_shield_windows.engine import ScopedDocsMaskedProbe,load_document
from pii_shield_windows.delivery import save_local_delivery,prepare_masked,DOCX_FALLBACK
from pii_shield_windows.manual_review import effective_analysis
from pii_shield_windows.docx_preview import masked_docx_html
from pii_shield_windows.format_views import restored_html
from pii_shield_windows.token_restore import restore_exact,WARNING_MARKER

EMAIL="sample@example.test"


class ExactDocx(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.engine=ScopedDocsMaskedProbe()
        self.src=self.root/"source.docx"
        d=Document()
        p=d.add_paragraph()
        p.add_run("Contact: ")
        p.add_run(EMAIL).bold=True
        p.add_run(" e-mail").italic=True
        d.save(self.src)
        s=load_document(self.src)
        self.p={"id":"p","source":s,"analysis":self.engine.scan("p",s)}
        self.token=self.p["analysis"]["entities"][0]["token"]

    def tearDown(self):
        self.temp.cleanup()

    def test_mask_word_and_html_exact_runs(self):
        effective,_=effective_analysis(self.p)
        html=masked_docx_html(self.p["source"],self.p,effective)
        self.assertNotIn(EMAIL,html)
        soup=BeautifulSoup(html,"html.parser")
        self.assertEqual(soup.strong.get_text(),self.token)
        self.assertEqual(soup.em.get_text()," e-mail")
        out=self.root/"mask.docx"
        save_local_delivery(self.p,self.engine,out,self.root/"vault",restored=False)
        doc=Document(out)
        runs=doc.paragraphs[0].runs
        self.assertEqual([r.text for r in runs],["Contact: ",self.token," e-mail"])
        self.assertTrue(runs[1].bold)
        self.assertTrue(runs[2].italic)
        self.assertNotIn(DOCX_FALLBACK,"\n".join(p.text for p in doc.paragraphs))

    def test_new_answer_split_token_exact_runs(self):
        path=self.root/"answer.docx"
        d=Document()
        p=d.add_paragraph()
        p.add_run("Contact: ")
        p.add_run(self.token[:10]).bold=True
        p.add_run(self.token[10:]).italic=True
        p.add_run(" e-mail")
        d.save(path)
        a=load_document(path,answer=True)
        self.p.update(answer=a,restoration=self.engine.restore("p",self.p["analysis"],a["text"]))
        self.src.unlink()
        html=restored_html(self.p,self.engine)
        self.assertEqual(BeautifulSoup(html,"html.parser").strong.get_text(),EMAIL)
        out=self.root/"restored.docx"
        messages = []
        save_local_delivery(self.p,self.engine,out,self.root/"vault",restored=True,warnings_out=messages)
        doc=Document(out)
        self.assertNotIn(DOCX_FALLBACK,messages)
        runs=doc.paragraphs[0].runs
        self.assertEqual([r.text for r in runs],["Contact: ",EMAIL,""," e-mail"])
        self.assertTrue(runs[1].bold)
        self.assertTrue(runs[2].italic)
        self.assertNotIn(DOCX_FALLBACK,"\n".join(p.text for p in doc.paragraphs))

    def test_partial_warning_edits_reproduce_text_exactly(self):
        vault=Vault.from_dict(self.p["analysis"]["vault"])
        raw="Before "+self.token+" | #EMAIL_999#~p"+vault.meta["tag_scope_v1"]+" | after"
        edits=[]
        expected,counts,unknown,altered=restore_exact(raw,vault,warnings=True,edits=edits)
        self.assertEqual(counts["EMAIL_1"],1)
        self.assertTrue(unknown)
        self.assertIn(WARNING_MARKER,expected)
        pos=0
        parts=[]
        for a,b,value in edits:
            self.assertLessEqual(pos,a)
            parts.extend((raw[pos:a],value))
            pos=b
        parts.append(raw[pos:])
        self.assertEqual("".join(parts),expected)

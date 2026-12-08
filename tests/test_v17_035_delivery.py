"""Совместимость старой маски, MD и TXT. Только синтетика."""
import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from docx import Document
from PySide6.QtWidgets import QApplication
from pii_shield_windows.engine import (
    ScopedDocsMaskedProbe, EngineIssue, fingerprint, load_document,
)
from legacy_adapter_fixtures import STAGE23_SCOPED_ADAPTER, install

def setUpModule():
    install()

from pii_shield_windows.delivery import prepare_masked, save_masked_delivery, save_local_delivery
from pii_shield_windows.format_views import TXT_CONVERT, TXT_FALLBACK, CONVERT_WARNING
from pii_shield_windows.formatted_export import _saved_masked_units
from pii_shield import Vault


class CompatibilityDelivery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.engine = ScopedDocsMaskedProbe()

    def tearDown(self):
        self.temp.cleanup()

    def paste(self,text):
        return {"format":".paste","path":"","text":text,"sha256":fingerprint(text.encode())}

    def project(self, source, old=False):
        a = self.engine.scan("p",source)
        if old:
            commit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            a["vault"]["meta"].update(adapter=STAGE23_SCOPED_ADAPTER,engine_commit=commit)
            a.update(engine_adapter=STAGE23_SCOPED_ADAPTER,engine_commit=commit)
        return {"id":"p","source":source,"analysis":a}

    def make_docx(self):
        path = self.root/"source.docx"
        doc = Document()
        doc.add_heading("Сводка",1)
        p = doc.add_paragraph("Почта: ")
        p.add_run("sample@example.test").bold = True
        table = doc.add_table(rows=2,cols=2)
        for cell, text in zip(table.rows[0].cells,["Поле","Значение"]):
            cell.paragraphs[0].add_run(text).bold = True
        table.cell(1,0).text = "Почта"
        table.cell(1,1).text = "sample@example.test"
        doc.add_paragraph("Проверить",style="List Bullet")
        doc.save(path)
        return load_document(path)

    def test_old_docx_reexport_without_scan(self):
        p = self.project(self.make_docx(),old=True)
        before = copy.deepcopy(p)
        token = p["analysis"]["entities"][0]["token"]
        with patch.object(self.engine,"scan",side_effect=AssertionError("rescan")):
            d = prepare_masked(p,self.engine)
            self.assertFalse(d.eligible)
            for ext in (".docx",".pdf",".md",".txt"):
                out = self.root/("old"+ext)
                messages = []
                save_local_delivery(p,self.engine,out,self.root/"vault",restored=False,warnings_out=messages)
                text = load_document(out,answer=True)["text"]
                self.assertIn(token,text)
                self.assertNotIn("sample@example.test",text)
                self.assertNotIn("прежним движком",text)
                self.assertTrue(any("прежним движком" in x for x in messages))
                if ext == ".docx":
                    self.assertEqual(len(Document(out).tables),1)
                if ext == ".md":
                    self.assertIn("# Сводка",text)
                    self.assertIn("|",text)
                    self.assertNotIn(CONVERT_WARNING,text)
            with self.assertRaises(EngineIssue):
                save_masked_delivery(p,self.engine,self.root/"not-local.txt",self.root/"vault",d)
        self.assertEqual(p,before)

    def test_old_tampered_mask_or_scope_refused(self):
        p = self.project(self.paste("Почта sample@example.test"),old=True)
        for key in ("masked","scope"):
            q = copy.deepcopy(p)
            if key == "masked":
                q["analysis"]["masked"] += " лишний текст"
            else:
                q["analysis"]["vault"]["meta"]["tag_scope_v1"] = "0"*24
            with self.assertRaises(EngineIssue):
                prepare_masked(q,self.engine)

    def test_plain_txt_from_markdown(self):
        p = self.project(self.paste("Почта: sample@example.test"))
        token = p["analysis"]["entities"][0]["token"]
        answer = self.paste("# Сводка\n\n**Почта:** "+token+"\n\n| Поле | Значение |\n| --- | --- |\n| Цена | 10 000 ₽ |")
        p["answer"] = answer
        p["restoration"] = self.engine.restore("p",p["analysis"],answer["text"])
        out = self.root/"restored.txt"
        messages = []
        save_local_delivery(p,self.engine,out,self.root/"vault",restored=True,warnings_out=messages)
        text = out.read_text(encoding="utf-8")
        self.assertIn("Сводка",text)
        self.assertIn("sample@example.test",text)
        self.assertIn("10 000 ₽",text)
        self.assertNotIn(TXT_CONVERT,text)
        self.assertIn(TXT_CONVERT,messages)
        self.assertNotIn("# Сводка",text)
        self.assertNotIn("**Почта",text)
        self.assertNotIn("| --- |",text)
        self.assertNotIn(token,text)

    def test_txt_preserves_hidden_markdown_with_warning(self):
        p = self.project(self.paste("Почта sample@example.test"))
        token = p["analysis"]["entities"][0]["token"]
        answer = self.paste("# Сводка\n\n"+token+"\n<!-- синтетическое примечание -->")
        p["answer"] = answer
        p["restoration"] = self.engine.restore("p",p["analysis"],answer["text"])
        out = self.root/"raw.txt"
        messages = []
        save_local_delivery(p,self.engine,out,self.root/"vault",restored=True,warnings_out=messages)
        text = out.read_text(encoding="utf-8")
        self.assertIn("<!-- синтетическое примечание -->",text)
        self.assertNotIn(TXT_FALLBACK,text)
        self.assertIn(TXT_FALLBACK,messages)

    def test_unit_boundaries_with_embedded_newline(self):
        p = self.project(self.paste("Почта sample@example.test\nещё\nКонец"))
        a = p["analysis"]
        original = ["Почта sample@example.test\nещё","","Конец"]
        # The extra empty unit must match the full joined source exactly.
        with self.assertRaises(EngineIssue):
            _saved_masked_units(original,a["masked"],Vault.from_dict(a["vault"]))
        units = _saved_masked_units(["Почта sample@example.test\nещё","Конец"],a["masked"],Vault.from_dict(a["vault"]))
        self.assertEqual("\n".join(units),a["masked"])
        self.assertEqual(len(units),2)

"""Регрессии интеграции этапа 23 и завершения v0.10, только синтетика."""
import copy
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from pii_shield_windows import adapter_identity as identity
from PySide6.QtWidgets import QApplication
from docx import Document
from pii_shield import Vault, unmask_text
from pii_shield_windows.engine import PublicDocsMaskedProbe, EngineIssue, fingerprint, load_document
from pii_shield_windows.manual_review import effective_analysis
from pii_shield_windows.entity_merge import set_merge
from pii_shield_windows.formatted_export import save_formatted_mask
from pii_shield_windows.clipboard_save import save_clipboard_document


class Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=QApplication.instance() or QApplication([])

    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.engine=PublicDocsMaskedProbe()

    def tearDown(self):
        self.tmp.cleanup()

    def project(self,text=None,source=None):
        source=source or {"format":".paste","path":"","text":text,"sha256":fingerprint(text.encode())}
        return {"id":"p","source":source,"analysis":self.engine.scan("p",source)}

    def answer(self,p,text):
        p["answer"]={"format":".paste","path":"","text":text,"sha256":fingerprint(text.encode())}
        a,_=effective_analysis(p)
        p["restoration"]=self.engine.restore("p",a,text)

    def test_stage23_docx_context(self):
        path=self.root/"source.docx"
        doc=Document()
        tab=doc.add_table(rows=2,cols=2)
        tab.cell(0,0).text="ФИО"
        tab.cell(0,1).text="Должность"
        tab.cell(1,0).text="Ким Хаджар"
        tab.cell(1,1).text="Инженер"
        doc.add_paragraph("Подписант: Ким Хаджар.")
        doc.save(path)
        p=self.project(source=load_document(path))
        names=[e for e in p["analysis"]["entities"] if e["label"]=="PERSON"]
        self.assertEqual(len(names),1)
        self.assertEqual(names[0]["count"],2)
        self.assertNotIn("Ким Хаджар",p["analysis"]["masked"])
        save_formatted_mask(p,self.engine,self.root/"masked.docx",self.root/"vault")

    def test_legacy_stage22_restores(self):
        p=self.project("Почта: sample@example.test")
        # Используем синтетический прообраз хеша, а не закрытое старое имя.
        historical = "synthetic-legacy-unscoped"
        digest = hashlib.sha256(historical.encode("utf-8")).hexdigest()
        flags = identity._HISTORICAL["33a82ead0f2a97dbfa5bb45783d77c8b891153fb024a9fee684050b46c79aa73"]
        self.assertEqual(flags[1:], (False, False))
        p["analysis"]["vault"]["meta"]["adapter"] = historical
        p["analysis"]["engine_adapter"] = historical
        with patch.dict(identity._HISTORICAL, {digest: flags}):
            self.assertTrue(identity.is_readable(historical))
            self.assertFalse(identity.is_current(historical))
            r=self.engine.restore("p",p["analysis"],"#EMAIL_1#")
            self.assertTrue(r["substitutions_ok"])
            self.assertEqual(r["restored"],"sample@example.test")
        with self.assertRaises(EngineIssue):
            self.engine.restore("p",p["analysis"],"#EMAIL_1#")

    def test_merge_preserves_old_answers_and_exact_original(self):
        raw='ООО «Маяк»; ООО «Маячок»; ООО «Маяк».'
        p=self.project(raw)
        org=[e for e in p["analysis"]["entities"] if e["label"]=="ORG"]
        self.assertEqual(len(org),2)
        primary,other=org
        updated=set_merge(p,other["key"],primary["key"])
        a,_=effective_analysis(updated)
        self.assertEqual(a["masked"].count(primary["token"]),3)
        self.assertNotIn(other["token"],a["masked"])
        self.assertEqual(len(a["entities"]),1)
        self.assertEqual(unmask_text(a["masked"],Vault.from_dict(a["vault"]),"sequential"),(raw,[]))
        r=self.engine.restore("p",a,other["token"])
        self.assertEqual(r["restored"],other["value"])
        self.assertTrue(r["substitutions_ok"])
        a["source_text"]=raw
        self.assertTrue(self.engine.restore("p",a,"",mode="original")["substitutions_ok"])
        self.assertNotIn("entity_merges",p)

    def test_merge_docx_formatted_export(self):
        path=self.root/"source.docx"
        doc=Document()
        doc.add_paragraph('ООО «Маяк»').runs[0].bold=True
        doc.add_paragraph('ООО «Маячок»')
        doc.save(path)
        p=self.project(source=load_document(path))
        org=[e for e in p["analysis"]["entities"] if e["label"]=="ORG"]
        p=set_merge(p,org[1]["key"],org[0]["key"])
        output=self.root/"masked.docx"
        save_formatted_mask(p,self.engine,output,self.root/"vault")
        result=Document(output)
        self.assertEqual(result.paragraphs[0].text,result.paragraphs[1].text)
        self.assertTrue(result.paragraphs[0].runs[0].bold)

    def test_clipboard_word_and_md(self):
        p=self.project("# Отчёт\n\n- **sample@example.test**")
        self.answer(p,"# Отчёт\n\n- **#EMAIL_1#**\n\n| Поле | Значение |\n|---|---|\n| Почта | #EMAIL_1# |\n")
        for restored in (False,True):
            for suffix in (".md",".docx"):
                path=self.root/("result"+str(restored)+suffix)
                save_clipboard_document(p,self.engine,path,self.root/"vault",restored=restored)
                if suffix==".md":
                    text=path.read_text(encoding="utf-8")
                    self.assertIn("**",text)
                    self.assertIn("sample@example.test" if restored else "#EMAIL_1#",text)
                else:
                    doc=Document(path)
                    self.assertTrue(any(x.style.name=="Heading 1" and "Отчёт" in x.text for x in doc.paragraphs))
                    self.assertTrue(any(run.bold and (("sample@example.test" if restored else "#EMAIL_1#") in run.text) for para in doc.paragraphs for run in para.runs))
                    if restored:
                        self.assertEqual(doc.tables[-1].cell(1,1).text,"sample@example.test")
                with self.assertRaises(EngineIssue):
                    save_clipboard_document(p,self.engine,path,self.root/"vault",restored=restored)

    def test_unknown_tag_blocks_clipboard_save(self):
        p=self.project("Почта: sample@example.test")
        self.answer(p,"#EMAIL_1# #EMAIL_999#")
        with self.assertRaises(EngineIssue):
            save_clipboard_document(p,self.engine,self.root/"bad.docx",self.root/"vault",restored=True)
        self.assertFalse((self.root/"bad.docx").exists())

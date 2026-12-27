# -*- coding: utf-8 -*-
"""KZ-02A2: организации, границы, разные БИН и интеграция."""
import json
import os
import secrets
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from pii_shield.masker import MaskConfig, mask_text, mask_units, verify, unmask_text
from pii_shield.pipeline import mask_document, unmask_document
from pii_shield.vault import Vault
from test_stage31a_kz_ids import corpus, assert_targeted_review

ROOT = Path(__file__).resolve().parent
IDS = {"K01","K02","K03","K04","K05","K06","K07","K08","K09","K10","K46","K48","K58",
       "H07","H08","H09","H10","H11","H12","H13","H14"}


class KzOrgTests(unittest.TestCase):
    def test_exact_oracle(self):
        seen = set()
        for case,mode,text,gold in corpus(IDS):
            seen.add(case)
            with self.subTest(case=case):
                result = mask_text(text)
                spans = [(s.start,s.end,s.label) for s in result.spans]
                if mode != "R":
                    self.assertEqual(spans,[g[:3] for g in gold])
                    self.assertFalse(verify(result.text))
                else:
                    findings = verify(result.text)
                    unresolved = assert_targeted_review(self, case, text, gold, result, findings)
                    if unresolved:
                        from pii_shield.masker import assert_clean, LeakGuardError
                        with self.assertRaises(LeakGuardError):
                            assert_clean(result.text)
                    else:
                        self.assertFalse(findings)
                self.assertEqual(unmask_text(result.text,result.vault,"sequential",exact=True),(text,[]))
                if case == "K46":
                    tags = [o["tag"] for o in result.vault.occurrences]
                    self.assertEqual(tags[0],tags[1])
                    self.assertNotEqual(tags[0],tags[2])
                if case == "H12":
                    tags = [o["tag"] for o in result.vault.occurrences]
                    self.assertNotEqual(tags[0],tags[1])
        self.assertEqual(seen,IDS)

    def test_distinct_bins_not_merged(self):
        units = ['ТОО «Синт-РК09»','000040000001','ТОО «Синт-РК09»','000040000002']
        contexts = ["Организация","БИН","Организация","БИН"]
        masked,vault,spans = mask_units(units,contexts=contexts)
        self.assertEqual([s.label for s in spans],["ORG","BIN","ORG","BIN"])
        tags = [o["tag"] for o in vault.occurrences if o["tag"].startswith("ORG_")]
        self.assertEqual(len(set(tags)),2)
        state = {}
        self.assertEqual([unmask_text(x,vault,"sequential",state=state,exact=True)[0] for x in masked],units)
        text = 'ТОО «Синт-РК09»; БИН: 000040000001; ТОО «Синт-РК09»; БИН: 000040000002'
        result = mask_text(text)
        self.assertEqual(result.vault.stats(),{"BIN":2,"ORG":2})
        self.assertEqual(unmask_text(result.text,result.vault,"sequential",exact=True),(text,[]))

    def test_conservative_aliases_and_quotes(self):
        text = 'ЖШС "Үлгі-Сынақ"; "Үлгі-Сынақ" ЖШС; ТОО «Үлгі-Сынақ»; «Үлгі-Сынақ» LLP'
        result = mask_text(text)
        tags = [o["tag"] for o in result.vault.occurrences]
        self.assertEqual(len(tags),4)
        self.assertEqual(tags[0],tags[1])
        self.assertEqual(len(set(tags)),3)
        self.assertEqual(unmask_text(result.text,result.vault,"sequential",exact=True),(text,[]))
        for value in ('Контрагент: ТОО Синт Проба; сумма 42', 'Synt Test LLP signed',
                      'ТОО «Синт-КZ01» ЖШС', '«Синт-КZ01 ЖШС'):
            masked = mask_text(value)
            self.assertTrue(verify(masked.text,paranoid=False),value)
            self.assertFalse(any(s.label=="ORG" for s in masked.spans),value)
        disabled = MaskConfig().disable("ORG")
        self.assertTrue(verify('ТОО «Синт-РК09»',disabled,paranoid=False))

    def test_docx_table_and_metadata_hyperlink(self):
        from docx import Document
        from docx.oxml import OxmlElement
        from docx.oxml.ns import qn
        from docx.opc.constants import RELATIONSHIP_TYPE
        from pii_shield.documents import open_document
        import zipfile
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            src,dst,back,vpath = [root/n for n in ("in.docx","out.docx","back.docx","map.json")]
            document = Document()
            rows = [["ЖСН","БСН","Организация"],["000 000 000 009","000040000009","ТОО «Синт-РК09»"]]
            table = document.add_table(rows=2,cols=3)
            for i,row in enumerate(rows):
                for j,value in enumerate(row):
                    table.cell(i,j).text = value
            document.core_properties.title = "ИИН: 000000000009"
            paragraph = document.add_paragraph("Ссылка: ")
            url = "https://example.invalid/?BIN=000040000009"
            link = OxmlElement("w:hyperlink")
            link.set(qn("r:id"),paragraph.part.relate_to(url,RELATIONSHIP_TYPE.HYPERLINK,is_external=True))
            run = OxmlElement("w:r")
            value = OxmlElement("w:t")
            value.text = "Документ"
            run.append(value)
            link.append(run)
            paragraph._p.append(link)
            document.save(src)
            password = secrets.token_urlsafe(24)
            report = mask_document(src,out=dst,vault_path=vpath,passphrase=password)
            self.assertEqual(report.vault.stats(),{"BIN":1,"IIN":1,"ORG":1})
            self.assertFalse(report.clean)  # Сохранён прежний барьер глубокого аудита.
            with zipfile.ZipFile(dst) as z:
                self.assertFalse(any(b"000000000009" in z.read(n) or b"000040000009" in z.read(n)
                                     for n in z.namelist() if n.endswith((".xml",".rels"))))
            unmask_document(dst,vpath,out=back,passphrase=password)
            self.assertEqual(open_document(src).read_units(),open_document(back).read_units())

    def test_pdf_metadata_and_link_gate(self):
        import fitz
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            src,dst,vpath = [root/n for n in ("in.pdf","out.txt","map.json")]
            doc = fitz.open()
            page = doc.new_page()
            page.insert_text((50,50),"IIN: 000000000009; BIN: 000040000009")
            page.insert_link({"kind":fitz.LINK_URI,"from":fitz.Rect(50,60,150,80),
                              "uri":"https://example.invalid/?BIN=000040000009"})
            doc.set_metadata({"title":"IIN: 000000000009"})
            doc.save(src)
            doc.close()
            report = mask_document(src,out=dst,vault_path=vpath,passphrase=secrets.token_urlsafe(24))
            self.assertEqual(report.vault.stats(),{"BIN":1,"IIN":1})
            self.assertFalse(report.clean)
            self.assertNotIn("000000000009",dst.read_text(encoding="utf-8"))
            self.assertNotIn("000040000009",dst.read_text(encoding="utf-8"))

    def test_cli_mcp_and_residual(self):
        with TemporaryDirectory() as tmp:
            env = dict(os.environ,PYTHONUTF8="1",PYTHONIOENCODING="utf-8",
                       DOCS_MASKED_HOME=tmp,DOCS_MASKED_VAULT_PASSPHRASE=secrets.token_urlsafe(24))
            cli = subprocess.run([sys.executable,"-m","pii_shield.cli","formats"],cwd=ROOT,
                                 env=env,capture_output=True,text=True,encoding="utf-8",timeout=30)
            self.assertEqual(cli.returncode,0,cli.stderr)
            self.assertIn("IIN",cli.stdout)
            self.assertIn("BIN",cli.stdout)
            raw = "ИИН: 000000000009; БИН: 000040000009; ТОО «Синт-РК09»"
            req = {"jsonrpc":"2.0","id":1,"method":"tools/call",
                   "params":{"name":"mask_text","arguments":{"text":raw}}}
            mcp = subprocess.run([sys.executable,str(ROOT/"mcp_server.py")],cwd=ROOT,env=env,
                                 input=json.dumps(req)+"\n",capture_output=True,text=True,encoding="utf-8",timeout=30)
            self.assertEqual(mcp.returncode,0,mcp.stderr)
            response = json.loads(mcp.stdout)
            self.assertFalse(response["result"]["isError"])
            output = json.loads(response["result"]["content"][0]["text"])
            self.assertEqual(output["by_type"],{"IIN":1,"BIN":1,"ORG":1})
            self.assertTrue(output["safe_to_send"])
            self.assertTrue(verify("ИИН: 000000X00009",paranoid=False))

    def test_release_targeted_org_residual(self):
        from pii_shield.masker import assert_clean, LeakGuardError
        text = 'EMAIL: synthetic@example.invalid; Организация: ЖШС «Синт-РК09; сумма 42'
        gold = []
        for value,label in (("synthetic@example.invalid","EMAIL"),("ЖШС «Синт-РК09","ORG")):
            a = text.index(value)
            gold.append((a,a+len(value),label,None))
        result = mask_text(text)
        self.assertEqual([s.label for s in result.spans],["EMAIL"])
        unresolved = assert_targeted_review(self,"release-org",text,gold,result,
                                            verify(result.text,paranoid=False))
        self.assertEqual(len(unresolved),1)
        with self.assertRaises(LeakGuardError):
            assert_clean(result.text,paranoid=False)
        self.assertEqual(unmask_text(result.text,result.vault,"sequential",exact=True),(text,[]))

"""20.3–20.7: новый ответ, ошибки тегов, форматирование и контроль выдачи."""
import copy
import csv
import tempfile
import unittest
from collections import Counter
from pathlib import Path

from docx import Document
from openpyxl import Workbook, load_workbook
from PySide6.QtWidgets import QApplication
from pii_shield import Vault
from pii_shield_windows.engine import ScopedDocsMaskedProbe, EngineIssue, load_document
from pii_shield_windows.manual_review import effective_analysis, set_decision
from pii_shield_windows.formatted_restore import save_formatted_restoration
from pii_shield_windows.delivery import save_local_delivery
from pii_shield_windows.pdf_text import write_local_pdf
from pii_shield_windows.restoration_draft import checked_restored_text
from pii_shield_windows.restoration_report import restoration_summary
from pii_shield_windows.token_restore import restore_exact, source_token_spans, WARNING_MARKER
from test_v19_009_full_cycle import paste

EMAIL = "sample@example.test"
IP = "192.0.2.123"


class NewDocumentRestoration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.engine = ScopedDocsMaskedProbe()
        source = paste("Почта: " + EMAIL + "; IP " + IP + "; альфа")
        self.base = set_decision({"id":"synthetic-p", "source":source,
                                  "analysis":self.engine.scan("synthetic-p",source)},
                                 {"kind":"manual:selection","value":"альфа"}, "mask")
        self.effective, _ = effective_analysis(self.base)
        self.ip = next(e["token"] for e in self.effective["entities"] if e["label"] == "IP")
        self.mail = next(e["token"] for e in self.effective["entities"] if e["label"] == "EMAIL")
        self.lines = ["Новый отчёт", self.ip, self.mail, self.ip]
        self.expected = ["Новый отчёт", IP, EMAIL, IP]

    def project(self, answer):
        p = copy.deepcopy(self.base)
        p.update(answer=answer, restoration=self.engine.restore(p["id"],self.effective,answer["text"]))
        return p

    def write_answer(self, path):
        if path.suffix == ".docx":
            d = Document()
            d.add_heading(self.lines[0],level=1)
            p = d.add_paragraph()
            p.add_run(self.ip[:5]).bold = True
            p.add_run(self.ip[5:]).bold = True
            t = d.add_table(rows=2,cols=1)
            t.cell(0,0).text = self.mail
            t.cell(1,0).text = self.ip
            d.save(path)
        elif path.suffix == ".xlsx":
            w = Workbook()
            a = w.active
            a.title = "Отчёт"
            a.append([self.lines[0], self.ip])
            a.append([self.mail, "=1+2"])
            a.append([self.ip, 42])
            a.merge_cells("C1:D1")
            from openpyxl.styles import Font
            a["B1"].font = Font(bold=True)
            w.save(path)
            w.close()
        elif path.suffix == ".pdf":
            write_local_pdf(self.lines,path)
        elif path.suffix == ".csv":
            with path.open("w",encoding="utf-8-sig",newline="") as f:
                csv.writer(f,delimiter=";").writerows([["Новый отчёт","0007"],[self.ip,self.mail],[self.ip,"строка\nвторая"]])
        elif path.suffix == ".md":
            path.write_text("# Новый отчёт\n\n**"+self.ip+"**\n\n| Почта | Значение |\n|---|---|\n| Контакт | "+self.mail+" |\n\n"+self.ip+"\n",encoding="utf-8")
        else:
            path.write_text("\n".join(self.lines),encoding="utf-8-sig")

    def assert_report(self,p):
        r=p["restoration"]
        self.assertTrue(r["substitutions_ok"],r["issues"])
        self.assertFalse(r["export_allowed"])
        self.assertEqual(r["token_occurrences"],3)
        self.assertEqual(r["unique_known_tokens"],2)
        self.assertEqual(r["unresolved_occurrences"],0)
        self.assertEqual(len(r["unused_tokens"]),1)
        self.assertEqual(r["unknown_tokens"],[])
        self.assertEqual(r["altered_tokens"],[])

    def test_new_answer_all_formats_and_unchanged_files(self):
        for suffix in (".paste",".txt",".md",".csv",".docx",".xlsx",".pdf"):
            with self.subTest(suffix=suffix), tempfile.TemporaryDirectory() as folder:
                root=Path(folder)
                path=root/("answer"+suffix)
                if suffix==".paste":
                    answer=paste("\n".join(self.lines))
                    original=None
                else:
                    self.write_answer(path)
                    original=path.read_bytes()
                    answer=load_document(path,answer=True)
                p=self.project(answer)
                self.assert_report(p)
                before=copy.deepcopy(p)
                if suffix!=".paste":
                    out=root/("direct"+suffix)
                    save_formatted_restoration(p,self.engine,out,root/"vault")
                    visible=load_document(out,answer=True)["text"]
                    self.assertEqual(visible.count(IP),2)
                    self.assertEqual(visible.count(EMAIL),1)
                    self.assertIn("Новый отчёт",visible)
                    self.assertNotIn(self.ip,visible)
                    self.assertNotIn(self.mail,visible)
                    if suffix==".docx":
                        d=Document(out)
                        self.assertEqual(d.paragraphs[0].style.name,"Heading 1")
                        self.assertEqual(d.paragraphs[1].text,IP)
                        self.assertTrue(any(r.bold for r in d.paragraphs[1].runs if r.text))
                        self.assertEqual(d.tables[0].cell(0,0).text,EMAIL)
                        self.assertEqual(d.tables[0].cell(1,0).text,IP)
                    elif suffix==".xlsx":
                        w=load_workbook(out)
                        a=w["Отчёт"]
                        self.assertEqual(a["B1"].value,IP)
                        self.assertTrue(a["B1"].font.bold)
                        self.assertEqual(a["B2"].value,"=1+2")
                        self.assertEqual(a["B2"].data_type,"f")
                        self.assertEqual(a["B3"].value,42)
                        self.assertIn("C1:D1",str(a.merged_cells))
                        w.close()
                    elif suffix==".csv":
                        with out.open(encoding="utf-8-sig",newline="") as f:
                            rows=list(csv.reader(f,delimiter=";"))
                        self.assertEqual(rows,[["Новый отчёт","0007"],[IP,EMAIL],[IP,"строка\nвторая"]])
                    elif suffix==".md":
                        self.assertIn("**"+IP+"**",visible)
                        self.assertIn("| Контакт | "+EMAIL+" |",visible)
                    elif suffix==".txt":
                        self.assertTrue(out.read_bytes().startswith(b"\xef\xbb\xbf"))
                        # Windows write_text uses CRLF. Require exact replacement in
                        # the original bytes, including BOM and line endings.
                        self.assertEqual(out.read_bytes(),original.replace(self.ip.encode(),IP.encode()).replace(self.mail.encode(),EMAIL.encode()))
                        self.assertEqual(visible.splitlines(),self.expected)
                    with self.assertRaises(EngineIssue):
                        save_formatted_restoration(p,self.engine,out,root/"vault")
                    self.assertEqual(path.read_bytes(),original)
                # Штатная выдача: отчёт отдельно, защита от перезаписи прежняя.
                final=root/("local"+(".txt" if suffix==".paste" else suffix))
                messages = []
                save_local_delivery(p,self.engine,final,root/"vault",restored=True,warnings_out=messages)
                saved=load_document(final,answer=True)["text"]
                self.assertEqual(saved.count(IP),2)
                self.assertEqual(saved.count(EMAIL),1)
                summary_text="\n".join(messages)
                self.assertIn("Восстановлено вхождений: 3",summary_text)
                self.assertIn("Проблемных фрагментов: 0",summary_text)
                self.assertNotIn("Восстановлено вхождений:",saved)
                self.assertNotIn("НЕПРОВЕРЕННЫЙ РЕЗУЛЬТАТ",saved)
                self.assertNotIn(self.ip,saved)
                self.assertNotIn(self.mail,saved)
                data=final.read_bytes()
                with self.assertRaises(EngineIssue):
                    save_local_delivery(p,self.engine,final,root/"vault",restored=True)
                self.assertEqual(final.read_bytes(),data)
                self.assertEqual(p,before)

    def test_malformed_and_foreign_tags_never_substitute(self):
        foreign=self.engine.scan("foreign",paste("Почта: other@example.test"))["entities"][0]["token"]
        for bad in ("#EMAIL_#", "#EMAIL_X#", "#EMIAL_1#", "~pabc", "~p",
                    "#EMAIL_1#", self.mail[:-1], self.mail.lower(), foreign,
                    "#EMAIL_"+"9"*5000+"#"):
            with self.subTest(bad=bad[:80]):
                raw=self.mail+" / "+bad
                r=self.project(paste(raw))["restoration"]
                self.assertFalse(r["substitutions_ok"])
                self.assertTrue(r["partial_result"])
                self.assertFalse(r["export_allowed"])
                self.assertEqual(r["token_occurrences"],1)
                self.assertEqual(r["restored"].count(EMAIL),1)
                self.assertIn(bad,r["restored"])
                self.assertNotIn("other@example.test",r["restored"])
                self.assertGreaterEqual(r["unresolved_occurrences"],1)
                self.assertEqual(sum(r["unresolved_counts"].values()),r["unresolved_occurrences"])
                self.assertEqual(r["restored"].count(WARNING_MARKER),r["unresolved_occurrences"])
        repeated=self.project(paste(self.mail+" / #EMAIL_X# / #EMAIL_X#"))["restoration"]
        self.assertEqual(repeated["unresolved_occurrences"],2)
        self.assertIn("Проблемных фрагментов: 2",restoration_summary(repeated))
        self.assertIn("не обязательно ошибка",restoration_summary(repeated))
        only=self.project(paste("#EMIAL_1#"))["restoration"]
        self.assertFalse(only["substitutions_ok"])
        self.assertEqual(only["token_occurrences"],0)
        self.assertEqual(only["unresolved_occurrences"],1)

    def test_diagnostics_and_exact_edits_agree(self):
        raw=self.mail+" / #EMAIL_X# / "+self.mail+" / ~pabc"
        vault=Vault.from_dict(self.effective["vault"])
        edits=[]
        failures=Counter()
        result,counts,_,_=restore_exact(raw,vault,warnings=True,edits=edits,diagnostics=failures)
        rebuilt=raw
        for start,end,replacement in reversed(edits):
            rebuilt=rebuilt[:start]+replacement+rebuilt[end:]
        self.assertEqual(rebuilt,result)
        self.assertEqual(sum(counts.values()),2)
        self.assertEqual(sum(failures.values()),2)
        self.assertFalse(source_token_spans("# IP "+IP))
        self.assertTrue(self.engine.scan("heading",paste("# IP "+IP))["entities"])

    def test_saved_answer_snapshot_corruption_even_with_same_file_hash(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            answer=root/"answer.txt"
            answer.write_text(self.mail,encoding="utf-8")
            p=self.project(load_document(answer,answer=True))
            self.assertIn(EMAIL,checked_restored_text(p,self.engine))
            p["answer"]["text"]=self.ip
            p["restoration"]=self.engine.restore(p["id"],self.effective,self.ip)
            before=copy.deepcopy(p)
            with self.assertRaisesRegex(EngineIssue,"снимок ответа"):
                checked_restored_text(p,self.engine)
            with self.assertRaises(EngineIssue):
                save_local_delivery(p,self.engine,root/"result.txt",root/"vault",restored=True)
            self.assertFalse((root/"result.txt").exists())
            self.assertEqual(p,before)

    def test_tag_split_between_cells_cannot_be_restored(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            path=root/"split.xlsx"
            w=Workbook()
            a=w.active
            a.append([self.mail[:6],self.mail[6:]])
            w.save(path)
            w.close()
            p=self.project(load_document(path,answer=True))
            self.assertFalse(p["restoration"]["substitutions_ok"])
            self.assertEqual(p["restoration"]["token_occurrences"],0)
            self.assertNotIn(EMAIL,p["restoration"]["restored"])
            try:
                out=root/"result.xlsx"
                save_formatted_restoration(p,self.engine,out,root/"vault")
            except EngineIssue:
                self.assertFalse(out.exists())
            else:
                self.assertNotIn(EMAIL,load_document(out,answer=True)["text"])

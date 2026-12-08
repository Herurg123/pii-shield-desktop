"""Форматированный локальный экспорт и обратимость, только синтетика."""
import tempfile
import unittest
from pathlib import Path
from docx import Document
from openpyxl import Workbook, load_workbook
from openpyxl.styles import Font
from pii_shield_windows.engine import EngineIssue, PublicDocsMaskedProbe, load_document
from pii_shield_windows.formatted_export import save_formatted_mask
from pii_shield_windows.manual_review import effective_analysis, set_decision
from pii_shield_windows.formatted_restore import save_formatted_restoration


class FormattedExportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.engine = PublicDocsMaskedProbe()

    def tearDown(self):
        self.temp.cleanup()

    def project(self, path):
        source = load_document(path)
        return {"id": "test-v9", "source": source,
                "analysis": self.engine.scan("test-v9", source)}

    def cycle(self, path, p=None):
        p = p or self.project(path)
        old = path.read_bytes()
        masked = self.root / ("masked" + path.suffix)
        save_formatted_mask(p, self.engine, masked, self.root / "vault")
        self.assertEqual(path.read_bytes(), old)
        answer = load_document(masked, answer=True)
        p["answer"] = answer
        effective, _ = effective_analysis(p)
        p["restoration"] = self.engine.restore(p["id"], effective, answer["text"])
        result = self.root / ("restored" + path.suffix)
        save_formatted_restoration(p, self.engine, result, self.root / "vault")
        return masked, result

    def test_docx_full_cycle(self):
        path = self.root / "original.docx"
        doc = Document()
        doc.add_heading("Отчёт", level=1)
        p = doc.add_paragraph()
        p.add_run("tester@example.test").bold = True
        table = doc.add_table(rows=1, cols=1)
        table.cell(0,0).text = "tester@example.test"
        doc.save(path)
        masked, restored = self.cycle(path)
        md, rd = Document(masked), Document(restored)
        self.assertNotIn("tester@example.test", md.paragraphs[1].text)
        self.assertTrue(md.paragraphs[1].runs[0].bold)
        self.assertTrue(rd.paragraphs[1].runs[0].bold)
        self.assertEqual(rd.tables[0].cell(0,0).text, "tester@example.test")
        self.assertEqual(rd.paragraphs[0].style.name, "Heading 1")

    def test_xlsx_full_cycle(self):
        path = self.root / "original.xlsx"
        wb = Workbook()
        wb.active["A1"] = "tester@example.test"
        wb.active["A1"].font = Font(bold=True)
        wb.active["B1"] = 42
        wb.active["C1"] = "=B1+1"
        wb.save(path)
        masked, restored = self.cycle(path)
        mw, rw = load_workbook(masked), load_workbook(restored)
        self.assertNotEqual(mw.active["A1"].value, "tester@example.test")
        self.assertEqual(rw.active["A1"].value, "tester@example.test")
        self.assertTrue(rw.active["A1"].font.bold)
        self.assertEqual(rw.active["B1"].value, 42)
        self.assertEqual(rw.active["C1"].value, "=B1+1")
        mw.close()
        rw.close()

    def test_md_full_cycle(self):
        path = self.root / "original.md"
        text = "# Заголовок\n\n- **tester@example.test**\n"
        path.write_bytes(text.encode())
        masked, restored = self.cycle(path)
        self.assertNotIn("tester@example.test", masked.read_text(encoding="utf-8"))
        self.assertEqual(restored.read_text(encoding="utf-8"), text)

    def test_csv_full_cycle(self):
        path = self.root / "original.csv"
        text = "Код;Почта\n00012;tester@example.test\n"
        path.write_bytes(text.encode("utf-8"))
        masked, restored = self.cycle(path)
        self.assertNotIn("tester@example.test", masked.read_text(encoding="utf-8-sig"))
        self.assertIn("00012;tester@example.test", restored.read_text(encoding="utf-8-sig"))

    def test_manual_docx_replacement(self):
        path = self.root / "original.docx"
        doc = Document()
        doc.add_paragraph("Почта tester@example.test")
        doc.add_paragraph("Код 2200 0011 1178 1325")
        doc.save(path)
        p = self.project(path)
        _, issues = effective_analysis(p)
        card = next(i for i in issues if i["kind"] == "card-like:unchecked")
        self.assertFalse(card["replaceable"])
        with self.assertRaises(EngineIssue):
            set_decision(p, card, "mask")
        p = set_decision(p, {"kind":"manual:selection","value":card["value"]}, "mask")
        masked, restored = self.cycle(path, p)
        self.assertNotIn("2200 0011 1178 1325", Document(masked).paragraphs[1].text)
        self.assertIn("2200 0011 1178 1325", Document(restored).paragraphs[1].text)

    def test_tamper_no_overwrite(self):
        path = self.root / "original.md"
        path.write_bytes(b"tester@example.test")
        p = self.project(path)
        with self.assertRaises(EngineIssue):
            save_formatted_mask(p, self.engine, path, self.root / "vault")
        path.write_bytes(b"changed@example.test")
        with self.assertRaises(EngineIssue):
            save_formatted_mask(p, self.engine, self.root / "masked.md", self.root / "vault")
        self.assertFalse((self.root / "masked.md").exists())


    def test_xlsx_local_copy_strips_comments_and_links_without_mutating_source(self):
        from openpyxl.comments import Comment
        from pii_shield_windows.engine import ScopedDocsMaskedProbe
        from pii_shield_windows.delivery import save_local_delivery
        from pii_shield_windows.document_audit import audit_document
        import copy
        path = self.root / "source.xlsx"
        wb = Workbook()
        ws = wb.active
        ws["A1"] = "tester@example.test"
        ws["A1"].font = Font(bold=True)
        ws["A1"].comment = Comment("SYNTHETIC_COMMENT", "SYNTHETIC_AUTHOR")
        ws["A2"].comment = Comment("SYNTHETIC_EMPTY", "SYNTHETIC_AUTHOR")
        ws["B1"] = "Видимая ссылка"
        ws["B1"].hyperlink = "https://example.test/synthetic_hidden_target"
        ws["C1"] = 42
        ws["D1"] = "=C1+1"
        wb.save(path)
        wb.close()
        engine = ScopedDocsMaskedProbe()
        source = load_document(path)
        p = {"id":"p","source":source,"analysis":engine.scan("p",source)}
        before = copy.deepcopy(p)
        original = path.read_bytes()
        out = self.root / "local.xlsx"
        messages = []
        save_local_delivery(p,engine,out,self.root/"vault",restored=False,warnings_out=messages)
        self.assertEqual(p,before)
        self.assertEqual(path.read_bytes(),original)
        result = load_workbook(out)
        try:
            actual = result.worksheets[0]
            self.assertNotEqual(actual["A1"].value,"tester@example.test")
            self.assertTrue(actual["A1"].font.bold)
            self.assertIsNone(actual["A1"].comment)
            self.assertIsNone(actual["A2"].comment)
            self.assertEqual(actual["B1"].value,"Видимая ссылка")
            self.assertIsNone(actual["B1"].hyperlink)
            self.assertEqual(actual["C1"].value,42)
            self.assertEqual(actual["D1"].value,"=C1+1")
            self.assertTrue(any("Комментарии и гиперссылки удалены" in x for x in messages))
            self.assertNotIn("PII-предупреждения", result.sheetnames)
        finally:
            result.close()
        audit = audit_document(out,out.read_bytes(),load_document(out)["text"])
        self.assertFalse({"audit:xlsx-comments","audit:xlsx-links","audit:office-external"}
                         & {x["kind"] for x in audit["findings"]})

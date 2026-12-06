"""Первый этап MVP: локальное форматированное восстановление ответа."""
import csv
import tempfile
import unittest
from pathlib import Path

from docx import Document
from openpyxl import Workbook, load_workbook
from openpyxl.styles import Font
from pii_shield_windows.engine import EngineIssue, PublicDocsMaskedProbe, fingerprint, load_document
from pii_shield_windows.formatted_restore import save_formatted_restoration


class FormattedRestoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.engine = PublicDocsMaskedProbe()
        source_text = "Почта: synthetic@example.test"
        self.source = {"format": ".paste", "text": source_text,
                       "path": "", "sha256": fingerprint(source_text.encode())}
        self.analysis = self.engine.scan("test-v9", self.source)
        self.tag = next(e["token"] for e in self.analysis["entities"] if e["label"] == "EMAIL")

    def tearDown(self):
        self.temp.cleanup()

    def project(self, path):
        answer = load_document(path, answer=True)
        return {"id": "test-v9", "source": self.source, "analysis": self.analysis,
                "answer": answer,
                "restoration": self.engine.restore("test-v9", self.analysis, answer["text"])}

    def save(self, src, project=None):
        output = self.root / ("restored" + src.suffix)
        save_formatted_restoration(project or self.project(src), self.engine,
                                   output, self.root / "vault")
        return output

    def test_docx_preserves_heading_bold_table_and_untouched_source(self):
        src = self.root / "answer.docx"
        doc = Document()
        doc.add_heading("Отчёт", level=1)
        p = doc.add_paragraph()
        p.add_run(self.tag).bold = True
        p.add_run(" — контакт.").italic = True
        table = doc.add_table(rows=1, cols=2)
        table.cell(0, 0).text = "Почта"
        table.cell(0, 1).text = self.tag
        doc.save(src)
        original = src.read_bytes()
        restored = Document(self.save(src))
        self.assertEqual(restored.paragraphs[0].style.name, "Heading 1")
        self.assertEqual(restored.paragraphs[1].text, "synthetic@example.test — контакт.")
        self.assertTrue(restored.paragraphs[1].runs[0].bold)
        self.assertTrue(restored.paragraphs[1].runs[-1].italic)
        self.assertEqual(restored.tables[0].cell(0, 1).text, "synthetic@example.test")
        self.assertEqual(src.read_bytes(), original)

    def test_xlsx_styles_formulas_hidden_sheets_and_numeric_types(self):
        src = self.root / "answer.xlsx"
        wb = Workbook()
        ws = wb.active
        ws.title = "Отчёт"
        ws["A1"] = self.tag
        ws["A1"].font = Font(bold=True, italic=True)
        ws.column_dimensions["A"].width = 38
        ws["B2"] = 123
        ws["B3"] = "=B2+1"
        ws.merge_cells("C1:D1")
        hidden = wb.create_sheet("Архив")
        hidden.sheet_state = "veryHidden"
        hidden["A1"] = self.tag
        wb.save(src)
        p = self.project(src)
        self.assertEqual(p["answer"]["hidden_sheets"], ["Архив"])
        result = load_workbook(self.save(src, p))
        self.assertEqual(result["Отчёт"]["A1"].value, "synthetic@example.test")
        self.assertTrue(result["Отчёт"]["A1"].font.bold)
        self.assertTrue(result["Отчёт"]["A1"].font.italic)
        self.assertEqual(result["Отчёт"].column_dimensions["A"].width, 38)
        self.assertEqual(result["Отчёт"]["B2"].value, 123)
        self.assertEqual(result["Отчёт"]["B3"].value, "=B2+1")
        self.assertIn("C1:D1", str(result["Отчёт"].merged_cells))
        self.assertEqual(result["Архив"].sheet_state, "veryHidden")
        self.assertEqual(result["Архив"]["A1"].value, "synthetic@example.test")
        result.close()

    def test_markdown_preserves_bold_italic_table_and_lists(self):
        src = self.root / "answer.md"
        text = f"# Отчёт\n\n- **{self.tag}**\n- *{self.tag}*\n\n| Контакт |\n|---|\n| {self.tag} |\n"
        src.write_bytes(text.encode())
        self.assertEqual(self.save(src).read_text(encoding="utf-8"),
                         text.replace(self.tag, "synthetic@example.test"))

    def test_csv_quotes_leading_zero_and_multiline_cell(self):
        src = self.root / "answer.csv"
        rows = [["Код", "Почта", "Текст"], ["000123", self.tag, "А;Б\nВ"]]
        with src.open("w", encoding="cp1251", newline="") as out:
            csv.writer(out, delimiter=";").writerows(rows)
        output = self.save(src)
        with output.open(encoding="utf-8-sig", newline="") as stream:
            actual = list(csv.reader(stream, delimiter=";"))
        self.assertEqual(actual, [["Код", "Почта", "Текст"],
                                  ["000123", "synthetic@example.test", "А;Б\nВ"]])

    def test_unknown_and_changed_tags_block_output(self):
        src = self.root / "answer.md"
        for text in (self.tag + " #EMAIL_999#", self.tag + " #EMAIL_1", self.tag + "~pbad"):
            with self.subTest(text=text):
                src.write_bytes(text.encode())
                with self.assertRaises(EngineIssue):
                    self.save(src)
                self.assertFalse((self.root / "restored.md").exists())

    def test_changed_answer_and_source_overwrite_block_output(self):
        src = self.root / "answer.md"
        src.write_bytes(self.tag.encode())
        project = self.project(src)
        with self.assertRaises(EngineIssue):
            save_formatted_restoration(project, self.engine, src, self.root / "vault")
        src.write_bytes((self.tag + " изменено").encode())
        with self.assertRaises(EngineIssue):
            self.save(src, project)

    def test_xlsx_token_in_formula_is_not_changed(self):
        src = self.root / "answer.xlsx"
        wb = Workbook()
        wb.active["A1"] = '="' + self.tag + '"'
        wb.save(src)
        with self.assertRaises(EngineIssue):
            self.save(src)
        self.assertFalse((self.root / "restored.xlsx").exists())


if __name__ == "__main__":
    unittest.main()

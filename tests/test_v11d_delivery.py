"""Штатная выдача: синтетические интеграционные проверки."""
import tempfile
import unittest
from pathlib import Path

from docx import Document
from openpyxl import Workbook, load_workbook
from PySide6.QtWidgets import QApplication
from pii_shield_windows.delivery import (
    prepare_masked, save_masked_delivery, save_local_delivery, local_restored_text,
)
from pii_shield_windows.engine import ScopedDocsMaskedProbe, EngineIssue, fingerprint, load_document
from pii_shield_windows.pdf_text import write_local_pdf
from pii_shield_windows.token_restore import WARNING_MARKER


class DeliveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.engine = ScopedDocsMaskedProbe()

    def tearDown(self):
        self.temp.cleanup()

    def paste(self, text):
        return {"format": ".paste", "path": "", "text": text, "sha256": fingerprint(text.encode("utf-8"))}

    def project(self, source=None):
        source = source or self.paste("Почта: sample@example.test")
        return {"id": "p", "source": source, "analysis": self.engine.scan("p", source)}

    def reply(self, project, answer):
        project["answer"] = answer
        project["restoration"] = self.engine.restore("p", project["analysis"], answer["text"])
        return project

    def test_clean_text_and_no_overwrite(self):
        p = self.project()
        d = prepare_masked(p, self.engine)
        self.assertTrue(d.eligible)
        self.assertNotIn("sample@example.test", d.payload)
        out = self.root / "result.txt"
        save_masked_delivery(p, self.engine, out, self.root / "vault", d)
        self.assertEqual(out.read_text(encoding="utf-8"), d.text)
        with self.assertRaises(EngineIssue):
            save_masked_delivery(p, self.engine, out, self.root / "vault", d)

    def test_markdown_warning_only_local(self):
        p = self.project(self.paste("Почта: sample@example.test\n<!-- hidden -->"))
        d = prepare_masked(p, self.engine)
        self.assertFalse(d.eligible)
        out = self.root / "result.txt"
        with self.assertRaises(EngineIssue):
            save_masked_delivery(p, self.engine, out, self.root / "vault", d)
        self.assertFalse(out.exists())
        messages = []
        save_masked_delivery(p, self.engine, out, self.root / "vault", d, local=True, warnings_out=messages)
        self.assertNotIn(WARNING_MARKER, out.read_text(encoding="utf-8"))
        self.assertTrue(any(x.startswith(WARNING_MARKER) for x in messages))

    def test_clean_csv(self):
        src = self.root / "source.csv"
        src.write_text("contact;value\nemail;sample@example.test\n", encoding="utf-8")
        p = self.project(load_document(src))
        d = prepare_masked(p, self.engine)
        self.assertTrue(d.eligible)
        out = self.root / "masked.csv"
        save_masked_delivery(p, self.engine, out, self.root / "vault", d)
        self.assertEqual(out.read_bytes().decode("utf-8-sig"), d.text)
        with self.assertRaises(EngineIssue):
            save_masked_delivery(p, self.engine, src, self.root / "vault", d)

    def test_changed_source_refused(self):
        src = self.root / "source.txt"
        src.write_text("sample@example.test", encoding="utf-8")
        p = self.project(load_document(src))
        d = prepare_masked(p, self.engine)
        src.write_text("changed@example.test", encoding="utf-8")
        out = self.root / "result.txt"
        with self.assertRaises(EngineIssue):
            save_masked_delivery(p, self.engine, out, self.root / "vault", d)
        self.assertFalse(out.exists())

    def test_docx_local_mask_has_separate_report(self):
        src = self.root / "source.docx"
        doc = Document()
        doc.add_paragraph("Почта: sample@example.test")
        doc.save(src)
        p = self.project(load_document(src))
        d = prepare_masked(p, self.engine)
        self.assertFalse(d.eligible)
        out = self.root / "result.docx"
        messages = []
        save_local_delivery(p, self.engine, out, self.root / "vault", restored=False, warnings_out=messages)
        text = load_document(out)["text"]
        self.assertNotIn(WARNING_MARKER, text)
        self.assertTrue(any(x.startswith(WARNING_MARKER) for x in messages))
        self.assertIn(p["analysis"]["entities"][0]["token"], text)

    def test_local_restoration_all_native_formats(self):
        for suffix in (".txt", ".md", ".csv", ".docx", ".xlsx", ".pdf"):
            with self.subTest(suffix=suffix):
                p = self.project()
                token = p["analysis"]["entities"][0]["token"]
                src = self.root / ("answer" + suffix)
                out = self.root / ("result" + suffix)
                if suffix == ".docx":
                    doc = Document()
                    doc.add_paragraph(token)
                    doc.save(src)
                elif suffix == ".xlsx":
                    wb = Workbook()
                    wb.active.append([token])
                    wb.save(src)
                elif suffix == ".pdf":
                    write_local_pdf([token], src)
                elif suffix == ".csv":
                    src.write_text("contact;value\nemail;" + token + "\n", encoding="utf-8")
                else:
                    src.write_text(token, encoding="utf-8")
                self.reply(p, load_document(src, answer=True))
                messages = []
                save_local_delivery(p, self.engine, out, self.root / "vault", restored=True,
                                    warnings_out=messages)
                text = load_document(out, answer=True)["text"]
                self.assertNotIn(WARNING_MARKER, text)
                self.assertNotIn("НЕПРОВЕРЕННЫЙ РЕЗУЛЬТАТ", text)
                self.assertTrue(any(x.startswith(WARNING_MARKER) for x in messages))
                self.assertTrue(any("Подстановка:" in x for x in messages))
                self.assertIn("sample@example.test", text)
                self.assertNotIn(token, text)
                if suffix == ".xlsx":
                    wb = load_workbook(out)
                    self.assertFalse(any("PII-предупреждения" in s for s in wb.sheetnames))
                    wb.close()

    def test_partial_and_audit_in_restored_text(self):
        p = self.project()
        token = p["analysis"]["entities"][0]["token"]
        self.reply(p, self.paste(token + " / " + token + "a\n<!-- hidden -->"))
        text = local_restored_text(p, self.engine)
        self.assertIn("sample@example.test", text)
        self.assertIn(token + "a", text)
        self.assertGreaterEqual(text.count(WARNING_MARKER), 3)

    def test_force_local_clean_text_and_protected_answer(self):
        p = self.project()
        d = prepare_masked(p, self.engine)
        self.assertTrue(d.eligible)
        out = self.root / "local.txt"
        messages = []
        save_masked_delivery(p, self.engine, out, self.root / "vault", d, local=True, warnings_out=messages)
        self.assertNotIn(WARNING_MARKER, out.read_text(encoding="utf-8"))
        self.assertTrue(any(x.startswith(WARNING_MARKER) for x in messages))
        answer = self.root / "answer.txt"
        answer.write_text("unchanged", encoding="utf-8")
        p["answer"] = {"path": str(answer)}
        with self.assertRaises(EngineIssue):
            save_masked_delivery(p, self.engine, answer, self.root / "vault", d)
        self.assertEqual(answer.read_text(encoding="utf-8"), "unchanged")

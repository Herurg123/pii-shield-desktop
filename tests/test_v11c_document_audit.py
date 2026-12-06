"""Базовые проверки документов, только синтетические данные."""
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

import fitz
from docx import Document
from docx.shared import RGBColor
from openpyxl import Workbook
from openpyxl.comments import Comment
from PySide6.QtWidgets import QApplication, QDialog, QLabel

from pii_shield_windows.document_audit import (
    audit_document, audit_messages, audit_text, attach_paste_audit, preflight_office,
)
from pii_shield_windows.engine import EngineIssue, ScopedDocsMaskedProbe, fingerprint, load_document
from pii_shield_windows.export_guard import checked_test_text
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.ui import MainWindow


class DocumentAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def kinds(self, record):
        return {x["kind"] for x in record["document_audit"]["findings"]}

    def test_docx_hidden_metadata_and_links(self):
        path = self.root / "source.docx"
        doc = Document()
        doc.core_properties.author = "SECRET_METADATA_SYNTHETIC"
        run = doc.add_paragraph("Почта: sample@example.test").add_run(" скрытый текст")
        run.font.hidden = True
        doc.save(path)
        record = load_document(path)
        self.assertTrue({"audit:docx-metadata", "audit:docx-unreviewed-markup",
                         "audit:deep-audit-required"} <= self.kinds(record))
        self.assertNotIn("SECRET_METADATA_SYNTHETIC", str(record["document_audit"]))
        self.assertEqual(record["sha256"], record["document_audit"]["source_sha256"])
        self.assertFalse(record["document_audit"]["full_audit_complete"])

    def test_pdf_metadata_attachment_bookmarks(self):
        path = self.root / "source.pdf"
        with fitz.open() as doc:
            page = doc.new_page()
            page.insert_text((72,72), "sample@example.test")
            page.add_text_annot((80,100), "SECRET_ANNOTATION")
            doc.set_metadata({"author": "SECRET_AUTHOR"})
            doc.set_toc([[1,"SECRET_BOOKMARK",1]])
            doc.embfile_add("example.txt", b"SECRET_ATTACHMENT")
            doc.save(str(path))
        record = load_document(path)
        self.assertTrue({"audit:pdf-metadata", "audit:pdf-attachments",
                         "audit:pdf-annotations", "audit:pdf-bookmarks",
                         "audit:deep-audit-required"} <= self.kinds(record))
        self.assertNotIn("SECRET_", str(record["document_audit"]))

    def test_xlsx_categories(self):
        path = self.root / "source.xlsx"
        wb = Workbook()
        ws = wb.active
        ws.title = "SECRET_SHEET"
        ws.append(["sample@example.test", "=1+2", "link"])
        ws["A1"].comment = Comment("SECRET_COMMENT", "SECRET_AUTHOR")
        ws["C1"].hyperlink = "https://example.test/SECRET_URL"
        ws.row_dimensions[1].hidden = True
        ws.column_dimensions["B"].hidden = True
        hidden = wb.create_sheet("SECRET_HIDDEN")
        hidden.append(["hidden@example.test"])
        hidden.sheet_state = "veryHidden"
        wb.save(path)
        record = load_document(path)
        self.assertTrue({"audit:xlsx-hidden-sheet", "audit:xlsx-hidden-cells",
                         "audit:xlsx-formulas", "audit:xlsx-comments", "audit:xlsx-links",
                         "audit:office-external", "audit:xlsx-sheet-names",
                         "audit:deep-audit-required"} <= self.kinds(record))
        self.assertNotIn("SECRET_", str(record["document_audit"]))
        self.assertIn("hidden@example.test", record["text"])

    def test_markdown_and_csv(self):
        for suffix, raw, expected in (
            (".md", "[link](https://example.test/SECRET_URL)\n<!-- SECRET_COMMENT -->",
             {"audit:markdown-links", "audit:markdown-html"}),
            (".csv", "name;value\nsample;=1+2\n", {"audit:csv-formulas"}),
        ):
            path = self.root / ("source" + suffix)
            path.write_text(raw, encoding="utf-8")
            record = load_document(path)
            self.assertTrue(expected <= self.kinds(record))
            self.assertNotIn("SECRET_", str(record["document_audit"]))
            self.assertTrue(all(x.startswith("!*!*! ") for x in audit_messages(record)))

    def test_plain_text_is_limited_not_safe(self):
        raw = "Почта: sample@example.test"
        path = self.root / "source.txt"
        path.write_text(raw, encoding="utf-8")
        record = load_document(path)
        self.assertEqual(record["document_audit"]["status"], "LIMITED")
        self.assertFalse(record["document_audit"]["full_audit_complete"])
        self.assertEqual(audit_messages(record), [])

    def test_audit_failure_never_clean(self):
        path = self.root / "source.docx"
        doc = Document()
        doc.add_paragraph("Пример")
        doc.save(path)
        with patch("pii_shield_windows.document_audit.audit_file", side_effect=RuntimeError("SECRET")):
            record = load_document(path)
        self.assertEqual(record["document_audit"]["status"], "FAILED")
        self.assertNotIn("SECRET", str(record["document_audit"]))
        self.assertTrue(audit_messages(record))

    def test_zip_duplicate_rejected(self):
        path = self.root / "bad.docx"
        with ZipFile(path, "w") as archive:
            archive.writestr("word/document.xml", "<a/>")
            archive.writestr("WORD/DOCUMENT.XML", "<a/>")
        with self.assertRaises(EngineIssue):
            load_document(path)

    def test_legacy_and_tampered_report_warn(self):
        record = {"format": ".paste", "text": "test", "sha256": fingerprint(b"test")}
        self.assertTrue(audit_messages(record))
        record = attach_paste_audit(record)
        self.assertFalse(audit_messages(record))
        record["document_audit"]["source_sha256"] = "invalid"
        self.assertTrue(audit_messages(record))

    def test_scoped_test_export_rechecks_markup(self):
        raw = "Почта: sample@example.test\n<!-- hidden -->"
        source = attach_paste_audit({"format": ".paste", "path": "", "text": raw,
                                     "sha256": fingerprint(raw.encode("utf-8"))})
        engine = ScopedDocsMaskedProbe()
        project = {"id": "p", "source": source, "analysis": engine.scan("p", source)}
        with self.assertRaises(EngineIssue):
            checked_test_text(project, engine)

    def test_gui_report_and_reopen(self):
        store = PortableStore(self.root / "store", "synthetic-password")
        window = MainWindow(store)
        try:
            window.create_project("Синтетика")
            raw = "Почта: sample@example.test\n<!-- hidden -->"
            window._source_input({"format": ".paste", "path": "", "text": raw,
                                  "sha256": fingerprint(raw.encode("utf-8"))})
            self.assertTrue(any("!*!*! " in window.source.objects.item(i).text()
                                for i in range(window.source.objects.count())))
            def inspect(dialog):
                from pii_shield_windows.section_help import StatusLine
                status = dialog.findChild(StatusLine, "preview_status")
                self.assertIsNotNone(status)
                self.assertIn("!*!*! ", status.text())
                self.assertIn("Не для внешних нейросетей", status.text())
                self.assertFalse(status.label.wordWrap())
                return 0
            with patch.object(QDialog, "exec", inspect):
                window.preview_masked()
        finally:
            window.close()
        reopened = PortableStore(self.root / "store", "synthetic-password")
        self.assertTrue(audit_messages(reopened.current()["source"]))

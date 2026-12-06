"""Интеграционные тесты чтения реальных синтетических файлов."""
import tempfile
import unittest
from pathlib import Path

from pii_shield_windows.engine import PublicDocsMaskedProbe, load_document, EngineIssue


class DocumentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.folder = Path(self.temp.name)
        self.engine = PublicDocsMaskedProbe()

    def tearDown(self):
        self.temp.cleanup()

    def test_txt_utf8_scan_and_exact_original_roundtrip(self):
        path = self.folder / "синтетический.txt"
        expected = "Контакт: anton@example.test\n"
        path.write_bytes(expected.encode("utf-8"))
        loaded = load_document(path)
        self.assertEqual(loaded["text"], expected)
        analysis = self.engine.scan("test-project", loaded)
        self.assertFalse(analysis["export_allowed"])
        original = dict(analysis, source_text=expected)
        report = self.engine.restore("test-project", original, "", mode="original")
        self.assertEqual(report["restored"], expected)
        self.assertEqual(report["issues"], [])
        self.assertFalse(report["export_allowed"])

    def test_md_scan(self):
        path = self.folder / "тест.md"
        path.write_text("Адрес для связи: md@example.test", encoding="utf-8")
        loaded = load_document(path)
        self.assertEqual(loaded["format"], ".md")
        found = self.engine.scan("test-project", loaded)
        self.assertTrue(any(x["label"] == "EMAIL" for x in found["entities"]))

    def test_docx_text_only_scanning_is_not_safe_export(self):
        from docx import Document
        file = self.folder / "тест.docx"
        doc = Document()
        doc.add_paragraph("Почта: docx@example.test")
        doc.save(file)
        loaded = load_document(file)
        scanned = self.engine.scan("test-project", loaded)
        self.assertIn("docx@example.test", loaded["text"])
        self.assertFalse(scanned["export_allowed"])
        self.assertTrue(any("DOCX/PDF" in x for x in scanned["notes"]))

    def test_pdf_text_only_scanning_is_not_safe_export(self):
        import fitz
        path = self.folder / "тест.pdf"
        doc = fitz.open()
        page = doc.new_page()
        page.insert_text((72, 72), "pdf@example.test")
        doc.save(path)
        doc.close()
        loaded = load_document(path)
        scanned = self.engine.scan("test-project", loaded)
        self.assertTrue(any(x["label"] == "EMAIL" for x in scanned["entities"]))
        self.assertFalse(scanned["export_allowed"])

    def test_forbidden_extension_is_rejected(self):
        file = self.folder / "danger.exe"
        file.write_bytes(b"should-not-run")
        with self.assertRaises(EngineIssue):
            load_document(file)


if __name__ == "__main__":
    unittest.main()

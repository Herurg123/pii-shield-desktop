"""19.06: снимки только в памяти, ограничение повторных чтений."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from docx import Document
from pii_shield_windows.engine import (ScopedDocsMaskedProbe, EngineIssue, DocumentTooLarge,
    MAX_FILE_BYTES, load_document, read_document_bytes, parse_document_snapshot)
from pii_shield_windows.formatted_export import save_formatted_mask
from pii_shield_windows.formatted_restore import save_formatted_restoration


class FileSafety(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.engine = ScopedDocsMaskedProbe()

    def tearDown(self):
        self.temp.cleanup()

    def test_limit_applies_to_every_read(self):
        path = self.root / "source.txt"
        path.write_text("Почта: sample@example.test", encoding="utf-8")
        first = read_document_bytes(path)
        self.assertIn(b"sample", first)
        with path.open("wb") as stream:
            stream.truncate(MAX_FILE_BYTES + 1)
        with self.assertRaises(DocumentTooLarge):
            read_document_bytes(path)
        with self.assertRaises(DocumentTooLarge):
            load_document(path)

    def test_changed_during_parse_rejected(self):
        path = self.root / "source.txt"
        path.write_text("Почта: sample@example.test", encoding="utf-8")
        def changed(p, data, **kwargs):
            result = parse_document_snapshot(p, data, **kwargs)
            path.write_text("Почта: other@example.test", encoding="utf-8")
            return result
        with patch("pii_shield_windows.engine.parse_document_snapshot", side_effect=changed):
            with self.assertRaisesRegex(EngineIssue, "Файл изменился"):
                load_document(path)

    def test_snapshot_parsed_after_source_removed(self):
        path = self.root / "source.docx"
        doc = Document()
        doc.add_paragraph("Почта: sample@example.test")
        doc.save(path)
        raw = read_document_bytes(path)
        path.unlink()
        record = parse_document_snapshot(path, raw)
        self.assertIn("sample@example.test", record["text"])
        self.assertTrue(any(x["kind"] == "audit:deep-audit-required" for x in record["document_audit"]["findings"]))

    def test_docx_exports_do_not_write_raw_original_snapshot(self):
        src = self.root / "source.docx"
        doc = Document()
        doc.add_paragraph("Почта: sample@example.test")
        doc.save(src)
        source = load_document(src)
        project = {"id": "p", "source": source, "analysis": self.engine.scan("p", source)}
        token = project["analysis"]["entities"][0]["token"]
        answer_path = self.root / "answer.docx"
        doc = Document()
        doc.add_paragraph(token)
        doc.save(answer_path)
        project["answer"] = load_document(answer_path, answer=True)
        project["restoration"] = self.engine.restore("p", project["analysis"], project["answer"]["text"])
        raw_source, raw_answer = src.read_bytes(), answer_path.read_bytes()
        original_write = Path.write_bytes
        def checked_write(path, data):
            self.assertNotEqual(data, raw_source)
            self.assertNotEqual(data, raw_answer)
            return original_write(path, data)
        with patch.object(Path, "write_bytes", checked_write):
            save_formatted_mask(project, self.engine, self.root / "masked.docx", self.root / "vault")
            save_formatted_restoration(project, self.engine, self.root / "restored.docx", self.root / "vault")
        self.assertIn(token, Document(self.root / "masked.docx").paragraphs[0].text)
        self.assertIn("sample@example.test", Document(self.root / "restored.docx").paragraphs[0].text)
        self.assertFalse(list(self.root.glob(".pii-*")))

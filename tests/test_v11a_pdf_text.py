"""Синтетические проверки текстовых PDF MVP (Windows)."""
import tempfile
import unittest
from pathlib import Path

import fitz
from pii_shield_windows.engine import EngineIssue, PublicDocsMaskedProbe, fingerprint, load_document
from pii_shield_windows.formatted_restore import save_formatted_restoration


class PdfTextTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.engine = PublicDocsMaskedProbe()

    def tearDown(self):
        self.temp.cleanup()

    def pdf(self, name, pages, *, image=False, encrypted=False):
        path = self.root / name
        with fitz.open() as doc:
            font = fitz.Font(fontname="cjk")
            for text in pages:
                page = doc.new_page()
                if text:
                    writer = fitz.TextWriter(page.rect)
                    writer.append((44, 70), text, font=font, fontsize=11)
                    writer.write_text(page)
                if image:
                    pix = fitz.Pixmap(fitz.csRGB, fitz.IRect(0, 0, 10, 10), False)
                    pix.clear_with(255)
                    page.insert_image(fitz.Rect(20, 100, 30, 110), pixmap=pix)
            doc.set_metadata({"author": "SYNTHETIC_OLD_METADATA"})
            options = {"encryption": fitz.PDF_ENCRYPT_AES_256,
                       "owner_pw": "synthetic-owner", "user_pw": "synthetic-user"} if encrypted else {}
            doc.save(str(path), **options)
        return path

    def project(self, reply):
        raw = "Почта: sample@example.test"
        src = {"format": ".paste", "path": "", "text": raw, "sha256": fingerprint(raw.encode())}
        a = self.engine.scan("p", src)
        answer = load_document(reply, answer=True)
        return {"id": "p", "source": src, "analysis": a, "answer": answer,
                "restoration": self.engine.restore("p", a, answer["text"])}

    def test_text_pages_same_snapshot(self):
        source = self.pdf("source.pdf", ["Почта: sample@example.test", "Вторая страница"])
        data = load_document(source)
        self.assertEqual(len(data["units"]), 2)
        self.assertEqual(data["sha256"], fingerprint(source.read_bytes()))
        self.assertEqual(data["text"], "\n".join(data["units"]))
        analysis = self.engine.scan("p", data)
        self.assertNotIn("sample@example.test", analysis["masked"])
        self.assertFalse(analysis["export_allowed"])

    def test_mixed_pages_rejected(self):
        source = self.pdf("mixed.pdf", ["Содержимое", ""])
        with self.assertRaises(EngineIssue):
            load_document(source)

    def test_images_rejected_even_with_text(self):
        source = self.pdf("image.pdf", ["Текст"], image=True)
        with self.assertRaises(EngineIssue):
            load_document(source)

    def test_encrypted_rejected(self):
        source = self.pdf("encrypted.pdf", ["Текст"], encrypted=True)
        with self.assertRaises(EngineIssue):
            load_document(source)

    def test_corrupt_pdf_rejected(self):
        source = self.root / "bad.pdf"
        source.write_bytes(b"not a PDF")
        with self.assertRaises(EngineIssue):
            load_document(source)

    def test_restored_pdf_roundtrip_and_no_metadata(self):
        answer = self.pdf("reply.pdf", ["Почта: #EMAIL_1#", "Повтор: #EMAIL_1#"])
        p = self.project(answer)
        out = self.root / "restored.pdf"
        save_formatted_restoration(p, self.engine, out, self.root / "vault")
        with fitz.open(str(out)) as doc:
            text = "\n".join(page.get_text() for page in doc)
            self.assertEqual(text.count("sample@example.test"), 2)
            self.assertNotIn("#EMAIL_1#", text)
            self.assertNotIn("SYNTHETIC_OLD_METADATA", str(doc.metadata))
        with self.assertRaises(EngineIssue):
            save_formatted_restoration(p, self.engine, out, self.root / "vault")

    def test_unknown_token_no_pdf(self):
        reply = self.pdf("unknown.pdf", ["Ответ: #EMAIL_999#"])
        p = self.project(reply)
        out = self.root / "bad-result.pdf"
        with self.assertRaises(EngineIssue):
            save_formatted_restoration(p, self.engine, out, self.root / "vault")
        self.assertFalse(out.exists())

    def test_changed_answer_no_pdf(self):
        reply = self.pdf("changed.pdf", ["Ответ: #EMAIL_1#"])
        p = self.project(reply)
        reply.write_bytes(b"CHANGED")
        out = self.root / "bad-result.pdf"
        with self.assertRaises(EngineIssue):
            save_formatted_restoration(p, self.engine, out, self.root / "vault")
        self.assertFalse(out.exists())

"""PDF Unicode: регрессии ошибки U+20BD и двух путей штатной выдачи."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pii_shield_windows.engine import ScopedDocsMaskedProbe, EngineIssue, fingerprint, load_document
from pii_shield_windows.pdf_text import write_local_pdf, read_pdf_units
from pii_shield_windows.delivery import save_local_delivery
from pii_shield_windows.token_restore import WARNING_MARKER


class PdfUnicode(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.engine = ScopedDocsMaskedProbe()

    def tearDown(self):
        self.temp.cleanup()

    def test_exact_unicode_roundtrip(self):
        text = "Сумма: 10 000 ₽; № 1; Москва — пример; +7\u00a0900"
        path = self.root / "unicode.pdf"
        write_local_pdf([text], path)
        self.assertEqual("".join(read_pdf_units(path.read_bytes())).strip(), text)

    def test_mask_and_restoration_pdf(self):
        text = "Почта: sample@example.test\nСумма: 10 000 ₽; № 1 — пример."
        record = {"format": ".paste", "path": "", "text": text,
                  "sha256": fingerprint(text.encode("utf-8"))}
        p = {"id": "p", "source": record, "analysis": self.engine.scan("p", record)}
        token = p["analysis"]["entities"][0]["token"]
        out = self.root / "masked.pdf"
        messages = []
        save_local_delivery(p, self.engine, out, self.root / "vault", restored=False, warnings_out=messages)
        masked = load_document(out)["text"]
        self.assertIn(token, masked)
        self.assertNotIn("sample@example.test", masked)
        self.assertIn("10 000 ₽", masked)
        self.assertNotIn(WARNING_MARKER, masked)
        self.assertTrue(any(x.startswith(WARNING_MARKER) for x in messages))
        answer = "Сумма: 10 000 ₽; почта: " + token + " / " + token + "a"
        p["answer"] = {"format": ".paste", "path": "", "text": answer,
                       "sha256": fingerprint(answer.encode("utf-8"))}
        p["restoration"] = self.engine.restore("p", p["analysis"], answer)
        out = self.root / "restored.pdf"
        messages = []
        save_local_delivery(p, self.engine, out, self.root / "vault", restored=True,
                            warnings_out=messages)
        result = load_document(out, answer=True)["text"]
        self.assertIn("10 000 ₽", result)
        self.assertEqual(result.count("sample@example.test"), 1)
        self.assertIn(token + "a", result)
        self.assertNotIn(WARNING_MARKER, result)
        self.assertNotIn("НЕПРОВЕРЕННЫЙ РЕЗУЛЬТАТ", result)
        self.assertTrue(any("псевдоним" in x.lower() or "токен" in x.lower() for x in messages))

    def test_no_font_no_output(self):
        path = self.root / "unavailable.pdf"
        with patch("pii_shield_windows.pdf_text._system_font_paths", return_value=[]):
            with self.assertRaisesRegex(EngineIssue, "U\\+20BD"):
                write_local_pdf(["10 000 ₽"], path)
        self.assertFalse(path.exists())

"""Регрессии по отказу PDF при полном тексте, исключительно синтетика."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from collections import Counter

from pii_shield_windows import pdf_text
from pii_shield_windows.engine import EngineIssue
from pii_shield_windows.pdf_text import write_local_pdf, read_pdf_units


class PdfRoundtrip(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_long_document_and_separator(self):
        token = "#PERSON_1#~p" + "0" * 24
        line = ("Сведения: " + token + " 10 000 ₽; № 1; Москва — пример. ") * 20
        units = ["=" * 90, line, "", "!*!*! Проверка.", "Пробел: +7\u00a0900"]
        out = self.root / "long.pdf"
        write_local_pdf(units, out)
        text = "\n".join(read_pdf_units(out.read_bytes()))
        self.assertIn("=" * 90, text)
        self.assertEqual(text.count(token), 20)
        self.assertEqual(text.count("₽"), 20)
        self.assertIn("+7\u00a0900", text)
        self.assertIn("!*!*! Проверка.", text)
        self.assertEqual(" ".join(text.split()), " ".join("\n".join(units).split()))

    def test_retry_after_verification_failure(self):
        text = "Сумма: 10 000 ₽; № 1"
        real = pdf_text._render_pdf
        tried = []
        def render(units, font, *, spacious):
            tried.append((font.name, spacious))
            if len(tried) == 1:
                raise EngineIssue("После записи PDF текст не совпал.")
            return real(units, font, spacious=spacious)
        out = self.root / "retry.pdf"
        with patch.object(pdf_text, "_render_pdf", side_effect=render):
            write_local_pdf([text], out)
        self.assertGreaterEqual(len(tried), 2)
        self.assertEqual("".join(read_pdf_units(out.read_bytes())).strip(), text)

    def test_all_attempts_fail_no_output(self):
        out = self.root / "fail.pdf"
        with patch.object(pdf_text, "_render_pdf", side_effect=EngineIssue("Текст не совпал.")):
            with self.assertRaisesRegex(EngineIssue, "не прошёл проверку"):
                write_local_pdf(["Сумма 10 000 ₽"], out)
        self.assertFalse(out.exists())

    def test_no_overwrite(self):
        out = self.root / "existing.pdf"
        out.write_bytes(b"existing")
        with self.assertRaises(EngineIssue):
            write_local_pdf(["Новый текст"], out)
        self.assertEqual(out.read_bytes(), b"existing")

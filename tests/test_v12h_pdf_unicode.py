"""Регрессии Unicode-отображения, только синтетические данные."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import fitz

from pii_shield_windows.engine import EngineIssue
from pii_shield_windows import pdf_text
from pii_shield_windows.pdf_text import read_pdf_units, write_local_pdf


class ExactUnicodePdf(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_explicit_cid_multi_page(self):
        token = "#PERSON_1#~p" + "0"*24
        text = "Сумма: 10\u00a0000 ₽; № 1; два  пробела."
        rows = [text, "Ссылка: " + token, "!*!*! Проверка.", "A; B\u037e"] * 40
        errors = []
        for font in pdf_text._pdf_fonts(rows):
            try:
                data = pdf_text._render_pdf_explicit(rows, font, spacious=False)
            except (EngineIssue, RuntimeError, ValueError, TypeError, AttributeError) as exc:
                errors.append(type(exc).__name__)
                continue
            with fitz.open(stream=data,filetype="pdf") as doc:
                self.assertGreater(doc.page_count, 1)
                self.assertFalse(any(page.get_image_info() for page in doc))
            actual = [x.strip() for page in read_pdf_units(data) for x in page.splitlines() if x.strip()]
            self.assertEqual(actual, rows)
            return
        self.fail("Нет локального TrueType шрифта с точным Unicode: " + str(errors))

    def test_writer_without_textwriter_fallback(self):
        text = "Пример: 10\u00a0000 ₽; № 1; два  пробела."
        output = self.root / "exact.pdf"
        with patch.object(pdf_text,"_render_pdf_textwriter",side_effect=EngineIssue("Тест: старый способ отключён.")):
            write_local_pdf([text] * 80, output)
        self.assertEqual([x.strip() for page in read_pdf_units(output.read_bytes())
                          for x in page.splitlines() if x.strip()], [text]*80)

    def test_explicit_mismatch_still_fails(self):
        output = self.root / "bad.pdf"
        with patch.object(pdf_text, "_render_pdf_explicit", side_effect=EngineIssue("Тест расхождения")), \
             patch.object(pdf_text, "_render_pdf_textwriter", side_effect=EngineIssue("Тест расхождения")):
            with self.assertRaises(EngineIssue):
                write_local_pdf(["10 000 ₽"], output)
        self.assertFalse(output.exists())

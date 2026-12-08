"""Штатная выдача секции 5: содержимое отдельно, диагностика в приложении."""
import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from PySide6.QtWidgets import QApplication
from pii_shield_windows.engine import ScopedDocsMaskedProbe, EngineIssue, fingerprint, load_document
from pii_shield_windows.delivery import (
    LOCAL_RESTORE, save_local_delivery, prepare_masked, save_masked_delivery, LOCAL_MASK,
)
from pii_shield_windows.restoration_draft import RESTORED_WARNING, checked_restored_text
from pii_shield_windows.clipboard_views import restored_clipboard
from pii_shield_windows.token_restore import WARNING_MARKER, NO_TOKENS_WARNING
from pii_shield_windows.pdf_formatted import FALLBACK_WARNING


def paste(text):
    return {"text": text, "format": ".paste", "path": "",
            "sha256": fingerprint(text.encode("utf-8"))}


class RestoredContentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.engine = ScopedDocsMaskedProbe()
        source = paste("Почта: sample@example.test")
        self.p = {"id": "synthetic", "source": source,
                  "analysis": self.engine.scan("synthetic", source)}
        self.token = self.p["analysis"]["entities"][0]["token"]

    def reply(self, body, *, pasted=False):
        if pasted:
            answer = paste(body)
        else:
            path = self.root / "answer.txt"
            path.write_bytes(body.encode("utf-8"))
            answer = load_document(path, answer=True)
        report = self.engine.restore(self.p["id"], self.p["analysis"], answer["text"])
        self.p.update(answer=answer, restoration=report)
        return report

    def assert_clean_txt_and_clipboard(self, expected):
        before = copy.deepcopy(self.p)
        out = self.root / "restored.txt"
        messages = []
        save_local_delivery(self.p, self.engine, out, self.root / "vault",
                            restored=True, warnings_out=messages)
        self.assertEqual(out.read_text(encoding="utf-8"), expected)
        self.assertIn(LOCAL_RESTORE, messages)
        self.assertTrue(any("Подстановка:" in x for x in messages))
        clipboard_messages = []
        plain, html = restored_clipboard(self.p, self.engine, warnings_out=clipboard_messages)
        self.assertEqual(plain, expected)
        self.assertNotIn(RESTORED_WARNING.splitlines()[0], html)
        self.assertIn(LOCAL_RESTORE, clipboard_messages)
        self.assertEqual(self.p, before)
        return messages

    def test_literal_existing_warning_is_not_deleted(self):
        literal = WARNING_MARKER + "Учебная строка документа."
        raw = "Отчёт\n" + self.token + "\n" + literal
        self.assertTrue(self.reply(raw)["substitutions_ok"])
        expected = raw.replace(self.token, "sample@example.test")
        messages = self.assert_clean_txt_and_clipboard(expected)
        self.assertEqual(expected.count(WARNING_MARKER), 1)
        self.assertTrue(any("не удаляется автоматически" in x for x in messages))

    def test_partial_restoration_keeps_unknown_and_altered_tokens(self):
        scope = self.p["analysis"]["vault"]["meta"]["tag_scope_v1"]
        unknown = "#EMAIL_999#~p" + scope
        altered = self.token + "a"
        raw = self.token + " / " + unknown + " / " + altered
        report = self.reply(raw)
        self.assertTrue(report["partial_result"])
        self.assertFalse(report["export_allowed"])
        self.assertIn(WARNING_MARKER, report["restored"])
        expected = "sample@example.test / " + unknown + " / " + altered
        messages = self.assert_clean_txt_and_clipboard(expected)
        self.assertNotIn(WARNING_MARKER, expected)
        self.assertTrue(any("Неизвестные" in x for x in messages))
        self.assertTrue(any("Изменённое" in x for x in messages))

    def test_no_tokens_does_not_insert_warning_into_content(self):
        raw = "Обычный синтетический текст без псевдонимов."
        report = self.reply(raw)
        self.assertTrue(report["restored"].startswith(NO_TOKENS_WARNING))
        self.assertFalse(report["substitutions_ok"])
        messages = self.assert_clean_txt_and_clipboard(raw)
        self.assertTrue(any("не обнаружено ни одного псевдонима" in x for x in messages))

    def test_format_fallback_keeps_report_out_of_pdf(self):
        raw = "Синтетический отчёт: " + self.token
        self.reply(raw, pasted=True)
        messages = []
        out = self.root / "restored.pdf"
        with patch("pii_shield_windows.pdf_formatted.save_formatted_pdf",
                   side_effect=EngineIssue("Синтетический отказ форматирования.")):
            save_local_delivery(self.p, self.engine, out, self.root / "vault",
                                restored=True, warnings_out=messages)
        body = load_document(out, answer=True)["text"]
        self.assertIn("sample@example.test", body)
        self.assertNotIn(WARNING_MARKER, body)
        self.assertNotIn(RESTORED_WARNING.splitlines()[0], body)
        self.assertIn(FALLBACK_WARNING, messages)

    def test_failed_preflight_creates_neither_file_nor_success_report(self):
        self.reply(self.token)
        self.p["restoration"]["restored"] += " подмена"
        out = self.root / "blocked.txt"
        messages = []
        with self.assertRaises(EngineIssue):
            save_local_delivery(self.p, self.engine, out, self.root / "vault",
                                restored=True, warnings_out=messages)
        self.assertFalse(out.exists())
        self.assertEqual(messages, [])

    def test_masked_local_policy_is_unchanged(self):
        delivery = prepare_masked(self.p, self.engine)
        self.assertFalse(delivery.external_allowed)
        out = self.root / "masked.txt"
        messages = []
        save_masked_delivery(self.p, self.engine, out, self.root / "vault",
                             delivery, local=True, warnings_out=messages)
        self.assertNotIn(LOCAL_MASK, out.read_text(encoding="utf-8"))
        self.assertIn(LOCAL_MASK,messages)
        self.assertNotIn("sample@example.test", out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

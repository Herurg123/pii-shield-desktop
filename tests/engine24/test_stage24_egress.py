# -*- coding: utf-8 -*-
"""Синтетические регрессии сетевого шлюза. Никаких реальных API-вызовов."""
from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pii_shield import MaskConfig, mask_document, mask_text, unmask_document
from pii_shield import llm, pipeline
from pii_shield.cli import main
from pii_shield.masker import LeakGuardError

EMAIL = "stage24@example.invalid"
PERSON = "Иванов Иван Иванович"
PASS = "ONLY-SYNTHETIC-STAGE24"
CLEAN = "Служебное письмо."
INSTRUCTION = "Составь краткое резюме."


class Stage24Egress(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="stage24_synthetic_")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.log = self.root / "egress.jsonl"
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(llm, "AUDIT_LOG", self.log))
        # Block real network, including accidental provider calls.
        for name in ("socket.socket.connect", "socket.socket.connect_ex",
                     "socket.create_connection", "socket.getaddrinfo",
                     "socket.socket.send", "socket.socket.sendall", "socket.socket.sendto"):
            stack.enter_context(patch(name, side_effect=AssertionError("Unexpected network")))
        self.provider = stack.enter_context(patch.object(llm, "_openai_compatible",
            return_value=llm.LLMResponse("Готово.", "openai", "fake", {"input": 3, "output": 2})))
        self.anthropic = stack.enter_context(patch.object(llm, "_anthropic",
            return_value=llm.LLMResponse("Готово.", "anthropic", "fake")))

    def no_provider(self):
        self.provider.assert_not_called()
        self.anthropic.assert_not_called()

    def blocked(self, fn):
        with self.assertRaises(LeakGuardError) as caught:
            fn()
        self.no_provider()
        self.assertNotIn(EMAIL, str(caught.exception))
        self.assertNotIn(PERSON, str(caught.exception))

    def logs(self):
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def source(self, text=CLEAN):
        path = self.root / "source.txt"
        path.write_text(text, encoding="utf-8")
        return path

    def test_force_cannot_send_email(self):
        self.blocked(lambda: llm.send(EMAIL, INSTRUCTION, provider="openai", allow_unverified=True))

    def test_force_cannot_send_full_name(self):
        self.blocked(lambda: llm.send(PERSON, INSTRUCTION, provider="openai", allow_unverified=True))

    def test_normal_block_is_redacted(self):
        self.blocked(lambda: llm.send(EMAIL, INSTRUCTION, provider="openai"))

    def test_instruction_checked(self):
        self.blocked(lambda: llm.send(CLEAN, EMAIL, provider="openai"))

    def test_system_checked(self):
        self.blocked(lambda: llm.send(CLEAN, INSTRUCTION, provider="openai", system=PERSON))

    def test_direct_provider_user_checked(self):
        self.blocked(lambda: llm.call_provider("openai", CLEAN, EMAIL))

    def test_direct_provider_system_checked(self):
        self.blocked(lambda: llm.call_provider("anthropic", PERSON, CLEAN))

    def test_disabled_default_detector_does_not_weaken_egress(self):
        cfg = MaskConfig().disable("PERSON")
        self.blocked(lambda: llm.send(PERSON, INSTRUCTION, cfg=cfg, provider="openai"))
        self.assertNotIn("PERSON", cfg.labels)

    def test_allowlist_does_not_weaken_egress(self):
        cfg = MaskConfig(allowlist=[PERSON])
        self.blocked(lambda: llm.send(PERSON, INSTRUCTION, cfg=cfg, provider="openai"))
        self.assertEqual(cfg.allowlist, [PERSON])

    def test_custom_terms_still_checked(self):
        cfg = MaskConfig(custom_terms=["ПРОЕКТ-ТЕСТОВЫЙ"])
        self.blocked(lambda: llm.send("ПРОЕКТ-ТЕСТОВЫЙ", INSTRUCTION, cfg=cfg, provider="openai"))

    def test_guard_exception_blocks_and_does_not_echo(self):
        with patch.object(llm, "assert_clean", side_effect=RuntimeError(EMAIL)):
            self.blocked(lambda: llm.send(CLEAN, INSTRUCTION, provider="openai", allow_unverified=True))

    def test_blocked_audit_has_no_raw_values(self):
        self.blocked(lambda: llm.send(EMAIL, INSTRUCTION, provider="openai", allow_unverified=True))
        data = self.log.read_text(encoding="utf-8")
        self.assertNotIn(EMAIL, data)
        self.assertEqual(self.logs()[-1]["status"], "blocked")
        self.assertFalse(self.logs()[-1]["guard_passed"])

    def test_provider_error_not_logged_or_echoed(self):
        self.provider.side_effect = RuntimeError("Provider echoed " + EMAIL)
        with self.assertRaises(llm.ProviderError) as caught:
            llm.send(CLEAN, INSTRUCTION, provider="openai")
        self.assertNotIn(EMAIL, str(caught.exception))
        self.assertNotIn(EMAIL, self.log.read_text(encoding="utf-8"))
        self.assertEqual(self.logs()[-1]["status"], "error")

    def test_log_ignores_provider_supplied_strings(self):
        self.provider.return_value = llm.LLMResponse(EMAIL, "openai", "fake", {"input": 3, "output": EMAIL, EMAIL: 2})
        llm.send(CLEAN, INSTRUCTION, provider="openai", model="test-model")
        self.assertNotIn(EMAIL, self.log.read_text(encoding="utf-8"))
        self.assertEqual(self.logs()[-1]["usage"], {"input": 3})

    def test_clean_send_works_once(self):
        self.assertEqual(llm.send(CLEAN, INSTRUCTION, provider="openai", allow_unverified=True).text, "Готово.")
        self.provider.assert_called_once()
        self.assertEqual(self.logs()[-1]["status"], "ok")
        self.assertTrue(self.logs()[-1]["guard_passed"])

    def test_direct_clean_call_audited(self):
        llm.call_provider("openai", CLEAN, INSTRUCTION)
        self.provider.assert_called_once()
        self.assertEqual(self.logs()[-1]["status"], "ok")

    def test_pipeline_force_and_disabled_detector(self):
        src = self.source(PERSON)
        self.blocked(lambda: pipeline.ask_document(src, INSTRUCTION, provider="openai", passphrase=PASS,
                        cfg=MaskConfig().disable("PERSON"), allow_unverified=True))

    def test_pipeline_instruction_blocked(self):
        src = self.source()
        self.blocked(lambda: pipeline.ask_document(src, EMAIL, provider="openai", passphrase=PASS))

    def test_pipeline_checks_before_send(self):
        src = self.source(PERSON)
        with patch.object(llm, "send") as send:
            self.blocked(lambda: pipeline.ask_document(src, INSTRUCTION, provider="openai", passphrase=PASS,
                        cfg=MaskConfig().disable("PERSON"), allow_unverified=True))
            send.assert_not_called()

    def test_cli_force_dry_run_checks_instruction(self):
        src = self.source()
        with patch.dict(os.environ, {"STAGE24_TEST_PASS": PASS}), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            result = main(["ask", str(src), "-p", EMAIL, "--provider", "openai", "--pass-env", "STAGE24_TEST_PASS", "--dry-run", "--force"])
        self.assertNotEqual(result, 0)
        self.no_provider()

    def test_cli_force_cannot_send_instruction(self):
        src = self.source()
        with patch.dict(os.environ, {"STAGE24_TEST_PASS": PASS}), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            result = main(["ask", str(src), "-p", EMAIL, "--provider", "openai", "--pass-env", "STAGE24_TEST_PASS", "--force"])
        self.assertNotEqual(result, 0)
        self.no_provider()

    def test_audit_pending_before_provider(self):
        def fake(*args, **kwargs):
            self.assertEqual(self.logs()[-1]["status"], "pending")
            return llm.LLMResponse("Готово.", "openai", "fake")
        self.provider.side_effect = fake
        llm.send(CLEAN, INSTRUCTION, provider="openai")
        self.assertEqual([x["status"] for x in self.logs()], ["pending", "ok"])

    def test_audit_write_failure_blocks_send(self):
        with patch.object(llm, "_audit", side_effect=OSError(EMAIL)):
            with self.assertRaises(llm.ProviderError) as caught:
                llm.send(CLEAN, INSTRUCTION, provider="openai")
        self.no_provider()
        self.assertNotIn(EMAIL, str(caught.exception))

    def test_audit_block_write_failure_still_blocks(self):
        with patch.object(llm, "_audit", side_effect=OSError(EMAIL)):
            self.blocked(lambda: llm.send(EMAIL, INSTRUCTION, provider="openai", allow_unverified=True))

    def test_audit_final_failure_is_not_safe_to_retry(self):
        with patch.object(llm, "_audit", side_effect=[None, OSError(EMAIL)]):
            with self.assertRaisesRegex(llm.ProviderError, "Не повторяйте автоматически") as caught:
                llm.send(CLEAN, INSTRUCTION, provider="openai")
        self.provider.assert_called_once()
        self.assertNotIn(EMAIL, str(caught.exception))

    def test_clean_dry_run_has_no_network_or_audit(self):
        src = self.source(PERSON + ", " + EMAIL)
        with patch.dict(os.environ, {"STAGE24_TEST_PASS": PASS}), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            result = main(["ask", str(src), "-p", INSTRUCTION, "--provider", "openai", "--pass-env", "STAGE24_TEST_PASS", "--dry-run"])
        self.assertEqual(result, 0)
        self.no_provider()
        self.assertFalse(self.log.exists())

    def test_pipeline_clean_answer_restored_without_real_provider(self):
        src = self.source(EMAIL)
        def fake(system, user, *args, **kwargs):
            from pii_shield.tags import TAG_RE
            self.assertNotIn(EMAIL, user)
            tags = list(TAG_RE.finditer(user))
            self.assertEqual(len(tags), 1)
            return llm.LLMResponse(tags[0].group(0).strip(), "openai", "fake")
        self.provider.side_effect = fake
        result = pipeline.ask_document(src, INSTRUCTION, provider="openai", passphrase=PASS)
        self.assertEqual(result.answer, EMAIL)
        self.assertFalse(result.unknown_tags)
        self.provider.assert_called_once()

    def test_local_txt_roundtrip_no_network(self):
        src = self.source(PERSON + ", " + EMAIL)
        report = mask_document(src, passphrase=PASS)
        self.assertTrue(report.clean)
        out, unknown = unmask_document(report.masked_path, report.vault_path, passphrase=PASS)
        self.assertFalse(unknown)
        self.assertEqual(out.read_text(encoding="utf-8"), src.read_text(encoding="utf-8"))
        self.no_provider()
        self.assertFalse(self.log.exists())

    def test_local_docx_roundtrip_no_network(self):
        import docx
        src = self.root / "source.docx"
        d = docx.Document()
        d.add_paragraph(PERSON + ", " + EMAIL)
        d.save(src)
        report = mask_document(src, passphrase=PASS)
        self.assertFalse(report.clean)
        out, unknown = unmask_document(report.masked_path, report.vault_path, passphrase=PASS)
        self.assertFalse(unknown)
        self.assertEqual(docx.Document(out).paragraphs[0].text, d.paragraphs[0].text)
        self.no_provider()
        self.assertFalse(self.log.exists())

    def test_local_text_api_no_network(self):
        result = mask_text(PERSON + ", " + EMAIL)
        self.assertNotIn(EMAIL, result.text)
        self.no_provider()
        self.assertFalse(self.log.exists())

if __name__ == "__main__":
    unittest.main()

"""Интеграция с локальным ядром и независимые статусы восстановления.

Только вымышленные значения, ни один клиентский документ не загружается.
"""
from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path

from pii_shield import Vault, mask_text, unmask_text
from pii_shield_windows.engine import (
    ENGINE_ADAPTER, LEGACY_ADAPTER, EngineIssue, PublicDocsMaskedProbe, fingerprint
)
from pii_shield_windows.manual_review import effective_analysis
from pii_shield_windows.restoration_draft import (
    RESTORED_WARNING, checked_restored_text, write_new_restored_txt
)


def project_with_answer(original="Рабочая почта: demo@example.test"):
    engine = PublicDocsMaskedProbe()
    source = {"text": original, "format": ".paste",
              "sha256": fingerprint(original.encode("utf-8")), "path": ""}
    analysis = engine.scan("synthetic-proj", source)
    answer_text = "Результат: #EMAIL_1# повтор #EMAIL_1#."
    answer = {"text": answer_text, "format": ".paste",
              "sha256": fingerprint(answer_text.encode("utf-8")), "path": ""}
    restore = engine.restore("synthetic-proj", analysis, answer_text)
    project = {
        "id": "synthetic-proj", "name": "Синтетика", "source": source,
        "analysis": analysis, "answer": answer, "restoration": restore
    }
    return engine, project


class MainEngineIntegration(unittest.TestCase):
    def test_engine_source_commit_and_meta(self):
        engine, p = project_with_answer()
        self.assertEqual(engine.engine_commit,
                         "sha256:6b21a64e9f6d19e8464d34ad20be3159e0142babdec3ae1f691b794412608b14")
        self.assertEqual(p["analysis"]["vault"]["meta"]["engine_commit"], engine.engine_commit)
        self.assertEqual(p["analysis"]["vault"]["meta"]["adapter"], ENGINE_ADAPTER)

    def test_org_quotation_case_variants_share_one_entity(self):
        text = 'Контрагент ООО «ИТ-Экспертиза». Повтор ООО "ИТ-ЭКСПЕРТИЗА".'
        engine = PublicDocsMaskedProbe()
        source = {"text": text, "sha256": fingerprint(text.encode()),
                  "format": ".paste", "path": ""}
        result = engine.scan("org-test", source)
        orgs = [e for e in result["entities"] if e["label"] == "ORG"]
        self.assertEqual(len(orgs), 1)
        self.assertGreaterEqual(orgs[0]["count"], 2)
        recovered = engine.restore("org-test", {**result, "source_text": text},
                                   result["masked"], mode="original")
        self.assertTrue(recovered["substitutions_ok"])
        self.assertEqual(recovered["restored"], text)

    def test_known_repeated_tokens_have_successful_substitution_but_unsafe_document(self):
        engine, p = project_with_answer()
        result = p["restoration"]
        self.assertEqual(result["substitution_status"], "ВЫПОЛНЕНА")
        self.assertEqual(result["unique_known_tokens"], 1)
        self.assertEqual(result["token_occurrences"], 2)
        self.assertEqual(result["unknown_tokens"], [])
        self.assertTrue(result["substitutions_ok"])
        self.assertTrue(result["local_draft_allowed"])
        self.assertEqual(result["document_audit_status"], "НЕ ЗАВЕРШЕНА")
        self.assertFalse(result["export_allowed"])

    def test_unmentioned_original_tokens_in_ai_answer_not_a_failure(self):
        engine, p = project_with_answer("Почта demo@example.test и ООО «Ромашка».")
        r = engine.restore(p["id"], p["analysis"], "Написать на #EMAIL_1#")
        self.assertTrue(r["substitutions_ok"])
        self.assertIn("ORG_1", r["unused_tokens"])

    def test_unknown_token_is_reported_and_unverified_copy_disallowed(self):
        engine, p = project_with_answer()
        response = "#EMAIL_1# и #PHONE_999#"
        p["answer"] = {"text": response, "format": ".paste",
                       "sha256": fingerprint(response.encode()), "path": ""}
        p["restoration"] = engine.restore(p["id"], p["analysis"], response)
        self.assertIn("PHONE_999", p["restoration"]["unknown_tokens"])
        self.assertFalse(p["restoration"]["local_draft_allowed"])
        with self.assertRaises(EngineIssue):
            checked_restored_text(p, engine)

    def test_damaged_token_is_not_silently_counted_complete(self):
        engine, p = project_with_answer()
        result = engine.restore(p["id"], p["analysis"], "Ответ: #EMAIL_1")
        self.assertIn("EMAIL_1", result["altered_tokens"])
        self.assertFalse(result["substitutions_ok"])
        self.assertEqual(result["document_audit_status"], "НЕ ЗАВЕРШЕНА")

    def test_foreign_scoped_token_cannot_restore_with_legacy_unscoped_vault(self):
        engine, p = project_with_answer()
        result = engine.restore(
            p["id"], p["analysis"], "#EMAIL_1#~p" + "a" * 24
        )
        self.assertFalse(result["substitutions_ok"])
        self.assertTrue(any("scope" in x for x in result["unknown_tokens"]))

    def test_old_vault_restoration_is_readable_without_rescanning(self):
        engine, p = project_with_answer()
        legacy = copy.deepcopy(p["analysis"])
        legacy["vault"]["meta"]["adapter"] = LEGACY_ADAPTER
        response = engine.restore(p["id"], legacy, "Почта: #EMAIL_1#")
        self.assertTrue(response["substitutions_ok"])
        self.assertTrue(any("Ранее" in n for n in response["notes"]))

    def test_vault_of_another_project_is_rejected(self):
        engine, p = project_with_answer()
        fake = copy.deepcopy(p["analysis"])
        fake["vault"]["meta"]["project_id"] = "other-proj"
        with self.assertRaises(EngineIssue):
            engine.restore(p["id"], fake, "#EMAIL_1#")

    def test_fifteen_unique_tokens_and_repetitions(self):
        engine = PublicDocsMaskedProbe()
        vault = Vault()
        data = [
            ("PERSON", "Тестов Иван Иванович"),
            ("PERSON", "Макетова Анна Сергеевна"),
            ("PERSON", "Образцов Пётр Андреевич"),
            ("PERSON", "Примерова Инна Николаевна"),
            ("ORG", "ООО «Пример»"),
            ("ORG", "АО «Условное»"),
            ("ADDRESS", "ул. Макетная 1"),
            ("ADDRESS", "г. Тестоград, дом 2"),
            ("PHONE", "+7 000 000 00 01"),
            ("CARD", "0000 0011 1178 1325"),
            ("IP", "172.16.0.11"),
            ("SNILS", "000-000-001 00"),
            ("INN", "0000000018"),
            ("KPP", "000001001"),
            ("OGRN", "0000000000001"),
        ]
        tags = [vault.assign(k, v) for k,v in data]
        self.assertEqual(len(vault.entities), 15)
        vault.meta = {"project_id":"p-15","source_sha256":"synthetic-sha",
                      "adapter":ENGINE_ADAPTER}
        analysis = {"project_id":"p-15","source_sha256":"synthetic-sha",
                    "vault":vault.to_dict()}
        answer = " / ".join(tags + tags[:3])
        result = engine.restore("p-15", analysis, answer)
        self.assertEqual(result["unique_known_tokens"], 15)
        self.assertEqual(result["token_occurrences"], 18)
        self.assertEqual(result["unknown_tokens"], [])
        self.assertTrue(result["substitutions_ok"])
        self.assertFalse(result["export_allowed"])


class LocalRestorationDraft(unittest.TestCase):
    def test_clean_token_substitution_may_be_saved_as_warning_labelled_local_txt(self):
        engine, p = project_with_answer()
        result = checked_restored_text(p, engine)
        self.assertTrue(result.startswith(RESTORED_WARNING))
        self.assertIn("demo@example.test", result)
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "НЕПРОВЕРЕННЫЙ.txt"
            write_new_restored_txt(result, output, Path(folder) / "state", ())
            self.assertEqual(output.read_text(encoding="utf-8"), result)
            with self.assertRaises(EngineIssue):
                write_new_restored_txt(result, output, Path(folder) / "state", ())
            self.assertEqual(output.read_text(encoding="utf-8"), result)

    def test_source_tamper_blocks_local_draft(self):
        engine, p = project_with_answer()
        p["source"]["text"] += " изменено"
        with self.assertRaises(EngineIssue):
            checked_restored_text(p, engine)

    def test_answer_tamper_blocks_local_draft(self):
        engine, p = project_with_answer()
        p["answer"]["text"] += " изменено"
        with self.assertRaises(EngineIssue):
            checked_restored_text(p, engine)

    def test_local_draft_disallows_vault_and_source_overwrite(self):
        engine, p = project_with_answer()
        result = checked_restored_text(p, engine)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            store = root / "state"
            store.mkdir()
            with self.assertRaises(EngineIssue):
                write_new_restored_txt(result, store / "result.txt", store, ())
            src = root / "source.txt"
            src.write_text("unchanged")
            with self.assertRaises(EngineIssue):
                write_new_restored_txt(result, src, store, (str(src),))
            self.assertEqual(src.read_text(), "unchanged")


if __name__ == "__main__":
    unittest.main()

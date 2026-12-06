"""Отрицательные регрессионные проверки запрета небезопасного экспорта."""
import copy
import unittest

from pii_shield_windows.engine import EngineIssue, PublicDocsMaskedProbe, fingerprint
from pii_shield_windows.export_guard import checked_test_text


class TestExportGuard(unittest.TestCase):
    def setUp(self):
        self.engine = PublicDocsMaskedProbe()
        original = "Контакт: tester@example.test"
        source = {
            "text": original,
            "format": ".paste",
            "path": "",
            "sha256": fingerprint(original.encode("utf-8")),
        }
        self.project = {
            "id": "p-123",
            "source": source,
            "analysis": self.engine.scan("p-123", source),
        }

    def test_paste_without_residual_is_exportable_as_experiment(self):
        text = checked_test_text(self.project, self.engine)
        self.assertNotIn("tester@example.test", text)
        self.assertIn("#EMAIL_1#", text)

    def test_docx_and_pdf_always_blocked(self):
        for ext in (".docx", ".pdf"):
            project = copy.deepcopy(self.project)
            project["source"]["format"] = ext
            project["analysis"]["format"] = ext
            with self.subTest(ext=ext), self.assertRaises(EngineIssue):
                checked_test_text(project, self.engine)

    def test_project_rebinding_rejected(self):
        changed = copy.deepcopy(self.project)
        changed["id"] = "p-999"
        with self.assertRaises(EngineIssue):
            checked_test_text(changed, self.engine)

    def test_modified_masked_text_rejected(self):
        changed = copy.deepcopy(self.project)
        changed["analysis"]["masked"] = "КОНТАКТ: tester@example.test"
        with self.assertRaises(EngineIssue):
            checked_test_text(changed, self.engine)

    def test_residual_blocks_export(self):
        changed = copy.deepcopy(self.project)
        changed["analysis"]["residual"] = [{"kind":"paranoid", "value":"55555555"}]
        with self.assertRaises(EngineIssue):
            checked_test_text(changed, self.engine)

    def test_fake_clean_flag_does_not_allow_export(self):
        changed = copy.deepcopy(self.project)
        changed["analysis"]["export_allowed"] = True
        changed["source"]["text"] = "ИНН: 0000000018"
        with self.assertRaises(EngineIssue):
            checked_test_text(changed, self.engine)

    def test_stale_vault_rejected(self):
        changed = copy.deepcopy(self.project)
        changed["analysis"]["vault"]["entities"].clear()
        with self.assertRaises(EngineIssue):
            checked_test_text(changed, self.engine)

    def test_no_detected_object_is_not_exported(self):
        src = {"text":"Простой текст без данных.", "format":".paste",
               "sha256":fingerprint("Простой текст без данных.".encode("utf-8"))}
        project = {"id":"p-empty", "source":src, "analysis":self.engine.scan("p-empty",src)}
        with self.assertRaises(EngineIssue):
            checked_test_text(project,self.engine)

    def test_paste_source_hash_mismatch_blocked(self):
        changed = copy.deepcopy(self.project)
        changed["source"]["format"] = ".paste"
        changed["analysis"]["format"] = ".paste"
        changed["source"]["sha256"] = "incorrect"
        changed["analysis"]["source_sha256"] = "incorrect"
        changed["analysis"]["vault"]["meta"]["source_sha256"] = "incorrect"
        with self.assertRaises(EngineIssue):
            checked_test_text(changed, self.engine)


if __name__ == "__main__":
    unittest.main()

import tempfile
import unittest
from pathlib import Path

from pii_shield_windows.engine import PublicDocsMaskedProbe, fingerprint
from pii_shield_windows.portable import PortableStore, StorageError


class PortableTests(unittest.TestCase):
    def test_encrypted_state_rename_and_reopen(self):
        with tempfile.TemporaryDirectory() as folder:
            db = PortableStore(Path(folder), "test-password")
            key = db.add_project("Секретное название клиента")
            db.rename(key, "Новое секретное имя")
            content = db.path.read_bytes()
            self.assertNotIn("Новое секретное имя".encode("utf-8"), content)
            reopened = PortableStore(Path(folder), "test-password")
            self.assertEqual(reopened.state["active"], key)
            self.assertEqual(reopened.current()["name"], "Новое секретное имя")
            with self.assertRaises(StorageError):
                PortableStore(Path(folder), "wrong-password")

    def test_backup_restores_state(self):
        with tempfile.TemporaryDirectory() as folder:
            db = PortableStore(Path(folder) / "app", "pass")
            key = db.add_project("Первый")
            saved = Path(folder) / "back.pii"
            db.backup(saved)
            db.rename(key, "Второй")
            db.restore_backup(saved)
            self.assertEqual(db.current()["name"], "Первый")

    def test_undo_snapshot_and_document_isolation(self):
        with tempfile.TemporaryDirectory() as folder:
            db = PortableStore(Path(folder), "pass")
            key = db.add_project("Договор")
            snapshot = db.snapshot()
            db.rename(key, "Новое")
            db.replace(snapshot)
            self.assertEqual(db.current()["name"], "Договор")


class PublicEngineTests(unittest.TestCase):
    def setUp(self):
        self.engine = PublicDocsMaskedProbe()
        self.source = {"text": "Контакт: test@example.test",
                       "sha256": fingerprint(b"Kontakt"), "format": ".txt"}
        self.analysis = self.engine.scan("scope-A", self.source)

    def test_real_email_detection_and_masking(self):
        self.assertTrue(any(e["label"] == "EMAIL" for e in self.analysis["entities"]))
        self.assertNotIn("test@example.test", self.analysis["masked"])
        self.assertFalse(self.analysis["export_allowed"])

    def test_project_mismatch_blocks_restoration(self):
        with self.assertRaises(Exception):
            self.engine.restore("scope-B", self.analysis, "#EMAIL_1#")

    def test_public_restoration_is_provisional(self):
        report = self.engine.restore("scope-A", self.analysis, "#EMAIL_1#")
        self.assertIn("test@example.test", report["restored"])
        self.assertFalse(report["export_allowed"])

    def test_unknown_token_is_reported(self):
        report = self.engine.restore("scope-A", self.analysis, "#EMAIL_999#")
        self.assertIn("EMAIL_999", report["unknown_tokens"])


if __name__ == "__main__":
    unittest.main()

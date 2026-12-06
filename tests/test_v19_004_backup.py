"""19.04: проверка импорта, отсутствие перезаписи и перенос путей."""
import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from PySide6.QtWidgets import QApplication, QMessageBox
from pii_shield_windows.engine import fingerprint, load_document
from pii_shield_windows.manual_review import effective_analysis
from pii_shield_windows.portable import PortableStore, StorageError, _decrypt
from pii_shield_windows.ui import MainWindow


def paste(raw):
    return {"text": raw, "sha256": fingerprint(raw.encode("utf-8")), "format": ".paste", "path": ""}


class CheckedBackup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = PortableStore(self.root / "vault", "synthetic-password")
        self.w = MainWindow(self.store)
        self.w.create_project("Синтетика")
        self.w._source_input(paste("Почта: sample@example.test. альфа бета"))

    def tearDown(self):
        self.w.close()
        self.temp.cleanup()

    def test_backup_cannot_overwrite_and_preimport_copy_verified(self):
        path = self.root / "archive.pii"
        self.store.backup(path)
        raw = path.read_bytes()
        with self.assertRaises(StorageError):
            self.store.backup(path)
        self.assertEqual(path.read_bytes(), raw)
        self.store.rename(self.store.current()["id"], "Новое имя")
        previous = self.store.snapshot()
        before = self.store.restore_backup(path)
        self.assertTrue(before.name.startswith("before-import-"))
        self.assertEqual(_decrypt(before.read_bytes(), "synthetic-password")[0], previous)
        self.assertEqual(self.store.current()["name"], "Синтетика")

    def test_invalid_archive_rejected_before_replacement(self):
        other = PortableStore(self.root / "other", "other-password")
        other.add_project("Повреждённый")
        other.mutate(lambda s: s["projects"][0].update(source=paste("альфа")))
        path = self.root / "bad.pii"
        other.backup(path)
        before = self.store.snapshot()
        disk = self.store.path.read_bytes()
        with self.assertRaises(StorageError):
            self.store.restore_backup(path, archive_password="other-password")
        self.assertEqual(self.store.snapshot(), before)
        self.assertEqual(self.store.path.read_bytes(), disk)
        self.assertFalse(list(self.store.root.glob("before-import-*.pii")))

    def test_archive_rollback_preserves_known_manual_registry(self):
        path = self.root / "archive.pii"
        self.store.backup(path)
        issue = {"kind": "manual:selection", "value": "альфа"}
        self.w._save_review_choice(issue, "mask")
        token = next(e["token"] for e in effective_analysis(self.store.current())[0]["entities"] if e.get("manual"))
        self.store.restore_backup(path)
        self.w._refresh_all()
        self.w._save_review_choice(issue, "mask")
        self.assertEqual(next(e["token"] for e in effective_analysis(self.store.current())[0]["entities"] if e.get("manual")), token)

    def test_moved_source_and_answer_rebind_without_rescan(self):
        self.w.create_project("Перенос")
        src = self.root / "source.txt"
        src.write_text("Почта: sample@example.test", encoding="utf-8")
        self.w.load_source_path(str(src))
        token = self.store.current()["analysis"]["entities"][0]["token"]
        answer = self.root / "answer.txt"
        answer.write_text(token, encoding="utf-8")
        self.w.load_answer_path(str(answer))
        before = copy.deepcopy(self.store.current())
        src2 = src.rename(self.root / "moved-source.txt")
        answer2 = answer.rename(self.root / "moved-answer.txt")
        with patch.object(self.w.engine, "scan", side_effect=AssertionError("rescan")), patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
            self.w.load_source_path(str(src2))
            self.w.load_answer_path(str(answer2))
        before["source"]["path"] = str(src2.resolve())
        before["answer"]["path"] = str(answer2.resolve())
        self.assertEqual(self.store.current(), before)
        self.assertIn("sample@example.test", self.store.current()["restoration"]["restored"])

    def test_wrong_moved_source_rejected(self):
        self.w.create_project("Перенос")
        src = self.root / "source.txt"
        src.write_text("Почта: sample@example.test", encoding="utf-8")
        self.w.load_source_path(str(src))
        wrong = self.root / "wrong.txt"
        wrong.write_text("Почта: other@example.test", encoding="utf-8")
        before = self.store.snapshot()
        with patch.object(QMessageBox, "warning") as warn:
            self.w.load_source_path(str(wrong))
            warn.assert_called_once()
        self.assertEqual(self.store.snapshot(), before)

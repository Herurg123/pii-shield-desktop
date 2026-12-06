"""19.02b: регрессии адресной отмены, только синтетические данные."""
import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from PySide6.QtWidgets import QApplication, QMessageBox
from pii_shield_windows.engine import fingerprint
from pii_shield_windows.portable import PortableStore, StorageError
from pii_shield_windows.manual_review import effective_analysis
from pii_shield_windows.ui import MainWindow


def paste(raw):
    return {"text": raw, "sha256": fingerprint(raw.encode("utf-8")), "format": ".paste", "path": ""}


class SafeUndo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = PortableStore(Path(self.temp.name), "synthetic-password")
        self.w = MainWindow(self.store)
        self.w.create_project("Первый")
        self.a = self.store.current()["id"]

    def tearDown(self):
        self.w.close()
        self.temp.cleanup()

    def choose(self, key):
        self.store.select(key)
        self.w._refresh_all()

    def project(self, key):
        return next(x for x in self.store.state["projects"] if x["id"] == key)

    def test_create_undo_keeps_other_project_changes(self):
        self.w.create_project("Второй")
        b = self.store.current()["id"]
        self.choose(self.a)
        self.w._source_input(paste("Почта: sample@example.test"))
        before = copy.deepcopy(self.store.current())
        self.w.undo_project()
        self.assertEqual(self.store.current(), before)
        self.assertNotIn(b, [x["id"] for x in self.store.state["projects"]])

    def test_changed_new_project_cannot_be_undone(self):
        self.w._source_input(paste("Почта: sample@example.test"))
        before = self.store.snapshot()
        with patch.object(QMessageBox, "warning") as warn:
            self.w.undo_project()
            warn.assert_called_once()
        self.assertEqual(self.store.snapshot(), before)
        self.assertIsNotNone(self.w._project_undo)

    def test_rename_undo_preserves_later_documents(self):
        self.w.rename_project("Новое имя")
        self.w._source_input(paste("Почта: sample@example.test"))
        before = copy.deepcopy(self.store.current())
        self.w.undo_project()
        before["name"] = "Первый"
        self.assertEqual(self.store.current(), before)

    def test_delete_undo_preserves_other_project(self):
        self.w._source_input(paste("Почта: sample@example.test"))
        before = copy.deepcopy(self.store.current())
        self.w.create_project("Второй")
        b = self.store.current()["id"]
        self.choose(self.a)
        with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
            self.w.delete_project()
        self.assertEqual(self.store.current()["id"], b)
        self.w._source_input(paste("Почта: other@example.test"))
        other = copy.deepcopy(self.store.current())
        self.w.undo_project()
        self.assertEqual(self.project(self.a), before)
        self.assertEqual(self.store.current(), other)

    def test_failed_undo_keeps_snapshot_and_state(self):
        self.w.rename_project("Новое имя")
        before = self.store.snapshot()
        undo = self.w._project_undo
        with patch.object(self.store, "save", side_effect=StorageError("test")), patch.object(QMessageBox, "warning") as warn:
            self.w.undo_project()
            warn.assert_called_once()
        self.assertEqual(self.store.snapshot(), before)
        self.assertEqual(self.w._project_undo, undo)
        self.w.undo_project()
        self.assertEqual(self.store.current()["name"], "Первый")

    def test_source_undo_keeps_name_and_rejects_later_answer(self):
        self.w._source_input(paste("Почта: sample@example.test"))
        self.w.rename_project("Новое имя")
        token = self.store.current()["analysis"]["entities"][0]["token"]
        self.w._answer_input(paste(token))
        before = self.store.snapshot()
        with patch.object(QMessageBox, "warning") as warn:
            self.w.undo_source()
            warn.assert_called_once()
        self.assertEqual(self.store.snapshot(), before)
        with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
            self.w.clear_source()
        self.w.rename_project("Третье имя")
        self.w.undo_source()
        self.assertEqual(self.store.current()["name"], "Третье имя")
        self.assertEqual(self.store.current()["answer"], before["projects"][0]["answer"])

    def test_answer_undo_recomputes_after_manual_change(self):
        self.w._source_input(paste("Почта: sample@example.test. альфа"))
        issue = {"kind": "manual:selection", "value": "альфа"}
        self.w._save_review_choice(issue, "mask")
        token = next(e["token"] for e in effective_analysis(self.store.current())[0]["entities"] if e.get("manual"))
        self.w._answer_input(paste(token))
        self.w.clear_answer()
        self.assertTrue(self.w.undo_review_choice())
        self.w.undo_answer()
        report = self.store.current()["restoration"]
        self.assertTrue(report["unknown_tokens"])
        self.assertIn(token, report["restored"])
        self.assertFalse(report["substitutions_ok"])

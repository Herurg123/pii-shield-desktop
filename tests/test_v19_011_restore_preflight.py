"""Секция 5: повторная проверка перед сохранением PDF, только синтетика."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import fitz
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox, QDialog, QInputDialog
from pii_shield_windows.engine import MAX_FILE_BYTES, DocumentUnreadable, EngineIssue
from pii_shield_windows.delivery import prepare_masked, save_local_delivery
from pii_shield_windows.restoration_draft import checked_restored_text
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.pdf_text import write_local_pdf
from pii_shield_windows.ui import MainWindow


class RestorePreflight(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = PortableStore(self.root / "vault", "synthetic-password")
        self.w = MainWindow(self.store)
        self.w.create_project("Синтетика")
        self.source = self.root / "source.pdf"
        write_local_pdf(["Почта: sample@example.test"], self.source)
        self.w.load_source_path(str(self.source))
        self.token = self.store.current()["analysis"]["entities"][0]["token"]
        self.source = self.source.resolve()
        self.answer = self.root / "answer.pdf"
        write_local_pdf(["Отчёт", self.token, self.token], self.answer)
        self.w.load_answer_path(str(self.answer))
        self.answer = self.answer.resolve()
        report = self.store.current()["restoration"]
        self.assertTrue(report["substitutions_ok"])
        self.assertEqual(report["token_occurrences"], 2)

    def tearDown(self):
        self.w.close()
        self.temp.cleanup()

    def blocked(self, *expected):
        before = self.store.snapshot()
        with patch.object(QMessageBox, "warning") as warn, patch.object(QFileDialog, "getSaveFileName") as dialog:
            self.w.save_restored()
            warn.assert_called_once()
            dialog.assert_not_called()
            for word in expected:
                self.assertIn(word, warn.call_args.args[2])
        self.assertEqual(self.store.snapshot(), before)

    def assert_pdf_saved(self, name="out.pdf"):
        out = self.root / name
        before = self.store.snapshot()
        with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes), \
             patch.object(QFileDialog, "getSaveFileName", return_value=(str(out), "PDF")), \
             patch.object(QMessageBox, "information"), \
             patch.object(QMessageBox, "warning", side_effect=AssertionError("unexpected rejection")):
            self.w.save_restored()
        with fitz.open(out) as doc:
            text = "\n".join(page.get_text() for page in doc)
        self.assertEqual(text.count("sample@example.test"), 2)
        self.assertNotIn(self.token, text)
        self.assertNotIn("!*!*! ", text)
        self.assertNotIn("НЕПРОВЕРЕННЫЙ РЕЗУЛЬТАТ", text)
        self.assertIn("!*!*! ", self.w.restored.status.text())
        self.assertEqual(self.store.snapshot(), before)

    def test_pdf_button_saves_restored_text(self):
        self.assert_pdf_saved()

    def test_missing_source_after_successful_substitution(self):
        self.source.unlink()
        self.assert_pdf_saved()
        with patch.object(QInputDialog, "getText", return_value=("РИСК", True)), \
             patch.object(QMessageBox, "information"), \
             patch.object(QMessageBox, "warning", side_effect=AssertionError("unexpected rejection")):
            self.w.copy_restored()
        self.assertEqual(QApplication.clipboard().text().count("sample@example.test"), 2)
        self.assertNotIn("!*!*! ", QApplication.clipboard().text())
        self.assertIn("!*!*! ", self.w.restored.status.text())
        with patch.object(QDialog, "exec", return_value=0):
            self.w.preview_restored()
        with self.assertRaises(EngineIssue):
            prepare_masked(self.store.current(), self.w.engine)

    def test_missing_source_after_restart_and_import(self):
        self.source.unlink()
        archive = self.root / "archive.pii"
        self.store.backup(archive)
        self.w.close()
        self.store = PortableStore(self.root / "vault", "synthetic-password")
        self.w = MainWindow(self.store)
        self.assert_pdf_saved("after-restart.pdf")
        moved = PortableStore(self.root / "moved-vault", "new-password")
        moved.restore_backup(archive, archive_password="synthetic-password")
        out = self.root / "after-import.pdf"
        save_local_delivery(moved.current(), self.w.engine, out, moved.root, restored=True)
        with fitz.open(out) as doc:
            self.assertEqual("\n".join(page.get_text() for page in doc).count("sample@example.test"), 2)

    def test_missing_source_before_loading_answer(self):
        self.w.clear_answer()
        self.source.unlink()
        self.w.load_answer_path(str(self.answer))
        self.assert_pdf_saved()

    def test_saved_source_binding_corruption_blocks_output(self):
        self.store.mutate(lambda s: s["projects"][0]["source"].update(sha256="0"*64))
        self.blocked("привязки")

    def test_saved_source_text_corruption_blocks_output(self):
        self.store.mutate(lambda s: s["projects"][0]["source"].update(text="Повреждённый снимок"))
        self.blocked("обратимость")

    def test_missing_answer_after_successful_substitution(self):
        self.answer.unlink()
        self.blocked("№4", "не найден", str(self.answer))

    def test_changed_answer(self):
        write_local_pdf(["Изменено", self.token], self.root / "other.pdf")
        self.answer.write_bytes((self.root / "other.pdf").read_bytes())
        self.blocked("№4", "изменился", str(self.answer))

    def test_changed_source(self):
        self.source.write_bytes(b"synthetic replacement")
        self.assert_pdf_saved()
        with self.assertRaises(EngineIssue):
            prepare_masked(self.store.current(), self.w.engine)

    def test_unreadable_answer(self):
        with patch("pii_shield_windows.restoration_draft.read_document_bytes", side_effect=DocumentUnreadable("synthetic")):
            self.blocked("№4", "Не удалось прочитать", str(self.answer))

    def test_oversize_answer(self):
        with self.answer.open("wb") as stream:
            stream.truncate(MAX_FILE_BYTES + 1)
        self.blocked("№4", "12 МБ", str(self.answer))

    def test_stale_restoration(self):
        self.store.mutate(lambda s: s["projects"][0]["restoration"].update(restored="stale"))
        self.blocked("Повторная подстановка", "№4")

"""19.02a: только синтетика; старый токен не восстанавливает другое значение."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from docx import Document
from PySide6.QtWidgets import QApplication, QMessageBox
from pii_shield_windows.engine import ScopedDocsMaskedProbe, EngineIssue, fingerprint, load_document
from pii_shield_windows.manual_review import effective_analysis, set_decision, pin_manual_tokens, suggestion_for
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.formatted_export import save_formatted_mask
from pii_shield_windows.ui import MainWindow

A = {"kind": "manual:selection", "value": "альфа"}
B = {"kind": "manual:selection", "value": "бета"}
RAW = "Почта: sample@example.test. альфа бета альфа."


def paste(raw):
    return {"text": raw, "sha256": fingerprint(raw.encode("utf-8")), "format": ".paste", "path": ""}


def manual(project, value):
    analysis, _ = effective_analysis(project)
    return next(e for e in analysis["entities"] if e.get("manual") and e["value"] == value)


class ManualIdentity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.engine = ScopedDocsMaskedProbe()
        self.source = paste(RAW)
        self.base = {"id": "synthetic-project", "source": self.source,
                     "analysis": self.engine.scan("synthetic-project", self.source)}

    def tearDown(self):
        self.temp.cleanup()

    def assert_unknown(self, project, token):
        effective, _ = effective_analysis(project)
        restored = self.engine.restore(project["id"], effective, token)
        self.assertFalse(restored["substitutions_ok"])
        self.assertTrue(restored["unknown_tokens"])
        self.assertIn(token, restored["restored"])
        self.assertNotIn(B["value"], restored["restored"])

    def test_legacy_reproduction_and_migration(self):
        # Сохранённые записи 0.18 без реестра: одинаковый номер для A и B
        # воспроизводится старым алгоритмом; не считаем такую историю надёжной.
        legacy = copy.deepcopy(self.base)
        legacy["review_decisions"] = [dict(A, action="mask")]
        old = manual(legacy, A["value"])
        other = copy.deepcopy(self.base)
        other["review_decisions"] = [dict(B, action="mask")]
        self.assertEqual(old["token"], manual(other, B["value"])["token"])
        pinned = pin_manual_tokens(legacy)
        self.assertEqual(manual(pinned, A["value"]), old)
        pinned["review_decisions"] = []
        changed = set_decision(pinned, B, "mask")
        self.assertNotEqual(manual(changed, B["value"])["token"], old["token"])
        self.assert_unknown(changed, old["token"])
        repeated = set_decision(changed, A, "mask")
        self.assertEqual(manual(repeated, A["value"])["token"], old["token"])

    def test_archive_rollback_and_collision(self):
        with patch("pii_shield_windows.manual_review.secrets.randbits", return_value=11):
            a = set_decision(self.base, A, "mask")
        token = manual(a, A["value"])["token"]
        # Архив до A: запись о выданном теге отсутствует.
        with patch("pii_shield_windows.manual_review.secrets.randbits", return_value=12):
            b = set_decision(self.base, B, "mask")
        self.assertNotEqual(token, manual(b, B["value"])["token"])
        self.assert_unknown(b, token)
        a["review_decisions"] = []
        with patch("pii_shield_windows.manual_review.secrets.randbits", side_effect=[11, 12]):
            c = set_decision(a, B, "mask")
        self.assertNotEqual(token, manual(c, B["value"])["token"])
        self.assert_unknown(c, token)
        self.assertEqual(suggestion_for(c, A), token)
        d = set_decision(json.loads(json.dumps(c)), A, "mask")
        self.assertEqual(manual(d, A["value"])["token"], token)
        self.assertEqual(self.engine.restore(d["id"], effective_analysis(d)[0], token)["restored"], A["value"])

    def test_conflicting_or_missing_registry_rejected(self):
        a = set_decision(self.base, A, "mask")
        q = copy.deepcopy(a)
        q["manual_token_registry"]["entries"] = []
        with self.assertRaises(EngineIssue):
            effective_analysis(q)
        q = copy.deepcopy(a)
        q["manual_token_registry"]["entries"].append(
            dict(B, key=q["manual_token_registry"]["entries"][0]["key"]))
        with self.assertRaises(EngineIssue):
            effective_analysis(q)
        q = copy.deepcopy(a)
        q["manual_token_registry"]["scope"] = "0"*24
        with self.assertRaises(EngineIssue):
            effective_analysis(q)

    def test_docx_preserves_exact_manual_tag(self):
        path = self.root / "source.docx"
        doc = Document()
        doc.add_paragraph("Почта: sample@example.test")
        doc.add_paragraph("альфа бета альфа")
        doc.save(path)
        source = load_document(path)
        p = {"id": "synthetic-docx", "source": source,
             "analysis": self.engine.scan("synthetic-docx", source)}
        p = set_decision(p, A, "mask")
        token = manual(p, A["value"])["token"]
        target = self.root / "masked.docx"
        save_formatted_mask(p, self.engine, target, self.root / "vault")
        self.assertEqual(Document(target).paragraphs[1].text, token + " бета " + token)

    def test_gui_reopen_undo_reaccept_and_archive_schema(self):
        store = PortableStore(self.root / "vault", "synthetic-password")
        w = MainWindow(store)
        w.create_project("Синтетика")
        w._source_input(paste(RAW))
        archive = self.root / "old.pii"
        store.backup(archive)
        w._save_review_choice(A, "mask")
        token = manual(store.current(), A["value"])["token"]
        self.assertEqual(store.state["schema"], 3)
        w.close()
        reopened_store = PortableStore(store.root, "synthetic-password")
        reopened = MainWindow(reopened_store)
        try:
            self.assertTrue(reopened.undo_review_choice())
            self.assert_unknown(reopened_store.current(), token)
            reopened._save_review_choice(B, "mask")
            self.assert_unknown(reopened_store.current(), token)
            reopened._save_review_choice(A, "mask")
            self.assertEqual(manual(reopened_store.current(), A["value"])["token"], token)
            reopened_store.restore_backup(archive)
            self.assertEqual(reopened_store.state["schema"], 3)
            reopened._refresh_all()
            reopened._save_review_choice(B, "mask")
            self.assert_unknown(reopened_store.current(), token)
        finally:
            reopened.close()

    def test_clear_and_same_source_keeps_registry(self):
        store = PortableStore(self.root / "vault", "synthetic-password")
        w = MainWindow(store)
        try:
            w.create_project("Синтетика")
            w._source_input(paste(RAW))
            w._save_review_choice(A, "mask")
            token = manual(store.current(), A["value"])["token"]
            with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
                w.clear_source()
            w._source_input(paste(RAW))
            w._save_review_choice(B, "mask")
            self.assert_unknown(store.current(), token)
            w._save_review_choice(A, "mask")
            self.assertEqual(manual(store.current(), A["value"])["token"], token)
        finally:
            w.close()

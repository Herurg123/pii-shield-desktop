"""19.07: независимая политика выдачи и отказ при неопределённости."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from PySide6.QtWidgets import QApplication, QMessageBox
from pii_shield_windows.engine import ScopedDocsMaskedProbe, EngineIssue, fingerprint, load_document
from pii_shield_windows.manual_review import effective_analysis, set_decision
from pii_shield_windows.delivery import prepare_masked, save_masked_delivery, LOCAL_MASK, TEST_ONLY_NOTICE
from pii_shield_windows.clipboard_views import masked_clipboard
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.ui import MainWindow


def paste(text):
    return {"text": text, "sha256": fingerprint(text.encode("utf-8")), "format": ".paste", "path": ""}


class DeliveryPolicy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.engine = ScopedDocsMaskedProbe()

    def tearDown(self):
        self.temp.cleanup()

    def project(self, source):
        return {"id": "p", "source": source, "analysis": self.engine.scan("p", source)}

    def test_basic_clean_is_not_external_approval(self):
        p = self.project(paste("Почта: sample@example.test"))
        d = prepare_masked(p, self.engine)
        self.assertTrue(d.eligible)
        self.assertFalse(d.external_allowed)
        store = PortableStore(self.root / "vault", "synthetic-password")
        w = MainWindow(store)
        try:
            w.create_project("Синтетика")
            w._source_input(paste("Почта: sample@example.test"))
            with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.No) as question:
                w.copy_masked()
                self.assertIn(TEST_ONLY_NOTICE, question.call_args.args[2])
        finally:
            w.close()

    def test_ignored_and_manual_decisions_force_local(self):
        p = self.project(paste("Почта: sample@example.test. код 12345678; альфа"))
        issue = next(x for x in effective_analysis(p)[1] if x["value"] == "12345678")
        p = set_decision(p, issue, "ignore")
        p = set_decision(p, {"kind": "manual:selection", "value": "альфа"}, "mask")
        d = prepare_masked(p, self.engine)
        self.assertFalse(d.eligible)
        self.assertFalse(d.external_allowed)
        self.assertTrue(any("игнорировано 1" in w for w in d.warnings))
        self.assertTrue(any("обезличено 1" in w for w in d.warnings))
        messages = []
        plain, html = masked_clipboard(p, self.engine, d, local=False,warnings_out=messages)
        self.assertNotIn(LOCAL_MASK, plain)
        self.assertNotIn(LOCAL_MASK, html)
        self.assertNotIn("игнорировано 1", plain)
        self.assertIn(LOCAL_MASK,messages)
        self.assertTrue(any("игнорировано 1" in x for x in messages))
        with self.assertRaises(EngineIssue):
            save_masked_delivery(p, self.engine, self.root / "out.txt", self.root / "vault", d)

    def test_roundtrip_error_blocks_even_local(self):
        p = self.project(paste("Почта: sample@example.test"))
        with patch("pii_shield_windows.delivery._check_exact_roundtrip", side_effect=EngineIssue("synthetic")):
            with self.assertRaisesRegex(EngineIssue, "Выдача заблокирована"):
                prepare_masked(p, self.engine)

    def test_source_change_after_stage_write_blocks_publish(self):
        path = self.root / "source.txt"
        path.write_text("Почта: sample@example.test", encoding="utf-8")
        p = self.project(load_document(path))
        d = prepare_masked(p, self.engine)
        from pii_shield_windows.delivery import _write_text
        def changed(*args, **kwargs):
            _write_text(*args, **kwargs)
            path.write_text("Почта: other@example.test", encoding="utf-8")
        target = self.root / "out.txt"
        with patch("pii_shield_windows.delivery._write_text", side_effect=changed):
            with self.assertRaises(EngineIssue):
                save_masked_delivery(p, self.engine, target, self.root / "vault", d)
        self.assertFalse(target.exists())

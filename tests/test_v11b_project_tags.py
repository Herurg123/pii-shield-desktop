"""Регрессии проектной привязки в штатном GUI. Только синтетика."""
import copy
import tempfile
import unittest
from pathlib import Path

from docx import Document
from PySide6.QtWidgets import QApplication
from pii_shield_windows.engine import (
    EngineIssue, PublicDocsMaskedProbe, ScopedDocsMaskedProbe, fingerprint, load_document,
)
from pii_shield_windows.export_guard import checked_test_text
from pii_shield_windows.manual_review import effective_analysis, set_decision, suggestion_for
from pii_shield_windows.entity_merge import set_merge
from pii_shield_windows.formatted_export import save_formatted_mask
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.ui import MainWindow


class ProjectTags(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.engine = ScopedDocsMaskedProbe()

    def tearDown(self):
        self.temp.cleanup()

    def project(self, name="project-a", raw="Почта: sample@example.test", source=None):
        src = source or {"format": ".paste", "path": "", "text": raw, "sha256": fingerprint(raw.encode())}
        return {"id": name, "source": src, "analysis": self.engine.scan(name, src)}

    def test_scoped_reproducible_and_distinct(self):
        a = self.project()
        b = self.project("project-b")
        token = a["analysis"]["entities"][0]["token"]
        self.assertRegex(token, r"^#EMAIL_1#~p[0-9a-f]{24}$")
        self.assertNotEqual(token, b["analysis"]["entities"][0]["token"])
        self.assertEqual(a["analysis"], self.engine.scan(a["id"], a["source"]))
        self.assertIn(token, checked_test_text(a, self.engine))

    def test_correct_wrong_unscoped_and_mutated(self):
        a = self.project()
        b = self.project("project-b", "Почта: other@example.test")
        token = a["analysis"]["entities"][0]["token"]
        good = self.engine.restore(a["id"], a["analysis"], "**" + token + "**")
        self.assertTrue(good["substitutions_ok"])
        self.assertEqual(good["restored"], "**sample@example.test**")
        for bad in (b["analysis"]["entities"][0]["token"], "#EMAIL_1#", token[:-1],
                    token + "a", token + "~Pbad", token.replace("~p", "~P")):
            with self.subTest(bad=bad):
                result = self.engine.restore(a["id"], a["analysis"], bad)
                self.assertFalse(result["substitutions_ok"])
                self.assertNotIn("sample@example.test", result["restored"])

    def test_original_sequential(self):
        p = self.project(raw="sample@example.test; sample@example.test.")
        a, _ = effective_analysis(p)
        a["source_text"] = p["source"]["text"]
        self.assertTrue(self.engine.restore(p["id"], a, "", mode="original")["substitutions_ok"])

    def test_legacy_read_only(self):
        p = self.project()
        a = PublicDocsMaskedProbe().scan(p["id"], p["source"])
        result = self.engine.restore(p["id"], a, "#EMAIL_1#")
        self.assertTrue(result["substitutions_ok"])
        self.assertTrue(any("Старые псевдонимы" in x for x in result["notes"]))
        p["analysis"] = a
        with self.assertRaises(EngineIssue):
            checked_test_text(p, self.engine)

    def test_scope_removed_or_tampered_in_vault(self):
        p = self.project()
        for bad in (None, "0"*24):
            q = copy.deepcopy(p)
            q["analysis"]["vault"]["meta"]["tag_scope_v1"] = bad
            with self.assertRaises(EngineIssue):
                self.engine.restore(q["id"], q["analysis"], "#EMAIL_1#")
            with self.assertRaises(EngineIssue):
                effective_analysis(q)

    def test_manual_scoped_and_merge(self):
        p = self.project(raw='ООО «Маяк»; ООО «Маячок»; секретное слово.')
        issue = {"kind": "manual:selection", "value": "секретное слово"}
        proposal = suggestion_for(p, issue)
        q = set_decision(p, issue, "mask")
        a, _ = effective_analysis(q)
        self.assertEqual(proposal, "CUSTOM (номер при подтверждении)")
        manual = next(e for e in a["entities"] if e.get("manual"))
        self.assertIn(manual["token"], a["masked"])
        self.assertTrue(self.engine.restore(q["id"], a, manual["token"])["substitutions_ok"])
        self.assertEqual(self.engine.restore(q["id"], a, manual["token"])["restored"], issue["value"])
        org = [e for e in a["entities"] if e["label"] == "ORG"]
        q = set_merge(q, org[1]["key"], org[0]["key"])
        a, _ = effective_analysis(q)
        self.assertEqual(a["masked"].count(org[0]["token"]), 2)
        self.assertTrue(self.engine.restore(q["id"], a, org[1]["token"])["substitutions_ok"])

    def test_docx_replay_and_output(self):
        path = self.root / "source.docx"
        doc = Document()
        doc.add_paragraph("Почта: sample@example.test")
        doc.save(path)
        p = self.project(source=load_document(path))
        target = self.root / "masked.docx"
        save_formatted_mask(p, self.engine, target, self.root / "vault")
        self.assertIn(p["analysis"]["entities"][0]["token"], Document(target).paragraphs[0].text)

    def test_default_gui_and_reopen(self):
        store = PortableStore(self.root / "store", "synthetic-password")
        window = MainWindow(store)
        try:
            window.create_project("Синтетика")
            raw = "Почта: sample@example.test"
            window._source_input({"format": ".paste", "path": "", "text": raw, "sha256": fingerprint(raw.encode())})
            token = store.current()["analysis"]["entities"][0]["token"]
            self.assertIn("~p", token)
        finally:
            window.close()
        reopened = PortableStore(self.root / "store", "synthetic-password")
        self.assertEqual(reopened.current()["analysis"]["entities"][0]["token"], token)
        self.assertTrue(self.engine.restore(reopened.current()["id"], reopened.current()["analysis"], token)["substitutions_ok"])

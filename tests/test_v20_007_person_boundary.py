"""Обязательный контракт Stage30C в GUI. Только синтетический DOCX."""
import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from docx import Document
from docx.enum.text import WD_BREAK
from pii_shield_windows.engine import EngineIssue, ScopedDocsMaskedProbe, load_document
from pii_shield_windows.manual_review import effective_analysis, set_decision
from pii_shield_windows.review import PERSON_BOUNDARY
from pii_shield_windows.delivery import prepare_masked


class PersonBoundary(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "synthetic.docx"
        doc = Document()
        p = doc.add_paragraph()
        p.add_run("ФИО: УСЛОВНОВ ")
        p.add_run().add_break(WD_BREAK.PAGE)
        p.add_run("ИВАН ПЕТРОВИЧ")
        doc.add_paragraph("Почта: sample@example.test")
        doc.save(self.path)
        self.source = load_document(self.path)
        self.engine = ScopedDocsMaskedProbe()
        self.p = {"id":"p","source":self.source,"analysis":self.engine.scan("p",self.source)}
        self.assertTrue(any(x["kind"] == PERSON_BOUNDARY for x in self.p["analysis"]["boundary_residual"]))

    def findings(self, p):
        return [x for x in effective_analysis(p)[1] if x["kind"] == PERSON_BOUNDARY]

    def hide(self, p, word):
        return set_decision(p, {"kind":"manual:selection","value":word}, "mask")

    def test_exact_review_and_no_ignore(self):
        before = copy.deepcopy(self.p)
        findings = self.findings(self.p)
        self.assertTrue(findings)
        self.assertTrue(any(f["navigation"] for f in findings))
        for f in findings:
            self.assertTrue(f["structural"])
            self.assertFalse(f["replaceable"])
            with self.assertRaises(EngineIssue):
                set_decision(self.p,f,"ignore")
        with self.assertRaises(EngineIssue):
            self.hide(self.p,"УСЛОВНОВ ИВАН")
        p = self.hide(self.p,"УСЛОВНОВ")
        self.assertTrue(self.findings(p))
        p = self.hide(p,"ИВАН")
        self.assertTrue(self.findings(p))
        p = self.hide(p,"ПЕТРОВИЧ")
        self.assertEqual(self.findings(p),[])
        effective, _ = effective_analysis(p)
        self.assertEqual(self.engine.restore("p",effective,effective["masked"],mode="original")["restored"],self.source["text"])
        self.assertFalse(prepare_masked(p,self.engine).external_allowed)
        self.assertEqual(self.p,before)

    def test_missing_source_and_engine_error_keep_evidence(self):
        p = self.hide(self.p,"УСЛОВНОВ")
        p = self.hide(p,"ИВАН")
        p = self.hide(p,"ПЕТРОВИЧ")
        self.assertFalse(self.findings(p))
        with patch("pii_shield.recheck_person_boundaries",side_effect=ValueError("synthetic")):
            self.assertTrue(self.findings(p))
        self.path.unlink()
        self.assertTrue(self.findings(p))

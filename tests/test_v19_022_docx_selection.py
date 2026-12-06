"""Синтетические регрессии границ DOCX и сохранённой частичной маски."""
import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from docx import Document
from pii_shield import Vault, MaskConfig
from pii_shield_windows.engine import (
    EngineIssue, ScopedDocsMaskedProbe, STAGE27_SCOPED_ADAPTER, load_document,
)
from pii_shield_windows.manual_review import (
    effective_analysis, mask_block_reason, set_decision,
)
from pii_shield_windows.formatted_export import _check_exact_roundtrip


class DocxSelection(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "source.docx"
        doc = Document()
        doc.add_paragraph("Alpha note Omega part")
        doc.add_paragraph("Ordinary field")
        doc.save(self.path)
        self.source = load_document(self.path)
        self.engine = ScopedDocsMaskedProbe()
        self.project = {"id": "test-docx-guard", "source": self.source,
                        "analysis": self.engine.scan("test-docx-guard", self.source)}

    def test_cross_unit_finding_cannot_reserve_token(self):
        before = copy.deepcopy(self.project)
        text = self.project["analysis"]["masked"]
        value = "Omega part\nOrdinary field"
        issue = {"kind": "paranoid:address-field", "value": value,
                 "position": text.index(value), "length": len(value), "replaceable": True}
        with patch("pii_shield_windows.manual_review.inspect_project_mask", return_value=[issue]):
            with self.assertRaisesRegex(EngineIssue, "границу абзаца или ячейки DOCX"):
                set_decision(self.project, issue, "mask")
        self.assertEqual(self.project, before)

    def test_saved_partial_address_keeps_old_token_and_roundtrip(self):
        p = self.project
        # Намеренно создаём синтетический исторический снимок, не утверждая,
        # что текущий детектор выдаёт именно такую маску.
        base = p["analysis"]
        vault = Vault(style=MaskConfig().style)
        vault.meta = dict(base["vault"]["meta"])
        vault.meta["adapter"] = STAGE27_SCOPED_ADAPTER
        token = vault.assign("ADDRESS", "Omega part")
        key, ent = next(iter(vault.entities.items()))
        base.update(masked=self.source["text"].replace("Omega part", token),
                    vault=vault.to_dict(),
                    engine_adapter=STAGE27_SCOPED_ADAPTER,
                    entities=[{"key": key, "label": ent.label, "value": ent.canonical,
                               "token": token, "count": ent.count}])
        before = copy.deepcopy(p)
        effective, _ = effective_analysis(p)
        self.assertEqual(effective["masked"], base["masked"])
        broad = {"kind": "paranoid:address-field", "value": effective["masked"]}
        self.assertIn("частично", mask_block_reason(effective["masked"], broad))
        updated = set_decision(p, {"kind": "manual:selection", "value": "Alpha note"}, "mask")
        result, _ = effective_analysis(updated)
        self.assertEqual(p, before)
        self.assertIn(token, result["masked"])
        self.assertNotIn("Alpha note", result["masked"])
        self.assertIn("\nOrdinary field", result["masked"])
        new_vault = Vault.from_dict(result["vault"])
        self.assertEqual(new_vault.rendered(key), token)
        _check_exact_roundtrip([self.source["text"]], [result["masked"]], new_vault)

    def test_missing_docx_structure_fails_closed(self):
        p = copy.deepcopy(self.project)
        p["source"].pop("units")
        before = copy.deepcopy(p)
        with self.assertRaisesRegex(EngineIssue, "Не подтверждены исходные абзацы"):
            set_decision(p, {"kind": "manual:selection", "value": "Alpha note"}, "mask")
        self.assertEqual(p, before)

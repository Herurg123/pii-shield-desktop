"""Ручная замена произвольного выделения, с проверкой исходных границ."""
import unittest
from pii_shield import Vault, unmask_text
from pii_shield_windows.engine import EngineIssue, PublicDocsMaskedProbe, fingerprint
from pii_shield_windows.manual_review import effective_analysis, set_decision
from pii_shield_windows.text_coordinates import raw_selection


class ManualSelectionTests(unittest.TestCase):
    def test_exact_value_repeated_and_word_boundaries(self):
        raw = "Объект Ясень. Ещё Ясень. Не Ясенькино."
        source = {"format": ".paste", "text": raw, "path": "", "sha256": fingerprint(raw.encode())}
        engine = PublicDocsMaskedProbe()
        project = {"id": "synthetic-v10", "source": source,
                   "analysis": engine.scan("synthetic-v10", source)}
        new = set_decision(project, {"kind": "manual:selection", "value": "Ясень"}, "mask")
        effective, _ = effective_analysis(new)
        self.assertEqual(effective["masked"].count("#CUSTOM_1#"), 2)
        self.assertIn("Ясенькино", effective["masked"])
        restored, unknown = unmask_text(effective["masked"], Vault.from_dict(effective["vault"]), mode="sequential")
        self.assertFalse(unknown)
        self.assertEqual(restored, raw)
        with self.assertRaises(EngineIssue):
            set_decision(new, {"kind":"manual:selection", "value":"CUSTOM_1"}, "mask")

    def test_unicode_raw_selection(self):
        raw = "😀\r\nА\u00a0Б"
        displayed = "😀\nА Б"
        self.assertEqual(raw_selection(raw, displayed, 3, 6), "А\u00a0Б")
        with self.assertRaises(ValueError):
            raw_selection(raw, displayed, 1, 2)

    def test_no_multiline_selection(self):
        raw = "Строка\nТест"
        source = {"format": ".paste", "text": raw, "path": "", "sha256": fingerprint(raw.encode())}
        engine = PublicDocsMaskedProbe()
        project = {"id":"p", "source":source, "analysis":engine.scan("p",source)}
        with self.assertRaises(EngineIssue):
            set_decision(project, {"kind":"manual:selection","value":raw}, "mask")

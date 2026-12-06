"""Проверка обратимого ручного слоя и решений пользователя."""
import copy
import unittest

from pii_shield import Vault, unmask_text
from pii_shield_windows.engine import EngineIssue, PublicDocsMaskedProbe, fingerprint
from pii_shield_windows.manual_review import (
    effective_analysis, set_decision, suggestion_for, suggested_label
)


class ManualReviewTests(unittest.TestCase):
    def setUp(self):
        self.engine = PublicDocsMaskedProbe()
        self.original = (
            "Почта: tester@example.test, код 2200 0011 1178 1325.\n"
            "Еще раз запись 2200 0011 1178 1325. Лицензия № ЛС30015747 16821Н."
        )
        source = {"text": self.original, "sha256": fingerprint(self.original.encode()),
                  "path":"", "format":".paste"}
        self.project = {"id":"synthetic", "source":source,
                        "analysis":self.engine.scan("synthetic", source)}

    def _card_issue(self, project=None):
        _, issues = effective_analysis(project or self.project)
        return next(x for x in issues if x["kind"] == "card-like:unchecked")

    def test_ignore_keeps_issue_and_persists_decision(self):
        issue=self._card_issue()
        new=set_decision(self.project,issue,"ignore")
        masked, issues=effective_analysis(new)
        self.assertEqual(len(new["review_decisions"]),1)
        self.assertTrue(any(x.get("ignored") for x in issues))
        self.assertIn("2200 0011 1178 1325",masked["masked"])

    def test_mask_removes_card_and_creates_unique_reversible_vault(self):
        issue=self._card_issue()
        self.assertFalse(issue["replaceable"])
        with self.assertRaises(EngineIssue):
            set_decision(self.project,issue,"mask")
        selection={"kind":"manual:selection","value":issue["value"]}
        suggested=suggestion_for(self.project,selection)
        new=set_decision(self.project,selection,"mask")
        masked, issues=effective_analysis(new)
        self.assertIn(suggested,masked["masked"])
        self.assertNotIn("2200 0011 1178 1325",masked["masked"])
        self.assertFalse(any(x["kind"]=="card-like:unchecked" for x in issues))
        self.assertTrue(any(e.get("manual") for e in masked["entities"]))
        vault=Vault.from_dict(masked["vault"])
        restored,unknown=unmask_text(masked["masked"],vault,mode="sequential")
        self.assertEqual(unknown,[])
        self.assertEqual(restored,self.original)

    def test_accept_after_ignore_updates_single_record(self):
        ignored=set_decision(self.project,self._card_issue(),"ignore")
        issue=self._card_issue(ignored)
        with self.assertRaises(EngineIssue):
            set_decision(ignored,issue,"mask")
        accepted=set_decision(ignored,{"kind":"manual:selection","value":issue["value"]},"mask")
        self.assertEqual(len(accepted["review_decisions"]),2)
        self.assertEqual(accepted["review_decisions"][-1]["action"],"mask")
        self.assertNotIn(issue["value"],effective_analysis(accepted)[0]["masked"])

    def test_forged_or_stale_issue_rejected(self):
        with self.assertRaises(EngineIssue):
            set_decision(self.project,{"kind":"EMAIL","value":"absent@example.test"},"mask")

    def test_other_project_vault_rejected(self):
        other=copy.deepcopy(self.project)
        other["id"]="foreign"
        with self.assertRaises(EngineIssue):
            effective_analysis(other)

    def test_manual_decision_is_stable_after_json_roundtrip(self):
        import json
        project=set_decision(self.project,{"kind":"manual:selection","value":self._card_issue()["value"]},"mask")
        project=json.loads(json.dumps(project))
        a,_=effective_analysis(project)
        b,_=effective_analysis(project)
        self.assertEqual(a["masked"],b["masked"])
        self.assertEqual(a["vault"],b["vault"])

    def test_historical_card_decision_replays_exact_old_tag(self):
        old=copy.deepcopy(self.project)
        old["review_decisions"]=[{"kind":"card-like:unchecked","value":self._card_issue()["value"],"action":"mask"}]
        before=copy.deepcopy(old)
        analysis,_=effective_analysis(old)
        self.assertEqual(analysis["masked"].count("#CARD_1#"),2)
        self.assertEqual(unmask_text(analysis["masked"],Vault.from_dict(analysis["vault"]),mode="sequential"),(self.original,[]))
        self.assertEqual(old,before)

    def test_guess_labels(self):
        self.assertEqual(suggested_label("card-like:unchecked"),"CARD")
        self.assertEqual(suggested_label("paranoid:long-digit-run"),"DOCNUM")


if __name__ == "__main__":
    unittest.main()

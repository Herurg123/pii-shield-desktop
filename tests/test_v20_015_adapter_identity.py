"""Проверка текущего и исторических идентификаторов движка без Qt."""
import copy
import hashlib
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from pii_shield_windows import adapter_identity as identity


class SourcePreviewIdentity(unittest.TestCase):
    def test_current_identity(self):
        for value, scoped in ((identity.CURRENT, False), (identity.CURRENT_SCOPED, True)):
            self.assertTrue(identity.is_current(value))
            self.assertTrue(identity.is_readable(value))
            self.assertEqual(identity.is_scoped(value), scoped)
            self.assertTrue(identity.is_strict_manual(value))

    def test_old_preview_is_readable_not_current(self):
        for value, scoped in (("pii-shield-core-0.1.0rc5-v1", False),
                              ("pii-shield-core-0.1.0rc5-v1-scope-v1", True),
                              ("pii-shield-core-stage29g-v1", False),
                              ("pii-shield-core-stage29g-v1-scope-v1", True)):
            self.assertTrue(identity.is_readable(value))
            self.assertFalse(identity.is_current(value))
            self.assertEqual(identity.is_scoped(value), scoped)
            self.assertTrue(identity.is_strict_manual(value))

    def test_unknown_and_modified_values_fail_closed(self):
        for value in (None, {}, "", "pii-shield-core-unknown-v1",
                      identity.CURRENT + " ", identity.CURRENT_SCOPED.upper(),
                      identity.CURRENT + "-scope-v2"):
            self.assertFalse(identity.is_current(value))
            self.assertFalse(identity.is_readable(value))
            self.assertFalse(identity.is_scoped(value))
            self.assertFalse(identity.is_strict_manual(value))


class PersonReviewIdentity(unittest.TestCase):
    """Проверка фактического барьера person_review на синтетическом проекте."""

    def _project(self, adapter, scoped=False):
        from pii_shield_windows.engine import project_scope
        source = {"sha256": "a" * 64, "format": "txt", "text": "synthetic"}
        meta = {"project_id": "synthetic-project", "source_sha256": source["sha256"],
                "adapter": adapter, "engine_commit": "synthetic"}
        if scoped:
            meta["tag_scope_v1"] = project_scope(meta["project_id"], meta["source_sha256"])
        analysis = {"project_id": meta["project_id"], "source_sha256": source["sha256"],
                    "format": source["format"], "engine_adapter": adapter,
                    "engine_commit": "synthetic", "vault": {"meta": meta},
                    "masked": "synthetic"}
        return {"id": meta["project_id"], "source": source, "analysis": analysis}

    def _check(self, project, accepted):
        from pii_shield_windows import person_review
        from pii_shield_windows.engine import EngineIssue
        original = copy.deepcopy(project)
        with (
            patch("pii_shield_windows.delivery._fresh_record", side_effect=lambda x: x),
            patch.object(person_review.Vault, "from_dict",
                         side_effect=lambda x: SimpleNamespace(meta=x["meta"])),
            patch.object(person_review, "_check_exact_roundtrip") as roundtrip,
            patch.object(person_review, "effective_analysis",
                         return_value=(project["analysis"], None)) as effective,
        ):
            if accepted:
                vault, analysis, result = person_review._validated(project, None)
                self.assertEqual(vault.meta, project["analysis"]["vault"]["meta"])
                self.assertEqual(analysis, project["analysis"])
                self.assertIsNone(result)
                self.assertEqual(roundtrip.call_count, 2)
                effective.assert_called_once()
            else:
                with self.assertRaises(EngineIssue):
                    person_review._validated(project, None)
                effective.assert_not_called()
                roundtrip.assert_not_called()
        self.assertEqual(project, original)

    def test_import_and_current(self):
        for value, scoped in ((identity.CURRENT, False), (identity.CURRENT_SCOPED, True)):
            with self.subTest(scoped=scoped):
                self._check(self._project(value, scoped), True)

    def test_previous_public_adapters(self):
        for value, scoped in (
            (identity.PUBLIC_LEGACY, False),
            ("pii-shield-core-0.1.0rc5-v1", False),
            ("pii-shield-core-0.1.0rc5-v1-scope-v1", True),
            ("pii-shield-core-stage29g-v1", False),
            ("pii-shield-core-stage29g-v1-scope-v1", True),
        ):
            with self.subTest(scoped=scoped):
                self._check(self._project(value, scoped), True)

    def test_historical_hash_branch(self):
        value = "synthetic-historical-adapter"
        digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
        with patch.dict(identity._HISTORICAL, {digest: ("synthetic", False, False)}):
            self._check(self._project(value), True)
            self._check(self._project(value + " "), False)

    def test_unknown_values_fail_closed(self):
        for value in (None, {}, [], 17, "", identity.CURRENT + " ",
                      identity.CURRENT.upper(), identity.CURRENT + "-scope-v2",
                      "a" * 161, "\ud800"):
            with self.subTest(value=repr(value)):
                self._check(self._project(value), False)

    def test_wrong_scope_fails_closed(self):
        project = self._project(identity.CURRENT_SCOPED, True)
        project["analysis"]["vault"]["meta"]["tag_scope_v1"] = "0" * 24
        self._check(project, False)

    def test_wrong_binding_fails_closed(self):
        project = self._project(identity.CURRENT)
        project["analysis"]["vault"]["meta"]["source_sha256"] = "b" * 64
        self._check(project, False)


if __name__ == "__main__":
    unittest.main()

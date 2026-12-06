import unittest

from pii_shield_windows.demo import SyntheticDemoAdapter
from pii_shield_windows.model import DemoProjectRegistry, Origin, ScanEvidence, evaluate_export


def good_evidence() -> ScanEvidence:
    return ScanEvidence(
        project_id="project-a",
        origin=Origin.ENGINE,
        clean=True,
        engine_export_allowed=True,
        vault_durable=True,
        project_binding_verified=True,
        checks_complete=True,
    )


class ExportGuardTests(unittest.TestCase):
    def test_missing_result_blocks(self):
        self.assertFalse(evaluate_export(None, "project-a").allowed)

    def test_demo_cannot_be_exported_even_if_all_flags_true(self):
        fake = ScanEvidence(**{**good_evidence().__dict__, "origin": Origin.DEMO})
        self.assertFalse(evaluate_export(fake, "project-a").allowed)

    def test_wrong_project_blocks(self):
        self.assertFalse(evaluate_export(good_evidence(), "project-b").allowed)

    def test_each_incomplete_safety_condition_blocks(self):
        for key, value in (
            ("clean", False),
            ("engine_export_allowed", False),
            ("vault_durable", False),
            ("project_binding_verified", False),
            ("checks_complete", False),
            ("warnings", ("Подозрительный фрагмент",)),
            ("errors", ("Ошибка проверки",)),
        ):
            with self.subTest(condition=key):
                altered = ScanEvidence(**{**good_evidence().__dict__, key: value})
                self.assertFalse(evaluate_export(altered, "project-a").allowed)

    def test_future_real_mode_requires_separate_engine_recheck(self):
        result = evaluate_export(good_evidence(), "project-a")
        self.assertTrue(result.allowed)
        self.assertIn("повторная проверка движком", result.reason)

    def test_demo_adapter_never_exports(self):
        demo = SyntheticDemoAdapter()
        with self.assertRaises(PermissionError):
            demo.export("example")

    def test_demo_scan_fails_closed(self):
        registry = DemoProjectRegistry()
        project = registry.create()
        result = SyntheticDemoAdapter().scan_example(project.project_id)
        self.assertIs(result.origin, Origin.DEMO)
        self.assertFalse(result.clean)
        self.assertFalse(evaluate_export(result, project.project_id).allowed)

    def test_projects_get_distinct_ids(self):
        registry = DemoProjectRegistry()
        first, second = registry.create(), registry.create()
        self.assertNotEqual(first.project_id, second.project_id)


if __name__ == "__main__":
    unittest.main()

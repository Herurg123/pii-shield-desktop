"""Проверка новых идентификаторов исходного RC5 без Qt."""
import unittest
from pii_shield_windows import adapter_identity as identity


class SourcePreviewIdentity(unittest.TestCase):
    def test_current_rc5(self):
        for value, scoped in ((identity.CURRENT, False), (identity.CURRENT_SCOPED, True)):
            self.assertTrue(identity.is_current(value))
            self.assertTrue(identity.is_readable(value))
            self.assertEqual(identity.is_scoped(value), scoped)
            self.assertTrue(identity.is_strict_manual(value))

    def test_old_preview_is_readable_not_current(self):
        for value, scoped in (("pii-shield-core-stage29g-v1", False),
                              ("pii-shield-core-stage29g-v1-scope-v1", True)):
            self.assertTrue(identity.is_readable(value))
            self.assertFalse(identity.is_current(value))
            self.assertEqual(identity.is_scoped(value), scoped)
            self.assertTrue(identity.is_strict_manual(value))

    def test_unknown_and_modified_values_fail_closed(self):
        for value in (None, {}, "", "pii-shield-core-0.1.0rc6-v1",
                      identity.CURRENT + " ", identity.CURRENT_SCOPED.upper(),
                      identity.CURRENT + "-scope-v2"):
            self.assertFalse(identity.is_current(value))
            self.assertFalse(identity.is_readable(value))
            self.assertFalse(identity.is_scoped(value))
            self.assertFalse(identity.is_strict_manual(value))


if __name__ == "__main__":
    unittest.main()

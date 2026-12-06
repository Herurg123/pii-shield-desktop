"""Синтетические проверки фильтра, не выводящие проверяемые значения."""
import unittest
from check_tracked_safety import scan


class TrackedSafety(unittest.TestCase):
    def check(self, path, reason, raw=b"test", mode="100644"):
        self.assertIn(reason, scan([(mode, path, raw)])["failures"])

    def test_allowed(self):
        self.assertEqual(scan([("100644", "src/a.py", b"x = 1")])["status"],
                         "TRACKED_FILTER_PASS_NOT_RELEASE_APPROVAL")

    def test_local_files(self):
        for path in ("PII-Shield-Data/a", "a.pii", "x/writer.lock", "x/.env.local", "db.sqlite",
                     "x.backup.1", "secrets/test.txt", "client.docx", "x/a.zip"):
            with self.subTest(path=path):
                self.check(path, "local_data")

    def test_invalid_paths(self):
        for path in ("../a", "C:/a", "a\\b", "a//b", "a/CON.txt", "a/x.", "a/ x ", "x/../y"):
            self.check(path, "path")

    def test_case_alias_and_conflict(self):
        for paths in (("a/b.py", "A/c.py"), ("a", "a/b.py"), ("a.py", "A.PY")):
            self.assertIn("path_collision", scan([("100644", p, b"ok") for p in paths])["failures"])

    def test_symlink_and_gitlink(self):
        for mode in ("120000", "160000", "conflict"):
            self.check("x", "file_type", mode=mode)

    def test_binary(self):
        self.check("a.bin", "unknown_binary", b"\xff")
        self.check("a.txt", "unknown_binary", b"x\x00y")
        self.check("src/pii_shield_windows/assets/pii_shield.ico", "unknown_binary", b"not icon")

    def test_secret_values_not_reported(self):
        for raw in (b"gh" + b"p_" + b"z" * 40, b"github_" + b"pat_" + b"z" * 50,
                    b"sk-" + b"z" * 40, b"-----BEGIN " + b"PRIVATE KEY-----"):
            result = scan([("100644", "a.txt", raw)])
            self.assertIn("secret_pattern", result["failures"])
            self.assertNotIn(raw.decode(), str(result))


if __name__ == "__main__":
    unittest.main()

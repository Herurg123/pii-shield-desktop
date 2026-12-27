"""Метаданные EXE берутся из текущего адаптера и проверенного снимка."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "gui_windows_version_info", ROOT / "scripts/windows_version_info.py")
metadata = importlib.util.module_from_spec(spec)
spec.loader.exec_module(metadata)


class ExeVersion(unittest.TestCase):
    def test_current_product_version(self):
        from pii_shield_windows import __version__
        from pii_shield_windows.engine import ScopedDocsMaskedProbe
        manifest = json.loads((ROOT / "docs/ENGINE_SNAPSHOT.json").read_text(encoding="utf-8"))
        if manifest.get("status", "").startswith("PRELIMINARY_"):
            with self.assertRaises(ValueError):
                metadata.expected()
            self.fail("Итоговый движок ещё не зафиксирован; EXE не допущен к сборке.")
        numbers, fields = metadata.expected()
        self.assertEqual(numbers, tuple(map(int, __version__.split("."))) + (0,))
        self.assertEqual(fields["FileVersion"], __version__)
        self.assertEqual(fields["OriginalFilename"], f"PII-Shield-v{__version__}.exe")
        stage = ScopedDocsMaskedProbe.version.split(" (")[0].removeprefix("pii-shield-core ")
        self.assertEqual(fields["ProductVersion"], f"{__version__} | {stage}")
        self.assertNotIn(ScopedDocsMaskedProbe.engine_commit[:8], fields["ProductVersion"])
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "version.txt"
            metadata.generate(out)
            self.assertIn(repr(fields["ProductVersion"]), out.read_text(encoding="utf-8"))

    def test_mismatch_and_unconfirmed_stage_fail_closed(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            adapter = root / "src/pii_shield_windows/engine.py"
            adapter.parent.mkdir(parents=True)
            manifest = root / "docs/ENGINE_SNAPSHOT.json"
            manifest.parent.mkdir()
            sha = "sha256:" + "a" * 64
            manifest.write_text(json.dumps({"engine_identity": sha, "core_version": "9.9.9rc1"}), encoding="utf-8")
            def source(version, commit):
                adapter.write_text("class PublicDocsMaskedProbe:\n"
                                   f"    version = {version!r}\n"
                                   f"    engine_commit = {commit!r}\n", encoding="utf-8")
            with patch.object(metadata, "ROOT", root):
                source("pii-shield-core 9.9.9rc1", sha)
                self.assertEqual(metadata.engine_stage(), "9.9.9rc1")
                for version, commit in [
                    ("pii-shield-core 9.9.9rc1", "sha256:" + "b" * 64),
                    ("pii-shield-core 9.9.9rc2", sha),
                    ("unknown engine", sha),
                ]:
                    source(version, commit)
                    with self.assertRaises(ValueError):
                        metadata.engine_stage()

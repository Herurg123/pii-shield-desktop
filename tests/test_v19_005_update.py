"""19.05: сохранность схемы 2, обновление в отдельный каталог, откат."""
import copy
import tempfile
import unittest
from pathlib import Path
from pii_shield_windows.engine import ScopedDocsMaskedProbe, fingerprint
from pii_shield_windows.manual_review import effective_analysis, set_decision
from pii_shield_windows.portable import PortableStore, StorageError, recover_missing_primary, _decrypt


class SafeUpgrade(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.old = PortableStore(self.root / "old", "old-password")
        key = self.old.add_project("Синтетика")
        text = "Почта: sample@example.test. альфа бета"
        source = {"format": ".paste", "path": "", "text": text, "sha256": fingerprint(text.encode("utf-8"))}
        analysis = ScopedDocsMaskedProbe().scan(key, source)
        # Историческая схема 2: ручное решение без постоянного реестра.
        self.old.mutate(lambda s: s["projects"][0].update(source=source, analysis=analysis,
                        review_decisions=[{"kind": "manual:selection", "value": "альфа", "action": "mask"}]))

    def tearDown(self):
        self.temp.cleanup()

    def test_import_old_schema_into_fresh_installation(self):
        self.assertEqual(self.old.state["schema"], 2)
        old_state = self.old.snapshot()
        old_mask = effective_analysis(self.old.current())[0]
        archive = self.root / "migration.pii"
        self.old.backup(archive)
        raw = archive.read_bytes()
        new = PortableStore(self.root / "new", "new-password")
        new.restore_backup(archive, archive_password="old-password")
        self.assertEqual(new.state["schema"], 3)
        self.assertEqual(effective_analysis(new.current())[0]["masked"], old_mask["masked"])
        self.assertEqual(effective_analysis(new.current())[0]["vault"], old_mask["vault"])
        self.assertEqual(archive.read_bytes(), raw)
        self.assertEqual(self.old.snapshot(), old_state)
        self.assertEqual(PortableStore(self.root / "old", "old-password").snapshot(), old_state)
        self.assertEqual(PortableStore(self.root / "new", "new-password").snapshot(), new.snapshot())
        with self.assertRaises(StorageError):
            PortableStore(self.root / "new", "old-password")

    def test_recover_missing_primary_preserves_previous(self):
        self.old.rename(self.old.current()["id"], "Новое имя")
        previous = self.old.backup_path.read_bytes()
        state = _decrypt(previous, "old-password")[0]
        self.old.path.unlink()
        with self.assertRaises(StorageError):
            recover_missing_primary(self.old.root, "wrong-password")
        self.assertFalse(self.old.path.exists())
        recover_missing_primary(self.old.root, "old-password")
        restored = PortableStore(self.old.root, "old-password")
        self.assertEqual(restored.current()["name"], state["projects"][0]["name"])
        self.assertEqual(effective_analysis(restored.current())[0]["masked"],
                         effective_analysis(state["projects"][0])[0]["masked"])
        self.assertEqual(self.old.backup_path.read_bytes(), previous)
        with self.assertRaises(StorageError):
            recover_missing_primary(self.old.root, "old-password")

    def test_archive_zip_validator(self):
        import sys
        import zipfile
        from pii_shield_windows import __version__
        scripts = Path(__file__).resolve().parents[1] / "scripts"
        sys.path.insert(0, str(scripts))
        try:
            from check_release_zip import check
            from build_readme_pdf import build, ROOT
        finally:
            sys.path.remove(str(scripts))
        pdf = self.root / "README.pdf"
        build(ROOT / "README.md", pdf, __version__)
        valid = {
            f"PII-Shield-v{__version__}.exe": b"synthetic",
            "UPDATE_WINDOWS.txt": b"synthetic",
            "_internal/runtime.dll": b"synthetic",
            "README.pdf": pdf.read_bytes(),
        }
        def archive_with(entries):
            path = self.root / "test.zip"
            with zipfile.ZipFile(path, "w") as archive:
                for name, data in entries.items():
                    archive.writestr(name, data)
            return path
        check(archive_with(valid), __version__)
        invalid = [
            ("missing README", {k: v for k, v in valid.items() if k != "README.pdf"}),
            ("broken PDF", dict(valid, **{"README.pdf": b"not a PDF"})),
            ("private data", dict(valid, **{"PII-Shield-Data/state.pii": b"synthetic"})),
            ("unexpected entry", dict(valid, **{"other.txt": b"synthetic"})),
        ]
        for label, entries in invalid:
            with self.subTest(label=label):
                with self.assertRaises((ValueError, RuntimeError)):
                    check(archive_with(entries), __version__)

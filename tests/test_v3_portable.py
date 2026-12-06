"""Пароль меняется без потери данных и без минимальной длины."""
import tempfile
import unittest
from pathlib import Path

from pii_shield_windows.portable import PortableStore, StorageError


class PasswordRotationTests(unittest.TestCase):
    def test_simple_one_letter_password_works_and_rotates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "portable"
            store = PortableStore(root, "a")
            store.add_project("Синтетический тест")
            self.assertTrue(store.change_password("a", "b"))
            self.assertEqual(store.current()["name"], "Синтетический тест")
            with self.assertRaises(StorageError):
                PortableStore(root, "a")
            loaded = PortableStore(root, "b")
            self.assertEqual(loaded.current()["name"], "Синтетический тест")
            self.assertEqual(store.path.read_bytes()[:20], loaded.path.read_bytes()[:20])
            self.assertEqual(store.backup_path.read_bytes(), loaded.path.read_bytes())

    def test_wrong_old_password_does_not_change_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = PortableStore(root, "old")
            store.add_project("Ничего не меняется")
            before = store.path.read_bytes()
            with self.assertRaises(StorageError):
                store.change_password("wrong", "new")
            self.assertEqual(store.path.read_bytes(), before)
            self.assertEqual(PortableStore(root, "old").current()["name"], "Ничего не меняется")

    def test_blank_password_still_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = PortableStore(Path(tmp), "old")
            with self.assertRaises(StorageError):
                store.change_password("old", "")

    def test_external_backup_keeps_old_password(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "data"
            store = PortableStore(root, "old")
            store.add_project("Синтетика")
            archive = base / "archive.pii"
            store.backup(archive)
            store.change_password("old", "new")
            with self.assertRaises(StorageError):
                store.restore_backup(archive)
            store.rename(store.current()["id"], "Изменено")
            store.restore_backup(archive, archive_password="old")
            self.assertEqual(store.current()["name"], "Синтетика")
            self.assertEqual(PortableStore(root, "new").current()["name"], "Синтетика")
            with self.assertRaises(StorageError):
                PortableStore(root, "old")


if __name__ == "__main__":
    unittest.main()

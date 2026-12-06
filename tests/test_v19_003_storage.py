"""19.03: межпроцессная блокировка и отказ записи устаревшей ревизии."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pii_shield_windows.portable import PortableStore, StorageError, writer_lock, weak_password


class StorageSafety(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_second_writer_process_rejected_and_released(self):
        script = ("from pathlib import Path; import sys\n"
                  "from pii_shield_windows.portable import writer_lock, StorageError\n"
                  "try:\n"
                  "    with writer_lock(Path(sys.argv[1])): pass\n"
                  "except StorageError: sys.exit(7)\n")
        args = [sys.executable, "-c", script, str(self.root)]
        with writer_lock(self.root):
            self.assertEqual(subprocess.run(args, timeout=15).returncode, 7)
        self.assertEqual(subprocess.run(args, timeout=15).returncode, 0)

    def test_writer_after_abnormal_process_exit(self):
        script = ("from pathlib import Path; import sys, os\n"
                  "from pii_shield_windows.portable import writer_lock\n"
                  "with writer_lock(Path(sys.argv[1])): os._exit(0)\n")
        self.assertEqual(subprocess.run([sys.executable, "-c", script, str(self.root)], timeout=15).returncode, 0)
        with writer_lock(self.root):
            pass

    def test_stale_writer_does_not_replace_main_or_previous(self):
        store = PortableStore(self.root, "synthetic-password")
        store.add_project("Первый")
        stale = PortableStore(self.root, "synthetic-password")
        store.add_project("Второй")
        main = store.path.read_bytes()
        previous = store.backup_path.read_bytes()
        snapshot = stale.snapshot()
        with self.assertRaises(StorageError):
            stale.add_project("Не сохранять")
        with self.assertRaises(StorageError):
            stale.change_password("synthetic-password", "another-password")
        self.assertEqual(stale.snapshot(), snapshot)
        self.assertEqual(store.path.read_bytes(), main)
        self.assertEqual(store.backup_path.read_bytes(), previous)

    def test_removed_state_is_not_silently_recreated(self):
        store = PortableStore(self.root, "synthetic-password")
        store.add_project("Синтетика")
        store.path.unlink()
        backup = store.backup_path.read_bytes()
        with self.assertRaises(StorageError):
            store.save()
        with self.assertRaises(StorageError):
            PortableStore(self.root, "synthetic-password")
        self.assertFalse(store.path.exists())
        self.assertEqual(store.backup_path.read_bytes(), backup)

    def test_failed_main_write_preserves_state_and_allows_retry(self):
        store = PortableStore(self.root, "synthetic-password")
        store.add_project("Первый")
        before = store.snapshot()
        raw = store.path.read_bytes()
        from pii_shield_windows.portable import _atomic
        def fail_main(path, data):
            if path == store.path:
                raise OSError("synthetic")
            _atomic(path, data)
        with patch("pii_shield_windows.portable._atomic", side_effect=fail_main):
            with self.assertRaises(OSError):
                store.add_project("Второй")
        self.assertEqual(store.snapshot(), before)
        self.assertEqual(store.path.read_bytes(), raw)
        store.add_project("Второй")
        self.assertEqual(PortableStore(self.root, "synthetic-password").snapshot(), store.snapshot())

    def test_password_advice_does_not_break_existing_archives(self):
        self.assertTrue(weak_password("a"))
        self.assertTrue(weak_password("a"*20))
        self.assertFalse(weak_password("длинная уникальная фраза"))
        store = PortableStore(self.root, "a")
        store.add_project("Синтетика")
        self.assertEqual(PortableStore(self.root, "a").current()["name"], "Синтетика")

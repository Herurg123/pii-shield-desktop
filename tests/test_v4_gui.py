"""GUI v4: путь к файлу и видимость ручной диагностики."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication
from pii_shield_windows.engine import fingerprint, PublicDocsMaskedProbe
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.review import inspect_masked
from pii_shield_windows.ui import MainWindow


class GuiNavigationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = PortableStore(Path(self.tmp.name) / "state", "test")
        self.win = MainWindow(self.store, PublicDocsMaskedProbe())
        self.win.create_project("Синтетика")

    def tearDown(self):
        self.win.close()
        self.tmp.cleanup()

    def test_full_path_is_visible_and_open_button_active(self):
        filename = Path(self.tmp.name) / "synth.txt"
        filename.write_bytes(b"mail: tester@example.test")
        self.win.load_source_path(str(filename))
        self.assertEqual(self.win.source_path.text(), str(filename.resolve()))
        self.assertTrue(self.win.open_source_button.isEnabled())
        with patch("pii_shield_windows.ui.sys.platform", "win32"):
            with patch("pii_shield_windows.ui.subprocess.Popen") as popen:
                self.win.locate_source()
                popen.assert_called_once()
                command = popen.call_args.args[0]
                self.assertEqual(command[0], "explorer.exe")
                self.assertIn("/select,", command)
                self.assertEqual(command[-1], str(filename.resolve()))

    def test_paste_has_no_windows_file_path(self):
        raw = "mail: paste@example.test"
        self.win._source_input({
            "text":raw, "sha256":fingerprint(raw.encode("utf-8")),
            "format":".paste", "path":"",
        })
        self.assertEqual(self.win.source_path.text(), "")
        self.assertFalse(self.win.open_source_button.isEnabled())

    def test_card_warning_is_visible_in_engine_report_text(self):
        raw = "Почта: test@example.test; код 2200 0011 1178 1325."
        self.win._source_input({
            "text":raw, "sha256":fingerprint(raw.encode("utf-8")),
            "format":".paste", "path":"",
        })
        analysis = self.store.current()["analysis"]
        issues = inspect_masked(analysis["masked"])
        self.assertTrue(any(x["kind"]=="card-like:unchecked" for x in issues))

    def test_unverified_copy_is_explicit_and_warns(self):
        from PySide6.QtWidgets import QInputDialog, QMessageBox
        raw = "Почта: test@example.test; код 2200 0011 1178 1325."
        self.win._source_input({
            "text":raw, "sha256":fingerprint(raw.encode("utf-8")),
            "format":".paste", "path":"",
        })
        with patch.object(QInputDialog, "getText", return_value=("РИСК", True)):
            with patch.object(QMessageBox, "information"):
                self.win.copy_unverified()
        copied = QApplication.clipboard().text()
        self.assertIn("НЕПРОВЕРЕННЫЙ ЧЕРНОВИК", copied)
        self.assertIn("2200 0011 1178 1325", copied)

    def test_unverified_copy_rejects_missing_acknowledgement(self):
        from PySide6.QtWidgets import QInputDialog
        raw = "Почта: test@example.test; код 2200 0011 1178 1325."
        self.win._source_input({
            "text":raw, "sha256":fingerprint(raw.encode("utf-8")),
            "format":".paste", "path":"",
        })
        old = QApplication.clipboard().text()
        with patch.object(QInputDialog, "getText", return_value=("нет", True)):
            self.win.copy_unverified()
        self.assertEqual(QApplication.clipboard().text(), old)

    def test_unverified_save_has_warning_in_text(self):
        from PySide6.QtWidgets import QInputDialog, QFileDialog, QMessageBox
        raw = "Почта: test@example.test; код 2200 0011 1178 1325."
        self.win._source_input({
            "text":raw, "sha256":fingerprint(raw.encode("utf-8")),
            "format":".paste", "path":"",
        })
        path = Path(self.tmp.name) / "НЕПРОВЕРЕННЫЙ-ЧЕРНОВИК.txt"
        with patch.object(QInputDialog, "getText", return_value=("РИСК", True)):
            with patch.object(QFileDialog, "getSaveFileName", return_value=(str(path),"TXT")):
                with patch.object(QMessageBox, "information"):
                    self.win.save_unverified()
        self.assertTrue(path.exists())
        content = path.read_text(encoding="utf-8")
        self.assertIn("НЕ ПЕРЕДАВАТЬ", content)
        self.assertIn("2200 0011 1178 1325", content)

    def test_preview_highlights_and_has_diagnostic_list(self):
        from PySide6.QtWidgets import QDialog, QListWidget, QPlainTextEdit
        raw = "Почта: test@example.test; код 2200 0011 1178 1325."
        self.win._source_input({
            "text":raw, "sha256":fingerprint(raw.encode("utf-8")),
            "format":".paste", "path":"",
        })
        captured = {}
        def intercept(dialog):
            editor = dialog.findChildren(QPlainTextEdit)[0]
            captured["highlights"] = len(editor.extraSelections())
            lists = dialog.findChildren(QListWidget)
            captured["entries"] = max((x.count() for x in lists), default=0)
            return 0
        with patch("pii_shield_windows.ui.QDialog.exec", intercept):
            self.win.preview_masked()
        self.assertGreater(captured["highlights"], 0)
        self.assertGreater(captured["entries"], 0)


if __name__ == "__main__":
    unittest.main()

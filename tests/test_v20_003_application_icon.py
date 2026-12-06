"""Утверждённая иконка приложения: ресурс и реальный GUI."""
import tempfile
import unittest
from pathlib import Path

from PySide6.QtWidgets import QApplication
from pii_shield_windows.app_icon import application_icon, icon_resource_ok, ICON_SIZES
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.ui import MainWindow


class ApplicationIconTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_exact_multiresolution_icon(self):
        self.assertTrue(icon_resource_ok())
        icon = application_icon()
        self.assertFalse(icon.isNull())
        for size in ICON_SIZES:
            with self.subTest(size=size):
                self.assertFalse(icon.pixmap(size, size).isNull())

    def test_main_window_uses_approved_icon(self):
        with tempfile.TemporaryDirectory() as folder:
            store = PortableStore(Path(folder), "synthetic-icon-test-password")
            window = MainWindow(store)
            try:
                actual = window.windowIcon().pixmap(32,32).toImage()
                expected = application_icon().pixmap(32,32).toImage()
                self.assertFalse(actual.isNull())
                self.assertEqual(actual, expected)
            finally:
                window.close()

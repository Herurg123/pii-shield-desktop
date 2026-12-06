import os
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication
from pii_shield_windows.ui import MainWindow


class GuiSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.window = MainWindow()

    def tearDown(self):
        self.window.close()

    def test_four_sections_and_no_export(self):
        self.assertEqual(self.window.tabs.count(), 4)
        self.assertFalse(self.window.export_button.isEnabled())
        self.assertFalse(self.window.save_restored_button.isEnabled())

    def test_projects_and_synthetic_scan(self):
        original_count = self.window.project_list.count()
        self.window.add_project_button.click()
        self.assertEqual(self.window.project_list.count(), original_count + 1)
        self.window.scan_demo_button.click()
        self.assertIn("clean=False", self.window.mask_status.text())
        self.assertIn("[PERSON_001]", self.window.mask_preview.toPlainText())
        self.assertFalse(self.window.export_button.isEnabled())

    def test_demo_restore_cannot_save(self):
        self.window.answer_mode_button.click()
        self.assertIn("ЗАБЛОКИРОВАНО", self.window.restore_report.toPlainText())
        self.assertFalse(self.window.save_restored_button.isEnabled())


if __name__ == "__main__":
    unittest.main()

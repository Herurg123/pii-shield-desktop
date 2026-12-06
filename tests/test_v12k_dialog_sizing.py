"""Проверка фактической геометрии Qt. Никаких реальных данных."""
import unittest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QDialog, QInputDialog, QMessageBox, QLabel, QComboBox, QPlainTextEdit
from pii_shield_windows.dialog_sizing import install_dialog_sizing, available_area, prompt_width, DialogButtons
from PySide6.QtWidgets import QPushButton

class DialogSizingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        install_dialog_sizing(cls.app)

    def shown(self, dialog):
        self.addCleanup(dialog.close)
        dialog.show()
        self.app.processEvents()
        self.app.processEvents()
        return dialog

    def test_long_risk_prompt_wraps(self):
        dialog = QInputDialog()
        text = ("Подстановка тегов не подтверждает полноту проверки документа. "
                "Результат содержит реальные восстановленные данные. ") * 4 + "Для подтверждения введите РИСК:"
        dialog.setLabelText(text)
        self.shown(dialog)
        self.assertLessEqual(dialog.width(), prompt_width(available_area(dialog)))
        label = next(x for x in dialog.findChildren(QLabel) if x.text() == text)
        self.assertTrue(label.wordWrap())
        self.assertLessEqual(label.width(),dialog.width())
        self.assertIn("РИСК:",label.text())

    def test_very_long_prompt_is_scrollable(self):
        dialog = QInputDialog()
        text = "Синтетическое предупреждение о проверке.\n" * 100
        dialog.setLabelText(text)
        self.shown(dialog)
        view = dialog.findChild(QPlainTextEdit,"long_dialog_prompt")
        self.assertIsNotNone(view)
        self.assertEqual(view.toPlainText(),text)
        self.assertTrue(view.isReadOnly())
        self.assertLessEqual(dialog.width(),prompt_width(available_area(dialog)))

    def test_long_selection_keeps_exact_values(self):
        dialog = QInputDialog()
        options = ["Синтетический объект " + "А"*180, "Другой объект"]
        dialog.setComboBoxItems(options)
        self.shown(dialog)
        combo = dialog.findChild(QComboBox)
        self.assertLessEqual(dialog.width(),prompt_width(available_area(dialog)))
        self.assertEqual(combo.itemText(0),options[0])
        self.assertEqual(combo.itemData(0,Qt.ItemDataRole.ToolTipRole),options[0])

    def test_warning_and_preview(self):
        dialog = QMessageBox()
        dialog.setText("!*!*! Синтетическая проверка. "*30)
        self.shown(dialog)
        self.assertLessEqual(dialog.width(),prompt_width(available_area(dialog)))
        preview = QDialog()
        preview.resize(3000,2000)
        layout = DialogButtons(preview)
        for name in ("Предупреждение","Копировать","Сохранить","Закрыть"):
            layout.addWidget(QPushButton(name))
        preview.setLayout(layout)
        self.shown(preview)
        area = available_area(preview)
        self.assertLessEqual(preview.width(),area.width())
        self.assertLessEqual(preview.height(),area.height())
        self.assertEqual(layout.count(),4)

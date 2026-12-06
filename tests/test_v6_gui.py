"""GUI-связи, цвета, интерактивные решения в предпросмотре."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
from PySide6.QtCore import Qt
from PySide6.QtGui import QTextCursor
from PySide6.QtWidgets import QApplication, QDialog, QListWidget, QPushButton, QPlainTextEdit, QMessageBox

from pii_shield_windows.engine import fingerprint, PublicDocsMaskedProbe
from pii_shield_windows.manual_review import effective_analysis
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.ui import MainWindow


class GUIReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.store=PortableStore(Path(self.tmp.name),"test")
        self.window=MainWindow(self.store,PublicDocsMaskedProbe())
        self.window.create_project("Тестовый")
        self.raw="Почта: test@example.test, код 2200 0011 1178 1325.\nДополнительный код 0015747."
        self.window._source_input({
            "text":self.raw,"sha256":fingerprint(self.raw.encode()),
            "format":".paste","path":""
        })

    def tearDown(self):
        self.window.close()
        self.tmp.cleanup()

    def _item_by_key(self,widget,key):
        return next(widget.item(i) for i in range(widget.count())
                    if widget.item(i).data(Qt.ItemDataRole.UserRole)==key)

    def test_active_source_and_corresponding_masked_color(self):
        original=self.window.source.objects
        masked=self.window.masked.objects
        key="EMAIL_1"
        original.setCurrentItem(self._item_by_key(original,key))
        active=self._item_by_key(original,key)
        paired=self._item_by_key(masked,key)
        self.assertTrue(active.isSelected())
        self.assertIn("#B9DEFF", original.styleSheet().upper())
        self.assertEqual(paired.background().color().name().upper(),"#FFBB65")

    def test_masked_to_source_and_answer_to_restored(self):
        self.window._answer_input({
            "text":"Новый ответ #EMAIL_1#",
            "sha256":fingerprint(b"test"),
            "format":".paste","path":""
        })
        original=self.window.source.objects
        masked=self.window.masked.objects
        answer=self.window.answer.objects
        restored=self.window.restored.objects
        masked.setCurrentItem(self._item_by_key(masked,"EMAIL_1"))
        self.assertEqual(
            self._item_by_key(original,"EMAIL_1").background().color().name().upper(),
            "#FFBB65"
        )
        # Новый UX: область 3 НЕ связана с областью 4.
        self.assertNotEqual(
            self._item_by_key(answer,"EMAIL_1").background().color().name().upper(),
            "#FFBB65"
        )
        answer.setCurrentItem(self._item_by_key(answer,"EMAIL_1"))
        self.assertEqual(
            self._item_by_key(restored,"EMAIL_1").background().color().name().upper(),
            "#FFBB65"
        )
        self.assertNotEqual(
            self._item_by_key(masked,"EMAIL_1").background().color().name().upper(),
            "#FFBB65"
        )

    def test_manual_button_mask_restores_and_persists(self):
        result={}
        def inspect(dialog):
            problems=dialog.findChild(QListWidget,"review_issues")
            editor=dialog.findChild(QPlainTextEdit,"masked_preview_text")
            button=dialog.findChild(QPushButton,"manual_mask")
            self.assertIsNotNone(button)
            index=next(i for i in range(problems.count())
                       if problems.item(i).data(Qt.ItemDataRole.UserRole+2)["kind"] == "card-like:unchecked")
            problems.setCurrentRow(index)
            self.assertGreater(problems.count(),0)
            initial=[m.format.background().color().name()
                     for m in editor.extraSelections()]
            self.assertIn("#ffa747",initial)
            self.assertIn("#b9deff",initial)
            self.assertFalse(button.isEnabled())
            self.assertFalse(editor.textCursor().hasSelection())
            # Stage29B: только явное выделение пользователем, а не
            # предлагаемая замена для review-only.
            entry=problems.item(index)
            cursor=editor.textCursor()
            cursor.setPosition(entry.data(Qt.ItemDataRole.UserRole))
            cursor.setPosition(entry.data(Qt.ItemDataRole.UserRole+1), QTextCursor.MoveMode.KeepAnchor)
            editor.setTextCursor(cursor)
            with patch.object(QMessageBox,"question",return_value=QMessageBox.StandardButton.Yes):
                dialog.findChild(QPushButton,"manual_selection").click()
            result["masked"]=editor.toPlainText()
            result["issues"]=[problems.item(i).data(Qt.ItemDataRole.UserRole+2)["kind"] for i in range(problems.count())]
            return 0
        with patch("pii_shield_windows.ui.QDialog.exec",inspect):
            self.window.preview_masked()
        self.assertIn("#CUSTOM_1#",result["masked"])
        self.assertNotIn("2200 0011 1178 1325",result["masked"])
        self.assertFalse(any("card-like:unchecked" in x for x in result["issues"]))
        self.assertEqual(self.store.current()["review_decisions"][0]["action"],"mask")
        from pii_shield import Vault,unmask_text
        effective,_=effective_analysis(self.store.current())
        restored,unknown=unmask_text(effective["masked"],Vault.from_dict(effective["vault"]),"sequential")
        self.assertEqual(unknown,[])
        self.assertEqual(restored,self.raw)

    def test_ignore_remains_visible_and_survives_reload(self):
        def inspect(dialog):
            problems=dialog.findChild(QListWidget,"review_issues")
            ignored=dialog.findChild(QPushButton,"manual_ignore")
            index=next(i for i in range(problems.count())
                       if problems.item(i).data(Qt.ItemDataRole.UserRole+2)["kind"] == "card-like:unchecked")
            problems.setCurrentRow(index)
            ignored.click()
            self.assertTrue(any("Игнорировано" in problems.item(i).text()
                                for i in range(problems.count())))
            return 0
        with patch("pii_shield_windows.ui.QDialog.exec",inspect):
            self.window.preview_masked()
        other=PortableStore(Path(self.tmp.name),"test")
        self.assertEqual(other.current()["review_decisions"][0]["action"],"ignore")
        _,issues=effective_analysis(other.current())
        self.assertTrue(any(x["ignored"] for x in issues))


if __name__ == "__main__":
    unittest.main()

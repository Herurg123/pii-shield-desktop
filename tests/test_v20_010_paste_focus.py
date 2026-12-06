"""Фокус областей 2/4, только синтетические данные."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from PySide6.QtCore import Qt, QEvent, QMimeData, QPoint, QUrl
from PySide6.QtGui import QDragEnterEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QWidget
from pii_shield_windows.engine import fingerprint
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.ui import MainWindow


class PasteFocus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.store = PortableStore(self.root / "vault", "synthetic-password")
        self.w = MainWindow(self.store)
        self.addCleanup(self.w.close)
        self.w.create_project("Синтетика")
        raw = "Почта: sample@example.test"
        self.w._source_input({"text":raw,"sha256":fingerprint(raw.encode()),"format":".paste","path":""})
        self.w.show()
        self.w.activateWindow()
        self.app.processEvents()

    def active(self, source, answer):
        self.app.processEvents()
        self.assertEqual(bool(self.w.source.property("paste_focus_active")), source)
        self.assertEqual(bool(self.w.answer.property("paste_focus_active")), answer)

    def click(self, widget):
        QTest.mouseClick(widget, Qt.MouseButton.LeftButton)
        self.app.processEvents()

    def test_click_targets_and_geometry(self):
        w = self.w
        before = (w.source.geometry(), w.answer.geometry(),
                  w.source.objects.geometry(), w.answer.objects.geometry())
        snapshot = self.store.snapshot()
        self.click(w.source.objects.viewport())
        self.active(True, False)
        self.click(w.answer.heading_label)
        self.active(False, True)
        self.assertIs(self.app.focusWidget(), w.answer_rich)
        self.click(w.source.status.label)
        self.active(True, False)
        self.click(w.answer.objects.viewport())
        self.active(False, True)
        self.click(w.masked.objects.viewport())
        self.active(False, False)
        self.assertEqual(before, (w.source.geometry(), w.answer.geometry(),
                                 w.source.objects.geometry(), w.answer.objects.geometry()))
        self.assertEqual(snapshot, self.store.snapshot())

    def test_tab_search_and_paste_recipient(self):
        w = self.w
        QWidget.setTabOrder(w.source.search, w.source.objects)
        w.source.search.setFocus()
        self.active(False, False)
        QTest.keyClick(w.source.search, Qt.Key.Key_Tab)
        self.active(True, False)
        w.answer_rich.setFocus()
        self.active(False, True)
        clipboard = self.app.clipboard()
        old = QMimeData()
        for fmt in clipboard.mimeData().formats():
            old.setData(fmt, clipboard.mimeData().data(fmt))
        try:
            clipboard.setText("синтетический фильтр")
            snapshot = self.store.snapshot()
            w.answer.search.setFocus()
            self.active(False, False)
            with patch.object(w.source.objects, "consumer") as source, patch.object(w.answer_rich, "consumer") as answer:
                QTest.keyClick(w.answer.search, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
                self.assertEqual(w.answer.search.text(), "синтетический фильтр")
                source.assert_not_called()
                answer.assert_not_called()
                w.answer_rich.setFocus()
                self.active(False, True)
                QTest.keyClick(w.answer_rich, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
                answer.assert_called_once()
                source.assert_not_called()
                w.source.objects.setFocus()
                self.active(True, False)
                QTest.keyClick(w.source.objects, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
                source.assert_called_once()
            self.assertEqual(snapshot, self.store.snapshot())
        finally:
            clipboard.setMimeData(old)

    def test_editor_and_drag_independent(self):
        w = self.w
        w.answer_stack.setCurrentIndex(1)
        w.answer_editor.setFocus()
        self.active(False, True)
        w.source.objects.setFocus()
        self.active(True, False)
        path = self.root / "synthetic.txt"
        path.write_text("Синтетика", encoding="utf-8")
        mime = QMimeData()
        mime.setUrls([QUrl.fromLocalFile(str(path))])
        event = QDragEnterEvent(QPoint(2,2), Qt.DropAction.CopyAction, mime,
                                Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
        w._answer_drag.eventFilter(w.answer, event)
        self.assertTrue(w.answer.property("file_drag_active"))
        self.assertIn("#E8F4FF", w.answer.styleSheet())
        self.active(True, False)
        w._answer_drag.eventFilter(w.answer, QEvent(QEvent.Type.DragLeave))
        self.assertFalse(w.answer.property("file_drag_active"))
        self.assertNotIn("#E8F4FF", w.answer.styleSheet())
        self.active(True, False)
        w.tabs.setCurrentIndex(1)
        w.tabs.setFocus()
        self.active(False, False)

"""Регрессии согласованной компоновки; синтетические данные."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication,QDialog,QPlainTextEdit,QMessageBox
from docx import Document
from pii_shield_windows.ui import MainWindow
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.engine import fingerprint,load_document

def paste(raw):
    return {"text":raw,"sha256":fingerprint(raw.encode("utf-8")),"format":".paste","path":""}

class SectionHelpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = PortableStore(self.root/"vault","synthetic-password")
        self.window = MainWindow(self.store)
        self.window.create_project("Синтетика")
        self.window._source_input(paste("Почта: sample@example.test"))
        self.token = self.store.current()["analysis"]["entities"][0]["token"]

    def tearDown(self):
        self.window.close()
        self.temp.cleanup()

    def test_help_and_controls(self):
        w = self.window
        self.assertIn("Отмена",w.projects.buttons)
        self.assertNotIn("Отмена",w.source.buttons)
        self.assertNotIn("Отмена",w.answer.buttons)
        self.assertIn("Отмена решения",w.masked.buttons)
        self.assertEqual(w.masked.buttons["Проверить возврат"].text(),"Проверить обратимость")
        self.assertFalse(w.masked.buttons["Отмена решения"].isEnabled())
        for number,pane in enumerate((w.projects,w.source,w.masked,w.answer,w.restored),1):
            def inspect(dialog):
                view = dialog.findChild(QPlainTextEdit,"section_help_text")
                self.assertIsNotNone(view)
                for button in pane.buttons.values():
                    self.assertIn(button.text(),view.toPlainText())
                    self.assertTrue(button.toolTip())
                return 0
            self.assertEqual(pane.help_button.objectName(),"section_help_"+str(number))
            with patch.object(QDialog,"exec",inspect):
                pane.help_button.click()

    def test_origin_and_edit(self):
        w = self.window
        self.assertEqual(w.answer.origin_label.full_text,"")
        self.assertTrue(w.answer.origin_label.isHidden())
        path = self.root/"Сводка.docx"
        doc = Document()
        doc.add_heading("Сводка",1)
        doc.add_paragraph(self.token)
        doc.save(path)
        original = path.read_bytes()
        w._answer_input(load_document(path,answer=True))
        self.assertEqual(w.answer.origin_label.full_text,path.name)
        self.assertFalse(w.answer.origin_label.isHidden())
        self.assertEqual(w.answer.layout().indexOf(w.answer.origin_label),-1)
        self.assertEqual(w.answer.header_row.indexOf(w.answer.origin_label),1)
        self.assertLess(w.answer.header_row.indexOf(w.answer.origin_label),
                        w.answer.header_row.indexOf(w.answer.buttons["Добавить"]))
        self.assertEqual(w.answer.origin_label.toolTip(),path.name)
        w._commit_answer_editor()  # неизменённый текст остаётся DOCX
        self.assertEqual(self.store.current()["answer"]["format"],".docx")
        w.answer_edit_button.setChecked(True)
        w.answer_editor.setPlainText("Новый ответ: "+self.token)
        w._answer_timer.stop()
        w._commit_answer_editor()
        record = self.store.current()["answer"]
        self.assertEqual(record["format"],".paste")
        self.assertEqual(record["path"],"")
        # Windows TEMP может использовать короткое имя RUNNER~1, а
        # load_document разрешает путь до полного имени того же файла.
        self.assertEqual(record["edited_from_path"],str(path.resolve()))
        self.assertTrue(Path(record["edited_from_path"]).samefile(path))
        self.assertEqual(w.answer.origin_label.full_text,path.name+" (изменён)")
        self.assertEqual(path.read_bytes(),original)
        reopened = MainWindow(PortableStore(self.store.root,"synthetic-password"))
        try:
            self.assertEqual(reopened.answer.origin_label.full_text,path.name+" (изменён)")
        finally:
            reopened.close()

    def test_cancel_and_confirm_replacement(self):
        w = self.window
        w._answer_input(paste(self.token))
        before = self.store.snapshot()
        with patch.object(QMessageBox,"question",return_value=QMessageBox.StandardButton.No):
            w.request_answer_input(paste("Новый "+self.token))
            w.request_clear_answer()
        self.assertEqual(self.store.snapshot(),before)
        with patch.object(QMessageBox,"question",return_value=QMessageBox.StandardButton.Yes):
            w.request_answer_input(paste("Новый "+self.token))
        self.assertEqual(w.answer.origin_label.full_text,"")
        self.assertTrue(w.answer.origin_label.isHidden())
        self.assertFalse(w.answer.buttons["Открыть"].isEnabled())
        with patch.object(QMessageBox,"question",return_value=QMessageBox.StandardButton.Yes):
            w.request_clear_answer()
        self.assertIsNone(self.store.current()["answer"])
        self.assertEqual(w.answer.origin_label.full_text,"")
        self.assertTrue(w.answer.origin_label.isHidden())
        self.assertEqual(self.store.current()["analysis"],before["projects"][0]["analysis"])

    def test_splitter_persistence(self):
        w = self.window
        s = w.answer_splitter
        self.assertEqual(s.orientation(),Qt.Orientation.Vertical)
        self.assertIs(s.widget(0),w.answer_content)
        self.assertIs(w.answer_stack.parentWidget(),w.answer_content)
        self.assertIs(s.widget(1),w.answer.objects)
        self.assertEqual(len(w._splitters),5)
        for key, splitter in w._splitters.items():
            w._save_splitter(key)
        path = self.store.root/"ui-layout.ini"
        self.assertTrue(path.is_file())
        self.assertNotIn("sample@example.test",path.read_text(encoding="utf-8"))
        self.assertIsNotNone(w._layout_settings.value("splitters/answer"))

    def test_repeated_source_does_not_rescan(self):
        before = self.store.snapshot()
        with patch.object(QMessageBox,"information"),patch.object(self.window.engine,"scan",side_effect=AssertionError("rescan")):
            self.window.request_source_input(paste("Почта: sample@example.test"))
        self.assertEqual(self.store.snapshot(),before)

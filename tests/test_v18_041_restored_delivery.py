"""Регрессии ручной приёмки 0.18.039; исключительно синтетические данные."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import fitz
from docx import Document
from PySide6.QtWidgets import QApplication,QDialog,QPlainTextEdit
from pii_shield_windows.engine import ScopedDocsMaskedProbe,fingerprint
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.ui import MainWindow
from pii_shield_windows.delivery import save_local_delivery,DOCX_FALLBACK
from pii_shield_windows.clipboard_views import restored_clipboard,COPY_FALLBACK
from pii_shield_windows.format_views import TXT_FALLBACK
from pii_shield_windows.pdf_formatted import FALLBACK_WARNING
from pii_shield_windows.rich_clipboard import _LocalDocument
from pii_shield_windows.token_restore import WARNING_MARKER

def paste(raw):
    return {"text":raw,"sha256":fingerprint(raw.encode()),"format":".paste","path":""}

class RestoredDelivery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=QApplication.instance() or QApplication([])

    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.store=PortableStore(self.root/"vault","synthetic-password")
        self.w=MainWindow(self.store)
        self.w.create_project("Синтетика")
        self.w._source_input(paste("Почта: sample@example.test"))
        self.token=self.store.current()["analysis"]["entities"][0]["token"]
        self.warning=WARNING_MARKER+"Учебное предупреждение."
        self.raw=("# Сводка\n\n**Контакт:** "+self.token+"\n\n"
                  "## Данные\n\n| Поле | Значение |\n| --- | --- |\n"
                  "| Почта | "+self.token+" |\n\n- Проверить\n- Сохранить\n\n*"+self.warning+"*")
        self.w._answer_input(paste(self.raw))

    def tearDown(self):
        self.w.close()
        self.tmp.cleanup()

    def test_existing_warning_preserved_in_all_outputs(self):
        p=self.store.current()
        messages = []
        plain,html=restored_clipboard(p,self.w.engine,warnings_out=messages)
        self.assertNotIn(COPY_FALLBACK,messages)
        self.assertEqual(plain.count(WARNING_MARKER),1)
        self.assertEqual(html.count(WARNING_MARKER),1)
        self.assertIn("<table",html)
        self.assertIn(self.warning,plain)
        self.assertEqual(plain.count(self.warning),1)
        self.assertNotIn(self.token,plain)
        self.assertNotIn("**Контакт",plain)
        for ext in (".docx",".pdf",".md",".txt"):
            with self.subTest(ext=ext):
                out=self.root/("result"+ext)
                messages = []
                save_local_delivery(p,self.w.engine,out,self.store.root,restored=True,warnings_out=messages)
                if ext==".docx":
                    doc=Document(out)
                    self.assertEqual(len(doc.tables),1)
                    text="\n".join(x.text for x in doc.paragraphs)
                    self.assertNotIn(DOCX_FALLBACK,messages)
                elif ext==".pdf":
                    with fitz.open(out) as doc:
                        text="\n".join(x.get_text() for x in doc)
                        self.assertTrue(any(x.get_drawings() for x in doc))
                    self.assertNotIn(FALLBACK_WARNING,messages)
                else:
                    text=out.read_text(encoding="utf-8")
                    if ext==".txt":
                        self.assertNotIn(TXT_FALLBACK,messages)
                        self.assertNotIn("| --- |",text)
                        self.assertNotIn("**Контакт",text)
                    else:
                        self.assertIn("# Сводка",text)
                        self.assertIn("| --- |",text)
                self.assertEqual(text.count(self.warning),1)
                self.assertEqual(text.count(WARNING_MARKER),1)
                self.assertNotIn("НЕПРОВЕРЕННЫЙ РЕЗУЛЬТАТ",text)
                self.assertNotIn(self.token,text)

    def test_expanded_editor_shares_content(self):
        w=self.w
        original=w.answer_stack
        def inspect(dialog):
            self.assertIs(w.answer_content.parentWidget(),dialog)
            self.assertIs(w.answer_stack,original)
            self.assertTrue(w.answer_preview_button.isHidden())
            self.assertIs(w.answer_edit_button.parentWidget(),w.answer_content.toolbar)
            self.assertTrue(w.answer_content.expanded)
            for view in (w.answer_rich,w.answer_editor):
                self.assertEqual(view.viewportMargins().right(),0)
            w.answer_edit_button.setChecked(True)
            w.answer_editor.setPlainText(self.raw.replace("Сводка","Уточнённая сводка"))
            w.answer_edit_button.setChecked(False)
            self.assertIn("Уточнённая сводка",w.answer_rich.toPlainText())
            return 0
        with patch.object(QDialog,"exec",inspect):
            w.preview_answer()
        self.assertIs(w.answer_splitter.widget(0),w.answer_content)
        self.assertFalse(w.answer_content.expanded)
        self.assertGreater(w.answer_rich.viewportMargins().right(),0)
        self.assertIs(w.answer_stack,original)
        self.assertIn("Уточнённая сводка",self.store.current()["answer"]["text"])
        self.assertEqual(self.store.current()["restoration"]["token_occurrences"],2)

    def test_status_ellipsis_full_text(self):
        status=self.w.restored.status
        message="Состояние: "+"Предупреждение. "*80
        status.resize(250,30)
        status.setText(message)
        self.assertTrue(status.label.text().endswith("..."))
        self.assertFalse(status.detail.isHidden())
        def inspect(dialog):
            view=dialog.findChild(QPlainTextEdit,"section_status_text")
            self.assertEqual(view.toPlainText(),message)
            return 0
        with patch.object(QDialog,"exec",inspect):
            status.detail.click()
        status.setText("Готово")
        self.assertTrue(status.detail.isHidden())
        self.assertEqual(status.label.text(),"Готово")

    def test_floating_tools_no_header_row_and_compact_status(self):
        w=self.w
        panel=w.answer_content
        w.show()
        self.app.processEvents()
        for zoom in (100,130,80):
            w.change_zoom(zoom-self.store.state["zoom"])
            for edit in (False,True):
                w.answer_edit_button.setChecked(edit)
                self.app.processEvents()
                panel.reposition()
                self.app.processEvents()
                panel.reposition()
                self.assertEqual(panel.layout().count(),1)
                self.assertEqual(w.answer_stack.geometry(),panel.rect())
                self.assertIs(w.answer_edit_button.parentWidget(),panel.toolbar)
                view=w.answer_stack.currentWidget()
                self.assertGreaterEqual(view.viewportMargins().right(),panel.toolbar.width())
                from PySide6.QtCore import QPoint,QRect
                viewport=view.viewport()
                rect=QRect(viewport.mapTo(panel,QPoint(0,0)),viewport.size())
                self.assertFalse(rect.intersects(panel.toolbar.geometry()))
                self.assertTrue(panel.rect().contains(panel.toolbar.geometry()))
            base=self.app.font().pointSize()
            for pane in (w.projects,w.source,w.masked,w.answer,w.restored):
                status=pane.status
                self.assertEqual(status.label.font().pointSize(),base-1)
                self.assertEqual(status.detail.iconSize().width(),14)
                self.assertLess(status.detail.width(),pane.reset_filter.sizeHint().width())
                status.resize(250,status.height())
                status.setText("Предупреждение "*80)
                self.assertTrue(status.label.text().endswith("..."))
                self.assertFalse(status.detail.isHidden())
        w.answer_edit_button.setChecked(False)

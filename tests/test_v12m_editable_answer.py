"""Синтетическая регрессия ручной правки DOCX в секции 4."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from docx import Document
from PySide6.QtWidgets import QApplication,QDialog,QTextBrowser
from pii_shield_windows.engine import fingerprint,load_document,EngineIssue
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.ui import MainWindow
from pii_shield_windows.editable_answer import editable_docx_markdown, _emphasis
from pii_shield_windows.format_views import restored_html
from pii_shield_windows.delivery import save_local_delivery

class EditableAnswerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = PortableStore(self.root/"vault","synthetic-password")
        self.w = MainWindow(self.store)
        self.w.create_project("Синтетика")
        raw = "Почта: sample@example.test"
        self.w._source_input({"text":raw,"sha256":fingerprint(raw.encode()),"format":".paste","path":""})
        self.token = self.store.current()["analysis"]["entities"][0]["token"]
        self.path = self.root/"answer.docx"
        doc = Document()
        doc.add_heading("Сводка",1)
        p = doc.add_paragraph("Сведения ")
        p.add_run(self.token).bold = True
        p.add_run(" проверены.").italic = True
        doc.add_heading("Реквизиты",2)
        table = doc.add_table(rows=2,cols=2)
        table.cell(0,0).paragraphs[0].add_run("Поле").bold = True
        table.cell(0,1).paragraphs[0].add_run("Значение").bold = True
        table.cell(1,0).text = "Почта"
        table.cell(1,1).text = self.token
        doc.add_paragraph("Проверить",style="List Bullet")
        doc.add_paragraph("Сохранить",style="List Bullet")
        doc.save(self.path)
        self.original = self.path.read_bytes()
        self.w._answer_input(load_document(self.path,answer=True))

    def tearDown(self):
        self.w.close()
        self.temp.cleanup()

    def test_enter_exit_no_edit(self):
        before = self.store.snapshot()
        self.w.answer_edit_button.setChecked(True)
        self.assertTrue(self.w.answer_edit_button.isChecked())
        text = self.w.answer_editor.toPlainText()
        self.assertIn("# Сводка",text)
        self.assertIn("| Поле",text.replace("**",""))
        self.assertIn("- Проверить",text)
        self.assertIn("**"+self.token+"**",text)
        self.w.answer_edit_button.setChecked(False)
        self.assertEqual(self.store.snapshot(),before)
        self.assertEqual(self.path.read_bytes(),self.original)

    def test_heading_edit_keeps_layout_and_restoration(self):
        w = self.w
        w.answer_edit_button.setChecked(True)
        w.answer_editor.insertPlainText("123 ")
        self.assertIn("# 123 Сводка",w.answer_editor.toPlainText())
        w.answer_edit_button.setChecked(False)
        p = self.store.current()
        self.assertEqual(p["answer"]["format"],".paste")
        self.assertEqual(p["answer"]["edited_from_path"],str(self.path.resolve()))
        self.assertEqual(p["restoration"]["token_occurrences"],2)
        self.assertIn("123 Сводка",w.answer_rich.toPlainText())
        self.assertIn("<table",w.answer_rich.toHtml())
        self.assertIn("<ul",w.answer_rich.toHtml())
        def inspect(dialog):
            view = dialog.findChild(QTextBrowser,"answer_preview_rich")
            self.assertIn("<table",view.toHtml())
            self.assertIn("123 Сводка",view.toPlainText())
            return 0
        with patch.object(QDialog,"exec",inspect):
            w.preview_answer()
        html = restored_html(p,w.engine)
        self.assertIn("<table",html)
        self.assertIn("sample@example.test",html)
        self.assertNotIn(self.token,html)
        target = self.root/"restored.docx"
        save_local_delivery(p,w.engine,target,self.store.root,restored=True)
        doc = Document(target)
        self.assertEqual(len(doc.tables),1)
        self.assertTrue(any("123 Сводка" in p.text and p.style.name.startswith("Heading") for p in doc.paragraphs))
        self.assertEqual(self.path.read_bytes(),self.original)
        reopened = MainWindow(PortableStore(self.store.root,"synthetic-password"))
        try:
            self.assertIn("<table",reopened.answer_rich.toHtml())
            self.assertIn("123 Сводка",reopened.answer_rich.toPlainText())
        finally:
            reopened.close()

    def test_failed_conversion_keeps_original(self):
        before = self.store.snapshot()
        with patch("pii_shield_windows.ui.editable_docx_markdown",side_effect=EngineIssue("test")),patch.object(self.w,"_error") as warning:
            self.w.answer_edit_button.setChecked(True)
            warning.assert_called_once()
        self.assertFalse(self.w.answer_edit_button.isChecked())
        self.assertEqual(self.store.snapshot(),before)
        self.assertEqual(self.path.read_bytes(),self.original)

    def test_emphasis_boundary_and_position(self):
        before = "<p><strong>Первая: </strong>значение</p><p><strong>Вторая: </strong>текст</p>"
        after = "<p><strong>Первая:</strong> значение</p><p><strong>Вторая:</strong> текст</p>"
        self.assertEqual(_emphasis(before),_emphasis(after))
        self.assertNotEqual(_emphasis("<p><b>слово</b> слово</p>"),
                            _emphasis("<p>слово <b>слово</b></p>"))
        self.assertNotEqual(_emphasis("<p><b>слово</b></p>"),_emphasis("<p>слово</p>"))
        self.assertNotEqual(_emphasis("<p><i>слово</i></p>"),_emphasis("<p>слово</p>"))

    def test_report_with_bold_labels_and_two_tables(self):
        doc = Document()
        doc.add_paragraph("Синтетический отчёт",style="Title")
        p = doc.add_paragraph("Условие. ")
        p.add_run("Без внешней проверки.").italic = True
        p = doc.add_paragraph()
        p.add_run(self.token).bold = True
        p.add_run(" указан в примере.")
        for n in (1,2):
            doc.add_heading(str(n)+". Сведения",1)
            table = doc.add_table(rows=3,cols=2)
            for cell, label in zip(table.rows[0].cells,["Поле","Значение"]):
                cell.paragraphs[0].add_run(label).bold = True
            table.cell(1,0).text = "Почта"
            table.cell(1,1).text = self.token
            table.cell(2,0).text = "Цена"
            table.cell(2,1).text = "10 000 ₽"
        doc.add_heading("3. Действия",1)
        for label in ("Первое действие: ","Второе действие: ","Третье действие: "):
            p = doc.add_paragraph(style="List Bullet")
            p.add_run(label).bold = True
            p.add_run(self.token)
        p = doc.add_paragraph()
        p.add_run("Итог. ").bold = True
        p.add_run("Сведения следует проверить.")
        path = self.root/"report.docx"
        doc.save(path)
        record = load_document(path,answer=True)
        md = editable_docx_markdown(record)
        self.assertIn("# Синтетический отчёт",md)
        self.assertIn("**Итог.**",md)
        self.assertIn("**Первое действие:**",md)
        self.assertEqual(md.count(self.token),6)
        self.w._answer_input(record)
        self.w.answer_edit_button.setChecked(True)
        self.assertTrue(self.w.answer_edit_button.isChecked())
        self.w.answer_editor.insertPlainText("123 ")
        self.w.answer_edit_button.setChecked(False)
        result = self.store.current()
        self.assertIn("123 Синтетический отчёт",result["answer"]["text"])
        self.assertEqual(result["restoration"]["token_occurrences"],6)
        self.assertEqual(len(Document(path).tables),2)
        self.assertGreaterEqual(self.w.answer_rich.toHtml().count("<table"),2)

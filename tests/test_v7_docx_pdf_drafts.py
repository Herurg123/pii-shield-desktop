"""Экспериментальные новые TXT-only DOCX/PDF с предупреждением.

Результаты НЕ являются защищёнными файлами для внешних нейросетей.
"""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtWidgets import QApplication, QFileDialog, QInputDialog, QMessageBox
from docx import Document
import fitz

from pii_shield_windows.document_drafts import create_unverified_document
from pii_shield_windows.engine import EngineIssue, PublicDocsMaskedProbe, load_document
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.ui import MainWindow


class DocumentDraftTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.store=PortableStore(self.root/"data","synthetic-password")
        self.win=MainWindow(self.store,PublicDocsMaskedProbe())
        self.win.create_project("Синтетика")

    def tearDown(self):
        self.win.close()
        self.tmp.cleanup()

    def _make_docx(self):
        p=self.root/"source.docx"
        doc=Document()
        doc.core_properties.author="SECRET_ORIGINAL_AUTHOR_SHOULD_NOT_LEAK"
        doc.add_paragraph("Контакт: tester@example.test")
        doc.add_paragraph("Карта 0000 0011 1178 1325")
        table=doc.add_table(rows=1,cols=2)
        table.cell(0,0).text="ИНН"
        table.cell(0,1).text="0000000018"
        doc.save(p)
        return p

    def _make_pdf(self):
        p=self.root/"source.pdf"
        doc=fitz.open()
        page=doc.new_page()
        font=fitz.Font(fontname="cjk")
        writer=fitz.TextWriter(page.rect)
        writer.append((44,76),"Пример: tester@example.test",font=font,fontsize=11)
        writer.append((44,100),"Номер 0000 0011 1178 1325",font=font,fontsize=11)
        writer.write_text(page)
        doc.set_metadata({"author":"SECRET_ORIGINAL_AUTHOR_SHOULD_NOT_LEAK"})
        doc.save(str(p))
        doc.close()
        return p

    def _gui_save(self, source, output):
        self.win.load_source_path(str(source))
        self.assertEqual(self.store.current()["source"]["format"],source.suffix)
        with patch.object(QInputDialog,"getText",return_value=("РИСК",True)):
            with patch.object(QFileDialog,"getSaveFileName",return_value=(str(output),"test")):
                with patch.object(QMessageBox,"information"):
                    with patch.object(self.win,"_error") as errors:
                        self.win.save_document_draft()
                        errors.assert_not_called()
        self.assertTrue(output.is_file())
        self.assertNotEqual(output.read_bytes(),source.read_bytes())

    def test_docx_unverified_document_has_no_source_metadata(self):
        source=self._make_docx()
        out=self.root/"НЕПРОВЕРЕННЫЙ.docx"
        self._gui_save(source,out)
        doc=Document(out)
        text="\n".join(p.text for p in doc.paragraphs)
        self.assertIn("НЕПРОВЕРЕННЫЙ",text)
        self.assertIn("#EMAIL_1#",text)
        self.assertNotIn("SECRET_ORIGINAL_AUTHOR_SHOULD_NOT_LEAK",
                         out.read_bytes().decode("latin-1"))
        self.assertEqual(doc.core_properties.author,"")
        self.assertFalse(doc.tables)  # исходные таблицы не переносим

    def test_pdf_unverified_document_has_cyrillic_text_layer_and_no_original_metadata(self):
        source=self._make_pdf()
        out=self.root/"НЕПРОВЕРЕННЫЙ.pdf"
        self._gui_save(source,out)
        with fitz.open(str(out)) as doc:
            text="\n".join(p.get_text() for p in doc)
            self.assertIn("НЕПРОВЕРЕННЫЙ",text)
            self.assertIn("#EMAIL_1#",text)
            self.assertNotIn("SECRET_ORIGINAL_AUTHOR_SHOULD_NOT_LEAK",
                             str(doc.metadata))
            self.assertTrue(doc.page_count > 0)

    def test_pdf_answer_can_be_loaded_and_preliminarily_restored(self):
        source = self._make_docx()
        self.win.load_source_path(str(source))
        answer = self.root / "synthetic-reply.pdf"
        create_unverified_document(
            "Сводка: #EMAIL_1#", answer,
            source_path="", store_root=self.store.root,
        )
        with patch.object(self.win, "_error") as errors:
            self.win.load_answer_path(str(answer))
            errors.assert_not_called()
        current = self.store.current()
        self.assertEqual(current["answer"]["format"], ".pdf")
        self.assertIn("EMAIL_1", current["restoration"]["used_tokens"])
        self.assertIn("tester@example.test",
                      current["restoration"]["restored"])
        self.assertFalse(current["restoration"]["export_allowed"])

    def test_docx_answer_can_be_loaded_and_preliminarily_restored(self):
        source = self._make_docx()
        self.win.load_source_path(str(source))
        answer = self.root / "synthetic-reply.docx"
        create_unverified_document(
            "Сводка: #EMAIL_1#", answer,
            source_path="", store_root=self.store.root,
        )
        with patch.object(self.win, "_error") as errors:
            self.win.load_answer_path(str(answer))
            errors.assert_not_called()
        current = self.store.current()
        self.assertEqual(current["answer"]["format"], ".docx")
        self.assertIn("tester@example.test",
                      current["restoration"]["restored"])
        self.assertFalse(current["restoration"]["export_allowed"])

    def test_refuse_overwrite_source(self):
        source=self._make_docx()
        with self.assertRaises(EngineIssue):
            create_unverified_document(
                "Маска #EMAIL_1#",source,
                source_path=str(source),store_root=self.store.root
            )

    def test_refuse_overwrite_existing_output(self):
        source=self._make_docx()
        out=self.root/"existing.docx"
        out.write_bytes(b"KEEP")
        with self.assertRaises(EngineIssue):
            create_unverified_document(
                "Маска #EMAIL_1#",out,
                source_path=str(source),store_root=self.store.root
            )
        self.assertEqual(out.read_bytes(),b"KEEP")

    def test_refuse_write_inside_encrypted_store(self):
        source=self._make_docx()
        with self.assertRaises(EngineIssue):
            create_unverified_document(
                "Маска #EMAIL_1#",self.store.root/"export.docx",
                source_path=str(source),store_root=self.store.root
            )

    def test_cancel_risk_prompt_does_not_write(self):
        src=self._make_docx()
        out=self.root/"cancelled.docx"
        self.win.load_source_path(str(src))
        with patch.object(QInputDialog,"getText",return_value=("НЕТ",True)):
            with patch.object(QFileDialog,"getSaveFileName") as save_dialog:
                self.win.save_document_draft()
                save_dialog.assert_not_called()
        self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()

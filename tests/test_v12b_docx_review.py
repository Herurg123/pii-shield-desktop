"""Синтетические регрессии оформления и игнорирования."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from docx import Document
from docx.enum.section import WD_SECTION
from PySide6.QtWidgets import QApplication, QDialog, QListWidget, QPushButton

from pii_shield_windows.delivery import prepare_masked, save_local_delivery, DOCX_FALLBACK
from pii_shield_windows.engine import ScopedDocsMaskedProbe, fingerprint, load_document
from pii_shield_windows.manual_review import effective_analysis, set_decision
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.ui import MainWindow


class DocxReview(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.engine = ScopedDocsMaskedProbe()

    def tearDown(self):
        self.temp.cleanup()

    def project(self, source):
        return {"id": "p", "source": source, "analysis": self.engine.scan("p", source)}

    def test_docx_table_heading_split_runs_and_shared_header(self):
        src = self.root / "source.docx"
        doc = Document()
        doc.add_heading("Синтетический отчёт", 1)
        p = doc.add_paragraph("Почта: ")
        p.add_run("sample@").bold = True
        p.add_run("example.test").italic = True
        tab = doc.add_table(rows=2, cols=2)
        tab.cell(0, 0).text = "Поле"
        tab.cell(0, 1).text = "Значение"
        tab.cell(1, 0).text = "Почта"
        tab.cell(1, 1).paragraphs[0].add_run("sample@example.test").bold = True
        doc.sections[0].header.paragraphs[0].add_run("sample@example.test").bold = True
        doc.add_section(WD_SECTION.NEW_PAGE)
        doc.add_paragraph("Второй раздел")
        doc.save(src)
        project = self.project(load_document(src))
        out = self.root / "result.docx"
        save_local_delivery(project, self.engine, out, self.root / "vault", restored=False)
        result = Document(out)
        text = load_document(out)["text"]
        self.assertNotIn(DOCX_FALLBACK, text)
        self.assertEqual(len(result.tables), 1)
        self.assertEqual(result.paragraphs[0].style.name, "Heading 1")
        self.assertTrue(result.tables[0].cell(1,1).paragraphs[0].runs[0].bold)
        self.assertEqual(len(result.sections), 2)
        self.assertTrue(result.sections[0].header.paragraphs[0].runs[0].bold)
        self.assertNotIn("sample@example.test", text)

    def test_ignored_specific_finding_stays_local(self):
        text = "Почта: sample@example.test\nУсловное число 1234567; другое 7654321."
        src = {"format": ".paste", "path": "", "text": text,
               "sha256": fingerprint(text.encode("utf-8"))}
        p = self.project(src)
        _, issues = effective_analysis(p)
        issue = next(x for x in issues if x["value"] == "1234567")
        p = set_decision(p, issue, "ignore")
        _, issues = effective_analysis(p)
        d = prepare_masked(p, self.engine)
        ignored = next(x for x in issues if x["value"] == "1234567")
        active = next(x for x in issues if x["value"] == "7654321")
        self.assertTrue(ignored["ignored"])
        self.assertNotIn("позиция " + str(ignored["position"]+1) + " (", "\n".join(d.warnings))
        self.assertIn("позиция " + str(active["position"]+1) + " (", "\n".join(d.warnings))
        self.assertIn("1234567", d.text)
        p = set_decision(p, active, "ignore")
        final = prepare_masked(p, self.engine)
        self.assertFalse(final.eligible)
        self.assertFalse(final.external_allowed)
        self.assertTrue(any("игнорировано 2" in w for w in final.warnings))
        self.assertNotIn("позиция " + str(active["position"]+1) + " (", "\n".join(final.warnings))

    def test_gui_ignore_removed_from_active_list(self):
        store = PortableStore(self.root / "store", "synthetic-password")
        window = MainWindow(store)
        try:
            window.create_project("Синтетика")
            raw = "Почта: sample@example.test. Условное число 1234567."
            window._source_input({"format": ".paste", "path": "", "text": raw,
                                  "sha256": fingerprint(raw.encode("utf-8"))})
            def inspect(dialog):
                items = dialog.findChild(QListWidget, "review_issues")
                button = dialog.findChild(QPushButton, "manual_ignore")
                self.assertGreater(items.count(), 0)
                count = items.count()
                button.click()
                self.assertLess(items.count(), count)
                return 0
            with patch.object(QDialog, "exec", inspect):
                window.preview_masked()
            self.assertTrue(store.current()["review_decisions"])
        finally:
            window.close()
        reopened = PortableStore(self.root / "store", "synthetic-password")
        _, issues = effective_analysis(reopened.current())
        self.assertTrue(any(x.get("ignored") for x in issues))

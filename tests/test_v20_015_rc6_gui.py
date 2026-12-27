"""RC6 integration: real local documents and encrypted projects, synthetic only."""
import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from docx import Document
from openpyxl import Workbook
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QDialog, QFileDialog, QInputDialog, QListWidget, QMessageBox, QPushButton

from pii_shield_windows.delivery import prepare_masked, save_masked_delivery, save_local_delivery
from pii_shield_windows.engine import EngineIssue
from pii_shield_windows.manual_review import effective_analysis, set_decision, suggested_label
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.review import csv_kz_review
from pii_shield_windows.token_restore import WARNING_MARKER
from pii_shield_windows.ui import MainWindow

IIN, BIN, ORG = "000000000009", "000040000009", "ТОО «Синт-РК09»"
TEXT = f"ИИН: {IIN}; БИН: {BIN}; {ORG}; сумма 42."
RC5 = "pii-shield-core-0.1.0rc5-v1-scope-v1"


class Release015(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = PortableStore(self.root / "vault", "synthetic-password")
        self.w = MainWindow(self.store)
        self.addCleanup(self.w.close)

    def load(self, path):
        self.w.create_project("Synthetic RC6")
        with patch.object(self.w, "_error", side_effect=AssertionError), patch.object(
                QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
            self.w.load_source_path(str(path))
        return self.store.current()

    def save(self, pane, path):
        errors = []
        def consent(*args, **kwargs):
            self.assertFalse(path.exists())
            return QMessageBox.StandardButton.Yes
        with patch.object(self.w, "_error", side_effect=errors.append), patch.object(
                QMessageBox, "question", side_effect=consent), patch.object(
                QMessageBox, "information"), patch.object(
                QFileDialog, "getSaveFileName", return_value=(str(path), "")), patch.object(
                QInputDialog, "getText", return_value=("РИСК", True)):
            pane.buttons["Сохранить"].click()
        self.assertEqual(errors, [])
        self.assertTrue(path.is_file())

    def clipboard(self, pane, expected):
        QApplication.clipboard().setText("sentinel")
        with patch.object(self.w, "_error", side_effect=AssertionError), patch.object(
                QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes), patch.object(
                QMessageBox, "information"), patch.object(
                QInputDialog, "getText", return_value=("РИСК", True)):
            pane.buttons["Копировать"].click()
        mime = QApplication.clipboard().mimeData()
        self.assertEqual(mime.text(), expected)
        self.assertTrue(mime.hasHtml())
        self.assertNotIn(WARNING_MARKER, mime.text())
        self.assertNotIn(WARNING_MARKER, mime.html())

    def roundtrip(self, p):
        analysis, _ = effective_analysis(p)
        original = p["source"]["text"]
        self.assertEqual({e["label"] for e in analysis["entities"]}, {"IIN", "BIN", "ORG"})
        for value in (IIN, BIN, ORG):
            self.assertNotIn(value, analysis["masked"])
        result = self.w.engine.restore(p["id"], dict(analysis, source_text=original),
                                       analysis["masked"], mode="original")
        self.assertTrue(result["substitutions_ok"], result)
        self.assertEqual(result["restored"], original)
        self.assertFalse(prepare_masked(p, self.w.engine).external_allowed)
        return analysis

    def test_txt_sections_3_5_and_clipboard(self):
        source = self.root / "in.txt"
        source.write_text(TEXT, encoding="utf-8")
        p = self.load(source)
        analysis = self.roundtrip(p)
        masked = self.root / "masked.txt"
        self.save(self.w.masked, masked)
        self.assertEqual(masked.read_text(encoding="utf-8"), analysis["masked"])
        self.clipboard(self.w.masked, analysis["masked"])
        with patch.object(self.w, "_error", side_effect=AssertionError), patch.object(
                QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
            self.w.load_answer_path(str(masked))
        self.assertTrue(self.store.current()["restoration"]["substitutions_ok"])
        back = self.root / "restored.txt"
        self.save(self.w.restored, back)
        self.assertEqual(back.read_text(encoding="utf-8"), TEXT)
        self.clipboard(self.w.restored, TEXT)
        self.assertEqual(source.read_text(encoding="utf-8"), TEXT)

    def test_table_context_docx_and_xlsx(self):
        for suffix in (".docx", ".xlsx"):
            path = self.root / ("table" + suffix)
            rows = [["ЖСН", "БСН", "Организация"], [IIN, BIN, ORG]]
            if suffix == ".docx":
                d = Document()
                table = d.add_table(rows=2, cols=3)
                for i, row in enumerate(rows):
                    for j, value in enumerate(row):
                        table.cell(i, j).text = value
                d.save(path)
            else:
                book = Workbook()
                for row in rows:
                    book.active.append(row)
                book.save(path)
                book.close()
            with self.subTest(suffix=suffix):
                self.roundtrip(self.load(path))

    def test_unresolved_id_and_org_cannot_ignore(self):
        path = self.root / "uncertain.txt"
        path.write_text("ИИН: 000000X00009; сумма 25.\nОрганизация: ЖШС «Үлгі-Сынақ; сумма 42.", encoding="utf-8")
        p = self.load(path)
        _, issues = effective_analysis(p)
        kinds = {"KZ_ID_UNRESOLVED", "KZ_ORG_UNRESOLVED"}
        selected = [x for x in issues if x["kind"] in kinds]
        self.assertEqual({x["kind"] for x in selected}, kinds)
        for issue in selected:
            self.assertTrue(issue["structural"])
            self.assertFalse(issue["replaceable"])
            for action in ("ignore", "mask"):
                with self.assertRaises(EngineIssue):
                    set_decision(p, issue, action)
        self.assertFalse(prepare_masked(p, self.w.engine).eligible)
        seen = set()
        def dialog(d):
            items = d.findChild(QListWidget, "review_issues")
            for i in range(items.count()):
                item = items.item(i)
                kind = item.data(Qt.ItemDataRole.UserRole + 2)["kind"]
                if kind in kinds:
                    items.setCurrentRow(i)
                    self.assertFalse(d.findChild(QPushButton, "manual_mask").isEnabled())
                    self.assertFalse(d.findChild(QPushButton, "manual_ignore").isEnabled())
                    seen.add(kind)
            return 0
        with patch.object(QDialog, "exec", dialog), patch.object(self.w, "_error", side_effect=AssertionError):
            self.w.preview_masked()
        self.assertEqual(seen, kinds)

    def test_csv_explicit_column_residual(self):
        raw = f"ИИН;БИН;Сумма\n{IIN};{BIN};42\n"
        source = {"text": raw}
        self.assertTrue(csv_kz_review(source, raw))
        path = self.root / "columns.csv"
        path.write_text(raw, encoding="utf-8")
        p = self.load(path)
        delivery = prepare_masked(p, self.w.engine)
        self.assertFalse(delivery.external_allowed)
        if IIN in delivery.text or BIN in delivery.text:
            self.assertTrue(csv_kz_review(source, delivery.text))
            self.assertFalse(delivery.eligible)
        self.assertTrue(csv_kz_review(source, "ИИН;БИН;Сумма\n#PHONE_1#;#BIN_1#;42\n"))
        self.assertFalse(csv_kz_review(source, "ИИН;БИН;Сумма\n#IIN_1#;#BIN_1#;42\n"))
        self.assertEqual(suggested_label("IIN"), "IIN")
        self.assertEqual(suggested_label("BIN"), "BIN")

    def test_read_old_encrypted_project_without_scan_and_protect_destinations(self):
        path = self.root / "old.txt"
        path.write_text("Contact migration@example.invalid", encoding="utf-8")
        p = self.load(path)
        original = copy.deepcopy(p)
        # Synthetic historical adapter metadata; no claim that this fixture
        # substitutes for a real previous-version Windows migration test.
        def old(state):
            a = state["projects"][0]["analysis"]
            a["vault"]["meta"]["adapter"] = RC5
            a["engine_adapter"] = RC5
        self.store.mutate(old)
        reopen = PortableStore(self.store.root, "synthetic-password")
        before = reopen.snapshot()
        blob = reopen.path.read_bytes()
        p = reopen.current()
        with patch.object(self.w.engine, "scan", side_effect=AssertionError("automatic rescan")):
            delivery = prepare_masked(p, self.w.engine)
            self.assertFalse(delivery.external_allowed)
            a, _ = effective_analysis(p)
            self.assertEqual(a["masked"], original["analysis"]["masked"])
            result = self.w.engine.restore(p["id"], dict(a, source_text=p["source"]["text"]),
                                           a["masked"], mode="original")
            self.assertTrue(result["substitutions_ok"])
            self.assertEqual(result["restored"], p["source"]["text"])
            target = self.root / "old-masked.txt"
            save_masked_delivery(p, self.w.engine, target, reopen.root, delivery, local=True)
            self.assertEqual(target.read_text(encoding="utf-8"), a["masked"])
            protected = (path, reopen.path, reopen.backup_path, target)
            snapshots = {x: x.read_bytes() for x in protected if x.exists()}
            for dest in protected:
                with self.assertRaises(EngineIssue):
                    save_masked_delivery(p, self.w.engine, dest, reopen.root, delivery, local=True)
                with self.assertRaises(EngineIssue):
                    save_local_delivery(p, self.w.engine, dest, reopen.root, restored=True)
            self.assertEqual({x: x.read_bytes() for x in snapshots}, snapshots)
        self.assertEqual(reopen.snapshot(), before)
        self.assertEqual(reopen.path.read_bytes(), blob)
        bad = copy.deepcopy(p)
        bad["analysis"]["vault"]["meta"]["project_id"] = "foreign-project"
        with self.assertRaises(EngineIssue):
            prepare_masked(bad, self.w.engine)


if __name__ == "__main__":
    unittest.main()

"""Интеграция точного снимка Stage 29B. Только вымышленные значения."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from docx import Document
from pii_shield import Vault
from pii_shield_windows.engine import (
    EngineIssue, ScopedDocsMaskedProbe, load_document,
)
from legacy_adapter_fixtures import STAGE29_SCOPED_ADAPTER, install

def setUpModule():
    install()

from pii_shield_windows.manual_review import effective_analysis, set_decision
from pii_shield_windows.review import inspect_masked
from pii_shield_windows.text_coordinates import project_review_spans, _qt_normalize
from pii_shield_windows.formatted_export import _check_exact_roundtrip, _masked_units
from pii_shield_windows.delivery import prepare_masked

HEADER = "Юридический адрес"
PREFIX = "000000, г. Тестоград, вн.тер.г. Муниципальный Окру"
SUFFIX = "г Примерный, ул. Условная Тестовая, д. 987, помещ. 3Ц"
ADDRESS = PREFIX + SUFFIX
NEXT = "Основной вид деятельности"
ACTIVITY = "Производство условных изделий (00.00)"


class Stage29B(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.engine = ScopedDocsMaskedProbe()

    def docx(self, multiline=False):
        path = self.root / "source.docx"
        doc = Document()
        table = doc.add_table(rows=2, cols=2)
        table.cell(0,0).text = HEADER
        p = table.cell(0,1).paragraphs[0]
        p.add_run(PREFIX + "г Примерный, ").bold = True
        p.add_run("ул. Условная" + ("\n" if multiline else " ") + "Тестовая, ").italic = True
        p.add_run("д. 987, помещ. 3Ц")
        table.cell(1,0).text = NEXT
        table.cell(1,1).text = ACTIVITY
        doc.save(path)
        return load_document(path)

    def test_fresh_docx_full_address_and_saved_units(self):
        src = self.docx(multiline=True)
        a = self.engine.scan("new-project", src)
        p = {"id": "new-project", "source": src, "analysis": a}
        p = json.loads(json.dumps(p))
        effective, issues = effective_analysis(p)
        tokens = [x for x in effective["entities"] if x["label"] == "ADDRESS"]
        self.assertEqual(len(tokens), 1)
        self.assertEqual([o["original"] for o in effective["vault"]["occurrences"] if o["tag"] == tokens[0]["key"]], [src["units"][1]])
        masked = _masked_units(src, p, effective)
        self.assertEqual(masked, [HEADER, tokens[0]["token"], NEXT, ACTIVITY])
        self.assertFalse(any(i["kind"].startswith("paranoid:address-") for i in issues))
        vault = Vault.from_dict(effective["vault"])
        _check_exact_roundtrip(src["units"], masked, vault)
        self.assertEqual(self.engine.restore(p["id"], effective, effective["masked"], mode="original")["restored"], src["text"])

    def test_old_docx_partial_address_preserves_mask_and_vault(self):
        src = self.docx()
        for key in ("boundaries", "address_regions"):
            src.pop(key)
        a = self.engine.scan("old-project", src)
        # Исторические hints могли отличаться после смены алгоритма,
        # но сохранённые bytes/text/units остаются точными.
        src["contexts"] = ["Старый синтетический контекст"] * len(src["units"])
        original_meta = dict(a["vault"]["meta"])
        vault = Vault()
        vault.meta = original_meta
        old_sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        vault.meta.update(adapter=STAGE29_SCOPED_ADAPTER, engine_commit=old_sha)
        token = vault.assign("ADDRESS", SUFFIX)
        key, ent = next(iter(vault.entities.items()))
        a.update(masked=src["text"].replace(SUFFIX, token), vault=vault.to_dict(),
                 engine_adapter=STAGE29_SCOPED_ADAPTER, engine_commit=old_sha,
                 entities=[{"key":key, "label":ent.label, "value":ent.canonical,
                            "token":token, "count":ent.count}])
        a.pop("boundary_residual", None)
        a.pop("masked_residual", None)
        p = {"id":"old-project", "source":src, "analysis":a}
        before = copy.deepcopy(p)
        with patch.object(self.engine, "scan", side_effect=AssertionError("rescan")):
            effective, issues = effective_analysis(p)
            found = [i for i in issues if i["kind"].startswith("paranoid:address-")]
            self.assertTrue(any(i["value"] == PREFIX for i in found))
            self.assertTrue(all(i["value"] in ("", PREFIX) for i in found))
            self.assertEqual(effective["masked"], a["masked"])
            self.assertEqual(effective["vault"], a["vault"])
            self.assertEqual(self.engine.restore(p["id"], effective, token)["restored"], SUFFIX)
            self.assertFalse(prepare_masked(p, self.engine).external_allowed)
        self.assertEqual(p, before)
        prefix_issue = next(i for i in issues if i["value"] == PREFIX and i["replaceable"])
        updated = set_decision(p, prefix_issue, "mask")
        after, warnings = effective_analysis(updated)
        self.assertIn(token, after["masked"])
        self.assertNotIn(PREFIX, after["masked"])
        self.assertEqual(self.engine.restore(p["id"], after, token)["restored"], SUFFIX)
        self.assertEqual(self.engine.restore(p["id"], after, after["masked"], mode="original")["restored"], src["text"])
        from pii_shield_windows.delivery import save_local_delivery, DOCX_FALLBACK
        target = self.root / "masked.docx"
        messages = []
        save_local_delivery(updated, self.engine, target, self.root / "vault", restored=False,warnings_out=messages)
        self.assertNotIn(DOCX_FALLBACK,messages)
        result = Document(target)
        self.assertEqual(len(result.tables), 1)
        self.assertEqual(result.tables[0].cell(0,1).text, _masked_units(src, updated, after)[1])
        self.assertEqual(result.tables[0].cell(1,1).text, ACTIVITY)
        self.assertFalse(any(DOCX_FALLBACK in x.text for x in result.paragraphs))
        self.assertEqual(p,before)

    def test_unlocated_warning_is_not_a_replacement_or_qt_range(self):
        from pii_shield.masker import Finding
        text = "Синтетика"
        issues = inspect_masked(text, findings=[Finding("paranoid:address-geometry", "", 0)])
        self.assertEqual(len(issues), 1)
        self.assertFalse(issues[0]["replaceable"])
        self.assertEqual(issues[0]["length"], 0)
        self.assertEqual(project_review_spans(text, _qt_normalize(text), issues)[0][1:], (None, None))

    def test_forged_range_is_rejected(self):
        from pii_shield.masker import Finding
        with self.assertRaises(EngineIssue):
            inspect_masked("abcd", findings=[Finding("ADDRESS", "bc", 0, 2, replaceable=True)])

    def test_structural_warning_cannot_be_ignored(self):
        src = self.docx()
        a = self.engine.scan("p", src)
        a["boundary_residual"] = [{"kind":"paranoid:address-geometry", "value":""}]
        p = {"id":"p", "source":src, "analysis":a}
        before = copy.deepcopy(p)
        _, issues = effective_analysis(p)
        issue = next(i for i in issues if i["structural"])
        for action in ("mask", "ignore"):
            with self.assertRaises(EngineIssue):
                set_decision(p, issue, action)
        self.assertEqual(p, before)

    def pdf(self, interleaved=False):
        import fitz
        path = self.root / ("interleaved.pdf" if interleaved else "confirmed.pdf")
        lines = (PREFIX + "г Примерный,", "ул. Условная Тестовая, д. 987, помещ. 3Ц")
        with fitz.open() as doc:
            page = doc.new_page(width=800,height=500)
            page.draw_rect(fitz.Rect(30,30,770,250))
            page.draw_line((170,30),(170,250))
            page.draw_line((30,155),(770,155))
            writer = fitz.TextWriter(page.rect)
            font = fitz.Font("cjk")
            writer.append((40,50),HEADER,font=font,fontsize=10)
            for i,line in enumerate(lines):
                writer.append((180,50+i*18),line,font=font,fontsize=10)
                if i==0 and interleaved:
                    writer.append((40,175),"Основной вид",font=font,fontsize=10)
            if not interleaved:
                writer.append((40,175),"Основной вид",font=font,fontsize=10)
            writer.append((40,193),"деятельности",font=font,fontsize=10)
            writer.append((180,175),ACTIVITY,font=font,fontsize=10)
            writer.write_text(page)
            doc.save(path)
        return load_document(path), "\n".join(lines)

    def test_confirmed_pdf_full_address(self):
        src, address = self.pdf()
        a = self.engine.scan("p", src)
        p = {"id":"p", "source":src, "analysis":a}
        effective, issues = effective_analysis(p)
        token = next(x["token"] for x in a["entities"] if x["label"] == "ADDRESS")
        self.assertEqual(effective["masked"], src["text"].replace(address, token))
        self.assertFalse(any(i["kind"].startswith("paranoid:address-") for i in issues))
        self.assertEqual(self.engine.restore("p", effective, effective["masked"], mode="original")["restored"], src["text"])

    def test_interleaved_pdf_is_review_only(self):
        src, _ = self.pdf(interleaved=True)
        a = self.engine.scan("p", src)
        p = {"id":"p", "source":src, "analysis":a}
        before = copy.deepcopy(p)
        effective, issues = effective_analysis(p)
        self.assertFalse(any(x["label"] == "ADDRESS" for x in a["entities"]))
        self.assertEqual(effective["masked"], src["text"])
        warning = next(i for i in issues if i["kind"] == "paranoid:address-geometry")
        self.assertFalse(warning["replaceable"])
        self.assertEqual(warning["length"], 0)
        with self.assertRaises(EngineIssue):
            set_decision(p, warning, "mask")
        self.assertFalse(prepare_masked(p, self.engine).external_allowed)
        self.assertEqual(p, before)


    def test_address_review_anchor_is_not_edit_range(self):
        from pii_shield.masker import Finding
        from pii_shield_windows.text_coordinates import project_review_navigation, qt_text_span
        text = "Синтетика 😀\r\n" + HEADER + "\r\n" + ADDRESS + "\r\n" + NEXT
        pos = text.index(ADDRESS)
        findings = [Finding("paranoid:address-ambiguous", "", pos)]
        issue = inspect_masked(text, findings=findings)[0]
        self.assertEqual(issue["length"], 0)
        self.assertFalse(issue["replaceable"])
        self.assertEqual(issue["navigation_kind"], "anchor")
        self.assertEqual(issue["navigation"], [[pos,pos+len(ADDRESS)]])
        shown = _qt_normalize(text)
        self.assertEqual(project_review_navigation(text, shown, issue),
                         [qt_text_span(shown, shown.index(ADDRESS), len(ADDRESS))])
        self.assertEqual(project_review_spans(text,shown,[issue])[0][1:], (None,None))

    def test_pdf_geometry_navigation_and_preview_splitter(self):
        import fitz
        from PySide6.QtCore import Qt
        from PySide6.QtWidgets import QApplication, QDialog, QListWidget, QPushButton, QPlainTextEdit, QSplitter
        from pii_shield_windows.portable import PortableStore
        from pii_shield_windows.ui import MainWindow
        from pii_shield_windows.section_help import StatusLine
        src, _ = self.pdf(interleaved=True)
        path = self.root / "two-pages.pdf"
        with fitz.open(src["path"]) as original, fitz.open() as multi:
            multi.insert_pdf(original)
            multi.insert_pdf(original)
            multi.save(path)
        app = QApplication.instance() or QApplication([])
        store = PortableStore(self.root / "gui-vault", "synthetic-password")
        window = MainWindow(store)
        try:
            window.create_project("Синтетика")
            window.load_source_path(str(path))
            effective, issues = effective_analysis(store.current())
            geometry = [i for i in issues if i["kind"] == "paranoid:address-geometry" and i["navigation"]]
            self.assertEqual({i["unit_index"] for i in geometry}, {0,1})
            self.assertTrue(all(not i["replaceable"] and i["length"] == 0 for i in geometry))
            before = store.snapshot()
            seen_pages = set()
            details = []
            def inspect(dialog):
                view = dialog.findChild(QPlainTextEdit,"section_status_text")
                if view is not None:
                    details.append(view.toPlainText())
                    return 0
                dialog.show()
                app.processEvents()
                status = dialog.findChild(StatusLine,"preview_status")
                split = dialog.findChild(QSplitter,"review_splitter")
                area = dialog.findChild(QPlainTextEdit,"masked_preview_text")
                items = dialog.findChild(QListWidget,"review_issues")
                self.assertIsNotNone(status)
                self.assertFalse(status.label.wordWrap())
                self.assertTrue(status.detail.isVisible())
                self.assertLessEqual(status.label.font().pointSize(),window.font().pointSize())
                self.assertIn("Не для внешних нейросетей", status.text())
                status.detail.click()
                self.assertEqual(details,[status.text()])
                self.assertIn("palette(mid)", split.styleSheet())
                self.assertEqual(split.orientation(),Qt.Orientation.Vertical)
                self.assertEqual(split.count(),2)
                split.setSizes([100,400])
                app.processEvents()
                small = split.sizes()[0]
                split.setSizes([400,100])
                app.processEvents()
                self.assertGreater(split.sizes()[0],small)
                for i in range(items.count()):
                    item=items.item(i)
                    finding=item.data(Qt.ItemDataRole.UserRole+2)
                    if finding["kind"]!="paranoid:address-geometry" or not finding["navigation"]:
                        continue
                    items.setCurrentRow(i)
                    items.itemClicked.emit(item)
                    nav=item.data(Qt.ItemDataRole.UserRole+3)
                    self.assertTrue(nav)
                    self.assertEqual(area.textCursor().position(),nav[0][0])
                    self.assertFalse(area.textCursor().hasSelection())
                    self.assertTrue(any(x.cursor.selectionStart()==nav[0][0] and x.cursor.selectionEnd()==nav[0][1]
                                        and x.format.background().color().name()=="#ffa747" for x in area.extraSelections()))
                    self.assertFalse(dialog.findChild(QPushButton,"manual_mask").isEnabled())
                    self.assertFalse(dialog.findChild(QPushButton,"manual_ignore").isEnabled())
                    self.assertIn("стр. "+str(finding["unit_index"]+1),item.text())
                    seen_pages.add(finding["unit_index"])
                return 0
            with patch.object(QDialog,"exec",inspect),patch.object(window,"_error") as err:
                window.preview_masked()
                err.assert_not_called()
            self.assertEqual(seen_pages,{0,1})
            self.assertEqual(store.snapshot(),before)
        finally:
            window.close()


    def test_geometry_without_address_hint_does_not_highlight_first_word(self):
        from pii_shield.masker import Finding
        from pii_shield_windows.text_coordinates import project_review_anchor, project_review_navigation
        units = ["Синтетика 😀", "Регистрационная запись\nОписание деятельности"]
        text = "\n".join(units)
        finding = Finding("paranoid:address-geometry", "", 0, unit_index=1)
        issues = inspect_masked(text, units=units, findings=[finding],
                               structural=[{"kind":"paranoid:address-geometry","value":"","unit_index":1}])
        self.assertEqual(len(issues),2)
        for issue in issues:
            self.assertFalse(issue["replaceable"])
            self.assertEqual(issue["navigation"],[])
            self.assertEqual(issue["navigation_kind"],"unit")
            self.assertEqual(project_review_navigation(text,text,issue),[])
            self.assertEqual(project_review_anchor(text,text,issue),
                             len((units[0]+"\n").encode("utf-16-le"))//2)


    def test_review_only_literal_coordinates_never_authorize_edit(self):
        from pii_shield.masker import Finding
        from pii_shield_windows.text_coordinates import project_review_navigation, qt_text_span
        prefix = 'ООО "'
        units = ["Синтетика 😀", 'строка\r\n'+prefix+'Условное; '+prefix+'Другое']
        text = "\n".join(units)
        pos = units[1].rindex(prefix)
        issue = inspect_masked(text, units=units,
                               findings=[Finding("ORG_AMBIGUOUS",prefix,pos,unit_index=1)])[0]
        absolute = len(units[0])+1+pos
        self.assertEqual(issue["navigation"],[[absolute,absolute+len(prefix)]])
        self.assertEqual(issue["navigation_kind"],"literal")
        self.assertFalse(issue["replaceable"])
        self.assertEqual(issue["length"],0)
        shown = _qt_normalize(text)
        self.assertEqual(project_review_navigation(text,shown,issue),
                         [qt_text_span(shown,shown.rindex(prefix),len(prefix))])
        self.assertEqual(project_review_spans(text,shown,[issue])[0][1:],(None,None))
        # Never search for a different matching occurrence on mismatch.
        wrong = inspect_masked(text,units=units,
                               findings=[Finding("ORG_AMBIGUOUS",prefix,0,unit_index=1)])[0]
        self.assertEqual(wrong["navigation"],[])
        token = "#ORG_1#~p"+"a"*24
        contained = inspect_masked(token,findings=[Finding("ORG_AMBIGUOUS","ORG",1)])[0]
        self.assertEqual(contained["navigation"],[])
        malformed = inspect_masked(text,findings=[Finding("ORG_AMBIGUOUS",prefix,absolute,absolute+1)])[0]
        self.assertEqual(malformed["navigation"],[])

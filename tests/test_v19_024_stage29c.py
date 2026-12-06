"""Интеграция Stage 29C: реальный синтетический PDF, локальные подтверждения."""
import copy
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import fitz
from PySide6.QtCore import Qt
from PySide6.QtGui import QTextCursor
from PySide6.QtWidgets import QApplication, QCheckBox, QDialog, QLabel, QListWidget, QPlainTextEdit, QPushButton
from pii_shield import Vault
from pii_shield_windows.engine import (EngineIssue, ScopedDocsMaskedProbe,
                                      load_document)
from legacy_adapter_fixtures import STAGE29B_SCOPED_ADAPTER, install

def setUpModule():
    install()

from pii_shield_windows.geometry_dialog import geometry_dialog, OriginalPageView, page_hints, exact_image_hints
from pii_shield_windows.geometry_review import GEOMETRY, RECEIPTS, review_page, confirm_page
from pii_shield_windows.manual_review import effective_analysis, set_decision
from pii_shield_windows.delivery import prepare_masked
from pii_shield_windows.portable import PortableStore


class Stage29CIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.engine = ScopedDocsMaskedProbe()

    def legacy(self, project_id="synthetic", extra=False):
        path = self.root / "legacy.pdf"
        with fitz.open() as doc:
            page = doc.new_page(width=400,height=200)
            writer = fitz.TextWriter(page.rect)
            font = fitz.Font("cjk")
            writer.append((40,60),"Описание условных работ",font=font,fontsize=10)
            if extra:
                writer.append((40,80),"Контроль 7654321",font=font,fontsize=10)
            writer.write_text(page)
            page.set_rotation(90)
            doc.save(path)
        source = load_document(path)
        analysis = self.engine.scan(project_id,source)
        old_sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        analysis["vault"]["meta"].update(adapter=STAGE29B_SCOPED_ADAPTER,engine_commit=old_sha)
        analysis.update(engine_adapter=STAGE29B_SCOPED_ADAPTER,engine_commit=old_sha)
        # Reproduce the historical page-only pair without any customer data.
        warning = dict(kind=GEOMETRY,value="",position=0,end=None,
                       unit_index=0,replaceable=False)
        analysis["boundary_residual"].append(copy.deepcopy(warning))
        analysis["masked_residual"].append(copy.deepcopy(warning))
        analysis["residual"].extend([copy.deepcopy(warning),copy.deepcopy(warning)])
        for regions in source.get("address_regions") or []:
            for region in regions or []:
                region.pop("geometry_reason",None)
        return {"id":project_id,"name":"Синтетика","source":source,"analysis":analysis}

    def review(self, project):
        effective, issues = effective_analysis(project)
        groups = [i for i in issues if i["kind"] == GEOMETRY]
        self.assertEqual(len(groups),1)
        self.assertEqual(groups[0]["geometry_group"],"address-geometry:unit:0")
        self.assertFalse(groups[0]["replaceable"])
        self.assertEqual(groups[0]["length"],0)
        vault = Vault.from_dict(effective["vault"])
        result,old,current,data = review_page(project,effective["masked"],vault,0)
        return effective,issues,groups[0],result,old,current,vault,data

    def test_legacy_confirmation_roundtrip_and_restart(self):
        store = PortableStore(self.root/"vault","synthetic-password")
        project = self.legacy(store.add_project("Синтетика"),extra=True)
        store.mutate(lambda s:s["projects"].__setitem__(0,project))
        before = store.snapshot()
        effective,issues,group,result,_,_,_,_ = self.review(store.current())
        self.assertTrue(result.can_confirm)
        self.assertEqual(group["navigation"],[])
        self.assertTrue(any(x.get("origin")=="boundary_residual" for x in group["geometry_evidence"]))
        self.assertTrue(any(x.get("origin")=="masked_residual" for x in group["geometry_evidence"]))
        for action in ("mask","ignore"):
            with self.assertRaises(EngineIssue):
                set_decision(project,group,action)
        with self.assertRaises(EngineIssue):
            confirm_page(project,0,result.review_id,False,())
        with self.assertRaises(EngineIssue):
            confirm_page(project,0,"stale",True,result.open_boundary_ranges)
        self.assertEqual(store.snapshot(),before)
        updated = confirm_page(project,0,result.review_id,True,result.open_boundary_ranges)
        self.assertEqual(updated["analysis"],project["analysis"])
        self.assertEqual(updated["source"],project["source"])
        self.assertEqual(json.loads(json.dumps(updated)),updated)
        store.mutate(lambda s:s["projects"].__setitem__(0,updated))
        reopened = PortableStore(store.root,"synthetic-password").current()
        after,remaining = effective_analysis(reopened)
        self.assertFalse(any(i["kind"]==GEOMETRY for i in remaining))
        self.assertEqual(after["masked"],effective["masked"])
        self.assertEqual(after["vault"],effective["vault"])
        old_other = {(i["kind"],i["value"]) for i in issues if i["kind"]!=GEOMETRY}
        self.assertTrue(old_other)
        self.assertTrue(old_other.issubset({(i["kind"],i["value"]) for i in remaining}))
        self.assertEqual(self.engine.restore(project["id"],after,after["masked"],mode="original")["restored"],
                         project["source"]["text"])
        with patch.object(self.engine,"scan",side_effect=AssertionError("rescan")):
            delivery = prepare_masked(reopened,self.engine)
        self.assertFalse(delivery.external_allowed)
        # Invalidated receipt must not remove the original warning.
        bad = copy.deepcopy(reopened)
        bad[RECEIPTS]["0"]["review_id"]="stale"
        self.assertTrue(any(i["kind"]==GEOMETRY for i in effective_analysis(bad)[1]))
        Path(project["source"]["path"]).unlink()
        blocked = effective_analysis(reopened)[1]
        self.assertEqual(next(i for i in blocked if i["kind"]==GEOMETRY)["geometry_state"],"unavailable")

    def test_dialog_requires_whole_page_and_each_range(self):
        p = self.legacy()
        _,_,_,result,old,current,vault,data = self.review(p)
        self.assertTrue(result.can_confirm)
        # A synthetic boundary classification is used solely to test UI
        # gating, not to manufacture an accepted engine receipt.
        view_result = replace(result,state="requires_boundary_review",open_boundary_ranges=((0,4),))
        def capture(dialog):
            button = dialog.findChild(QPushButton,"geometry_confirm_page")
            whole = dialog.findChild(QCheckBox,"geometry_whole_page")
            item = dialog.findChild(QCheckBox,"geometry_non_address_0")
            self.assertIsNotNone(button)
            self.assertFalse(button.isEnabled())
            whole.setChecked(True)
            self.assertFalse(button.isEnabled())
            item.setChecked(True)
            self.assertTrue(button.isEnabled())
            item.setChecked(False)
            self.assertFalse(button.isEnabled())
            item.setChecked(True)
            return QDialog.DialogCode.Accepted
        with patch.object(QDialog,"exec",capture):
            self.assertEqual(geometry_dialog(None,view_result,old,current,vault,data,0),((0,4),))
        with patch.object(QDialog,"exec",return_value=QDialog.DialogCode.Rejected):
            self.assertIsNone(geometry_dialog(None,result,old,current,vault,data,0))
        self.assertNotIn(RECEIPTS,p)

    def test_interleaved_address_not_confirmable_while_open(self):
        # Reuse the previous GUI regression's synthetic table, not a real PDF.
        from test_v19_023_stage29b import Stage29B, PREFIX
        fixture = Stage29B()
        fixture.setUp()
        try:
            source,_ = fixture.pdf(interleaved=True)
            p = {"id":"p","source":source,"analysis":self.engine.scan("p",source)}
            effective,issues,group,result,_,_,_,_ = self.review(p)
            self.assertFalse(result.can_confirm)
            self.assertEqual(result.state,"remaining_address_evidence")
            self.assertTrue(group["navigation"])
            with self.assertRaises(EngineIssue):
                confirm_page(p,0,"invented",True,())
            first = PREFIX+"г Примерный,"
            second = "ул. Условная Тестовая, д. 987, помещ. 3Ц"
            for value in (first,second):
                p = set_decision(p,{"kind":"manual:selection","value":value},"mask")
            after,issues,group,result,_,_,_,_ = self.review(p)
            self.assertTrue(result.can_confirm)
            self.assertIn("Основной вид",after["masked"])
            self.assertIn("деятельности",after["masked"])
            updated = confirm_page(p,0,result.review_id,True,result.open_boundary_ranges)
            restored,remaining = effective_analysis(updated)
            self.assertFalse(any(i["kind"]==GEOMETRY for i in remaining))
            self.assertEqual(self.engine.restore("p",restored,restored["masked"],mode="original")["restored"],source["text"])
            # New independent manual edit must invalidate earlier confirmations.
            changed = set_decision(updated,{"kind":"manual:selection","value":"деятельности"},"mask")
            self.assertNotIn(RECEIPTS,changed)
            self.assertTrue(any(i["kind"]==GEOMETRY for i in effective_analysis(changed)[1]))
        finally:
            fixture.doCleanups()

    def test_original_pdf_zoom_and_fit_do_not_change_project(self):
        p = self.legacy()
        before = copy.deepcopy(p)
        _,_,_,result,old,current,vault,data = self.review(p)
        def capture(dialog):
            purpose = dialog.findChild(QLabel,"geometry_purpose")
            steps = dialog.findChild(QLabel,"geometry_steps")
            self.assertIn("не смогла автоматически",purpose.text())
            self.assertIn("Слева",steps.text())
            self.assertIn("Справа",steps.text())
            self.assertIsNotNone(dialog.findChild(QLabel,"geometry_no_hint"))
            view = dialog.findChild(OriginalPageView)
            image = dialog.findChild(QLabel,"geometry_original_image")
            zoom = dialog.findChild(QLabel,"geometry_zoom_percent")
            self.assertFalse(image.pixmap().isNull())
            width = image.pixmap().width()
            dialog.findChild(QPushButton,"geometry_zoom_in").click()
            self.assertGreater(image.pixmap().width(),width)
            self.assertEqual(zoom.text(),"125 %")
            dialog.findChild(QPushButton,"geometry_zoom_out").click()
            self.assertEqual(image.pixmap().width(),width)
            self.assertEqual(zoom.text(),"100 %")
            view.scroll.resize(330,260)
            view.scroll.viewport().resize(300,220)
            dialog.findChild(QPushButton,"geometry_fit_page").click()
            self.assertLessEqual(image.pixmap().width(),300)
            self.assertLessEqual(image.pixmap().height(),220)
            dialog.findChild(QPushButton,"geometry_fit_width").click()
            self.assertGreater(image.pixmap().height(),220)
            self.assertFalse(dialog.findChild(QPushButton,"geometry_confirm_page").isEnabled())
            return QDialog.DialogCode.Rejected
        with patch.object(QDialog,"exec",capture):
            self.assertIsNone(geometry_dialog(None,result,old,current,vault,data,0))
        self.assertEqual(p,before)

    def test_page_only_warning_masks_in_same_window_and_refreshes(self):
        from pii_shield_windows.ui import MainWindow
        from pii_shield_windows.text_coordinates import qt_text_span
        store = PortableStore(self.root/"gui-vault","synthetic-password")
        key = store.add_project("Синтетика")
        seed = self.legacy(key,extra=True)
        path = self.root/"two-pages.pdf"
        with fitz.open(seed["source"]["path"]) as original, fitz.open() as multi:
            multi.insert_pdf(original)
            multi.insert_pdf(original)
            multi.save(path)
        source = load_document(path)
        analysis = self.engine.scan(key,source)
        warning = dict(kind=GEOMETRY,value="",position=0,end=None,
                       unit_index=1,replaceable=False)
        analysis["boundary_residual"].append(copy.deepcopy(warning))
        analysis["masked_residual"].append(copy.deepcopy(warning))
        analysis["residual"].extend([copy.deepcopy(warning),copy.deepcopy(warning)])
        p = {"id":key,"name":"Синтетика","source":source,"analysis":analysis}
        store.mutate(lambda s:s["projects"].__setitem__(0,p))
        before = store.snapshot()
        window = MainWindow(store)
        opened = []
        def select(view,value):
            a,b = qt_text_span(view.toPlainText(),view.toPlainText().index(value),len(value))
            c = QTextCursor(view.document())
            c.setPosition(a)
            c.setPosition(b,QTextCursor.MoveMode.KeepAnchor)
            view.setTextCursor(c)
        def capture(dialog):
            if dialog.objectName()=="address_geometry_dialog":
                opened.append(dialog)
                self.assertIn("страница 2 из 2",dialog.windowTitle())
                view = dialog.findChild(QPlainTextEdit,"geometry_masked_text")
                transfer = dialog.findChild(QPushButton,"geometry_transfer_selection")
                self.assertEqual(transfer.text(),"Обезличить выделенное")
                self.assertFalse(transfer.isEnabled())
                marks = [(m.cursor.selectedText(),m.format.background().color().name())
                         for m in view.extraSelections()]
                self.assertIn(("7654321","#b9deff"),marks)
                original = dialog.findChild(QPlainTextEdit,"geometry_source_text")
                self.assertIn(("7654321","#b9deff"),[(m.cursor.selectedText(),m.format.background().color().name())
                                                     for m in original.extraSelections()])
                whole = dialog.findChild(QCheckBox,"geometry_whole_page")
                whole.setChecked(True)
                self.assertTrue(dialog.findChild(QPushButton,"geometry_confirm_page").isEnabled())
                # A partial word cannot be masked even by a programmatic click.
                select(view,"писан")
                self.assertFalse(transfer.isEnabled())
                transfer.click()
                self.assertEqual(store.snapshot(),before)
                select(view,"7654321")
                self.assertTrue(transfer.isEnabled())
                self.assertIn("2",dialog.findChild(QLabel,"geometry_selection_note").text())
                transfer.click()
                self.assertEqual(dialog.result(),0)
                self.assertEqual(len(opened),1)
                self.assertFalse(whole.isChecked())
                self.assertFalse(dialog.findChild(QPushButton,"geometry_confirm_page").isEnabled())
                self.assertNotIn("7654321",view.toPlainText())
                self.assertIn("#CUSTOM_",view.toPlainText())
                self.assertIn("Обезличено совпадений: 2",dialog.findChild(QLabel,"geometry_action_status").text())
                self.assertFalse(any(m.cursor.selectedText()=="7654321" for m in view.extraSelections()))
                self.assertIn("7654321",original.toPlainText())
                after,remaining = effective_analysis(store.current())
                self.assertNotIn("7654321",after["masked"])
                self.assertNotIn(RECEIPTS,store.current())
                self.assertEqual(self.engine.restore(key,after,after["masked"],mode="original")["restored"],source["text"])
                # A second action in the SAME dialog updates the same project.
                select(view,"Описание")
                self.assertTrue(transfer.isEnabled())
                transfer.click()
                self.assertNotIn("Описание",view.toPlainText())
                self.assertFalse(whole.isChecked())
                self.assertEqual(len(store.current()["review_decisions"]),2)
                whole.setChecked(True)
                self.assertTrue(dialog.findChild(QPushButton,"geometry_confirm_page").isEnabled())
                return QDialog.DialogCode.Accepted
            items = dialog.findChild(QListWidget,"review_issues")
            self.assertIsNotNone(items)
            i = next(i for i in range(items.count()) if items.item(i).data(Qt.ItemDataRole.UserRole+2).get("geometry_group"))
            button = dialog.findChild(QPushButton,"geometry_review_page")
            ordinary = next(j for j in range(items.count())
                            if items.item(j).data(Qt.ItemDataRole.UserRole+2)["kind"] == "paranoid:long-digit-run")
            items.setCurrentRow(ordinary)
            self.assertFalse(button.isEnabled())
            self.assertEqual(button.styleSheet(),"")
            items.setCurrentRow(i)
            self.assertTrue(button.isEnabled())
            self.assertIn("background-color: #FFA747",button.styleSheet())
            self.assertIn("color: #382008",button.styleSheet())
            self.assertIn("QPushButton:focus",button.styleSheet())
            self.assertIn("Нужно проверить адреса [стр. 2]",items.item(i).text())
            self.assertNotIn(GEOMETRY,items.item(i).text())
            heading = dialog.findChild(QLabel,"review_preview_heading")
            self.assertIn("стр. 2",heading.text())
            self.assertIn("не выделен",heading.text())
            self.assertFalse(dialog.findChild(QPushButton,"manual_mask").isEnabled())
            self.assertFalse(dialog.findChild(QPushButton,"manual_ignore").isEnabled())
            dialog.findChild(QPushButton,"geometry_review_page").click()
            area = dialog.findChild(QPlainTextEdit,"masked_preview_text")
            self.assertNotIn("7654321",area.toPlainText())
            self.assertNotIn("Описание",area.toPlainText())
            self.assertTrue(store.current().get(RECEIPTS))
            self.assertFalse(any(x.get("geometry_group") for x in effective_analysis(store.current())[1]))
            self.assertFalse(button.isEnabled())
            self.assertEqual(button.styleSheet(),"")
            return QDialog.DialogCode.Rejected
        try:
            with patch.object(QDialog,"exec",capture),patch.object(window,"_error") as err:
                window.preview_masked()
                err.assert_not_called()
            self.assertEqual(len(opened),1)
            reopened = PortableStore(store.root,"synthetic-password").current()
            after,_ = effective_analysis(reopened)
            self.assertEqual(self.engine.restore(key,after,after["masked"],mode="original")["restored"],source["text"])
            self.assertTrue(reopened.get(RECEIPTS))
        finally:
            window.close()

    def test_image_hints_require_unique_exact_literal(self):
        with fitz.open() as doc:
            page = doc.new_page(width=400,height=200)
            page.insert_text((20,30),"alpha 7654321")
            page.insert_text((20,50),"beta beta")
            text = page.get_text()
            a = text.index("7654321")
            b = text.index("beta")
            hints = exact_image_hints(page,text,[(a,a+7),(b,b+4)],[])
            self.assertEqual(len(hints),1)
            self.assertEqual(page.get_textbox(hints[0][0]),"7654321")
            self.assertEqual(hints[0][1],"#B9DEFF")
            self.assertEqual(exact_image_hints(page,text,[],[(b,b+4)]),[])

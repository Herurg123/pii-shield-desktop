"""Синтетическая регрессия: address-field захватывает существующий тег."""
import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication,QDialog,QListWidget,QPushButton,QLabel
from pii_shield import Vault,unmask_text
from pii_shield_windows.engine import ScopedDocsMaskedProbe,EngineIssue,fingerprint
from pii_shield_windows.manual_review import effective_analysis,set_decision,mask_block_reason,can_review_address,review_pending
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.ui import MainWindow

VALUE="неизвестная строка адреса"
RAW="Юридический адрес\n"+VALUE+"\nПроизводство условных изделий\nСотрудники\nПочта: sample@example.test\nКод 12345678"
CHOICE={"kind":"manual:selection","value":VALUE}


def source():
    return {"format":".paste","path":"","text":RAW,"sha256":fingerprint(RAW.encode("utf-8"))}


def broad(project):
    effective,issues=effective_analysis(project)
    issue=next(i for i in issues if i["kind"].startswith("paranoid:address-") and not i["replaceable"])
    return effective,issue


class ReviewBoundaries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=QApplication.instance() or QApplication([])

    def test_overlap_refused_without_changing_existing_decision(self):
        engine=ScopedDocsMaskedProbe()
        p={"id":"p","source":source(),"analysis":engine.scan("p",source())}
        p=set_decision(p,CHOICE,"mask")
        effective,issue=broad(p)
        self.assertIn("Только проверка",mask_block_reason(effective["masked"],issue))
        before=copy.deepcopy(p)
        with self.assertRaises(EngineIssue):
            set_decision(p,issue,"mask")
        self.assertEqual(p,before)
        self.assertEqual(effective_analysis(p)[0],effective)
        restored,unknown=unmask_text(effective["masked"],Vault.from_dict(effective["vault"]),mode="sequential")
        self.assertFalse(unknown)
        self.assertEqual(restored,RAW)
        self.assertFalse(issue["ignored"])
        if not issue["length"] and not can_review_address(issue):
            with self.assertRaises(EngineIssue):
                set_decision(p,issue,"ignore")

    def test_overlap_and_partial_boundary(self):
        tag="#CUSTOM_340282366920938463463374607431768211456#~p1234567890abcdef12345678"
        text="Prefix "+tag+" Tail 12345678"
        self.assertTrue(mask_block_reason(text,{"value":tag+" Tail"}))
        self.assertTrue(mask_block_reason(text,{"value":"abcdef12345678 Tail"}))
        self.assertFalse(mask_block_reason(text,{"value":"Tail"}))

    def test_gui_disables_only_unsafe_mask_button(self):
        with tempfile.TemporaryDirectory() as root:
            store=PortableStore(Path(root)/"state","synthetic-password")
            window=MainWindow(store)
            try:
                window.create_project("Синтетика")
                window._source_input(source())
                window._save_review_choice(CHOICE,"mask")
                effective,issue=broad(store.current())
                before=store.snapshot()
                def inspect(dialog):
                    items=dialog.findChild(QListWidget,"review_issues")
                    mask=dialog.findChild(QPushButton,"manual_mask")
                    ignore=dialog.findChild(QPushButton,"manual_ignore")
                    select=dialog.findChild(QPushButton,"manual_selection")
                    index=next(i for i in range(items.count()) if items.item(i).data(Qt.ItemDataRole.UserRole+2)["kind"].startswith("paranoid:address-"))
                    items.setCurrentRow(index)
                    self.assertFalse(mask.isEnabled())
                    selected=items.currentItem().data(Qt.ItemDataRole.UserRole+2)
                    self.assertEqual(ignore.isEnabled(),can_review_address(selected))
                    self.assertTrue(select.isEnabled())
                    self.assertTrue(any("Только проверка" in l.text() for l in dialog.findChildren(QLabel)))
                    mask.click()
                    self.assertEqual(store.snapshot(),before)
                    return 0
                with patch.object(QDialog,"exec",inspect),patch.object(window,"_error") as err:
                    window.preview_masked()
                    err.assert_not_called()
            finally:
                window.close()

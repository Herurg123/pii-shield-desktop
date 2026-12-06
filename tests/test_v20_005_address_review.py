"""Локальная ручная проверка одного адресного ориентира; синтетика."""
import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication,QDialog,QListWidget,QPushButton,QMessageBox
from pii_shield_windows.engine import ScopedDocsMaskedProbe,EngineIssue,fingerprint
from pii_shield_windows.manual_review import (effective_analysis,set_decision,
    can_review_address,review_pending,review_history_text)
from pii_shield_windows.delivery import prepare_masked
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.ui import MainWindow

RAW="Почта: sample@example.test\nДругие сведения: альфа"
SOURCE={"format":".paste","path":"","text":RAW,"sha256":fingerprint(RAW.encode("utf-8"))}


def findings(*args, **kwargs):
    # Два независимых ориентира одинакового вида и с пустым value.
    def item(a,b):
        return dict(kind="paranoid:address-ambiguous",value="",position=0,length=0,
                    replaceable=False,structural=False,unit_index=None,
                    navigation=[[a,b]],navigation_kind="anchor",navigation_anchor=None,
                    reason="Синтетическое замечание")
    return [item(0,5),item(6,10),dict(item(0,5),kind="paranoid:address-geometry")]


class AddressReview(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=QApplication.instance() or QApplication([])

    def test_exact_review_binding_and_independent_delivery(self):
        engine=ScopedDocsMaskedProbe()
        p={"id":"p","source":copy.deepcopy(SOURCE),"analysis":engine.scan("p",SOURCE)}
        with patch("pii_shield_windows.manual_review.inspect_project_mask",side_effect=findings):
            before, issues=effective_analysis(p)
            self.assertTrue(can_review_address(issues[0]))
            self.assertFalse(can_review_address(issues[2]))
            with self.assertRaises(EngineIssue):
                set_decision(p,issues[2],"ignore")
            with self.assertRaises(EngineIssue):
                set_decision(p,dict(issues[0],navigation=[[1,4]]),"ignore")
            with self.assertRaises(EngineIssue):
                set_decision(p,issues[0],"mask")
            q=set_decision(p,issues[0],"ignore")
            after, checked=effective_analysis(q)
            self.assertEqual(before["masked"],after["masked"])
            self.assertEqual(before["vault"],after["vault"])
            self.assertEqual([review_pending(x) for x in checked],[False,True,True])
            self.assertFalse(checked[0]["ignored"])
            self.assertFalse(after["export_allowed"])
            self.assertIn("Адрес проверен вручную: действует",review_history_text(q))
            with self.assertRaises(EngineIssue):
                set_decision(q,issues[0],"ignore")
            self.assertFalse(prepare_masked(q,engine).external_allowed)
            self.assertFalse(prepare_masked(q,engine).eligible)
            changed=set_decision(q,{"kind":"manual:selection","value":"альфа"},"mask")
            self.assertTrue(all(review_pending(x) for x in effective_analysis(changed)[1]))
            q["review_decisions"].pop()
            self.assertTrue(all(review_pending(x) for x in effective_analysis(q)[1]))

    def test_dialog_confirmation_persistence_and_undo(self):
        with tempfile.TemporaryDirectory() as folder:
            store=PortableStore(Path(folder)/"state","synthetic-password")
            window=MainWindow(store)
            try:
                window.create_project("Синтетика")
                window._source_input(copy.deepcopy(SOURCE))
                with patch("pii_shield_windows.manual_review.inspect_project_mask",side_effect=findings):
                    before=store.snapshot()
                    def inspect(dialog):
                        items=dialog.findChild(QListWidget,"review_issues")
                        button=dialog.findChild(QPushButton,"manual_ignore")
                        items.setCurrentRow(0)
                        self.assertTrue(button.isEnabled())
                        with patch.object(QMessageBox,"question",return_value=QMessageBox.StandardButton.No):
                            button.click()
                        self.assertEqual(store.snapshot(),before)
                        with patch.object(QMessageBox,"question",return_value=QMessageBox.StandardButton.Yes):
                            button.click()
                        self.assertEqual(items.count(),2)
                        return 0
                    with patch.object(QDialog,"exec",inspect),patch.object(window,"_error") as error:
                        window.preview_masked()
                        error.assert_not_called()
                    current=store.current()
                    self.assertFalse(review_pending(effective_analysis(current)[1][0]))
                    reopened=PortableStore(Path(folder)/"state","synthetic-password")
                    self.assertFalse(review_pending(effective_analysis(reopened.current())[1][0]))
                    window._review_undo=None
                    self.assertTrue(window.undo_review_choice())
                    self.assertTrue(review_pending(effective_analysis(store.current())[1][0]))
            finally:
                window.close()

"""Подтверждение буквального оранжевого фрагмента: только синтетика."""
import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QDialog, QListWidget, QPushButton, QLabel
from pii_shield_windows.engine import load_document
from pii_shield_windows.manual_review import effective_analysis, highlighted_manual_choice
from pii_shield_windows.pdf_text import write_local_pdf
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.ui import MainWindow
from pii_shield_windows.delivery import prepare_masked

VALUE = "условная зона альфа"
BODY = "Описание: " + VALUE
KIND = "paranoid:address-field"


def literal(text, value=VALUE):
    start = text.index(value)
    return dict(kind=KIND, value=value, position=0, length=0,
                replaceable=False, structural=False, unit_index=0,
                navigation=[[start, start+len(value)]], navigation_kind="literal",
                navigation_anchor=None, reason="Синтетическое подозрение")


class HighlightBounds(unittest.TestCase):
    def test_exact_literal_and_known_span(self):
        issue = literal(BODY)
        choice, span, count = highlighted_manual_choice(BODY, issue, ".pdf")
        self.assertEqual(choice, {"kind": "manual:selection", "value": VALUE})
        self.assertEqual(span, (len("Описание: "), len(BODY)))
        self.assertEqual(count, 1)
        exact = dict(issue, position=span[0], length=len(VALUE), navigation=[])
        self.assertEqual(highlighted_manual_choice(BODY, exact, ".pdf"), (choice, span, 1))
        self.assertEqual(highlighted_manual_choice(BODY+" / "+VALUE, issue, ".pdf")[2], 2)

    def test_reject_unsafe_hints_and_partial_word(self):
        issue = literal(BODY)
        for changed in (
                dict(issue, navigation_kind="anchor"),
                dict(issue, navigation_kind="diagnostic"),
                dict(issue, navigation_kind="hints"),
                dict(issue, structural=True),
                dict(issue, geometry_group="page"),
                dict(issue, navigation=[[0, len(BODY)]]),
                dict(issue, navigation=issue["navigation"]*2),
                dict(issue, kind="paranoid:person-boundary"),
                dict(issue, value=""),
                dict(issue, position=len("Описание: "), length=len(VALUE), navigation_kind="hints"),
        ):
            self.assertIsNone(highlighted_manual_choice(BODY, changed, ".pdf"))
        self.assertIsNone(highlighted_manual_choice(BODY+"бета", issue, ".pdf"))
        token = "#EMAIL_1#~p" + "a"*24
        self.assertIsNone(highlighted_manual_choice(token, literal(token, token), ".pdf"))


class HighlightGUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_pdf_review_only_literal_button_and_restore(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = root/"synthetic.pdf"
            write_local_pdf([BODY + "\nПочта: sample@example.test"], path)
            store = PortableStore(root/"state", "synthetic-password")
            window = MainWindow(store)
            try:
                window.create_project("Синтетика")
                window._source_input(load_document(path))
                before = copy.deepcopy(store.current())
                original, _ = effective_analysis(before)
                self.assertIn(VALUE, original["masked"])
                self.assertTrue(original["entities"])

                def findings(*args, **kwargs):
                    # Контролируемый остаток вместо зависимости от эвристики
                    # адресного детектора. Реальная замена, PDF и Vault.
                    text = args[2]
                    if not isinstance(text, str):
                        raise AssertionError("Ожидался текст текущей маски")
                    return [literal(text)] if VALUE in text else []

                def inspect(dialog):
                    items = dialog.findChild(QListWidget, "review_issues")
                    button = dialog.findChild(QPushButton, "manual_mask")
                    label = dialog.findChild(QLabel, "manual_proposed_token")
                    items.setCurrentRow(0)
                    self.assertTrue(button.isEnabled())
                    self.assertIn("Если согласны с оранжевым выделением", label.text())
                    self.assertIn("Обезличить выделенное", label.text())
                    button.click()
                    self.assertEqual(items.count(), 0)
                    return 0

                with patch("pii_shield_windows.manual_review.inspect_project_mask", side_effect=findings):
                    with patch.object(QDialog, "exec", inspect), patch.object(window, "_error") as error:
                        window.preview_masked()
                        error.assert_not_called()
                    current = store.current()
                    effective, _ = effective_analysis(current)
                    self.assertNotIn(VALUE, effective["masked"])
                    self.assertEqual(current["analysis"], before["analysis"])
                    self.assertEqual(current["source"], before["source"])
                    self.assertEqual(current["review_decisions"][-1],
                                     {"kind":"manual:selection", "value":VALUE, "action":"mask"})
                    report = window.engine.restore(current["id"], effective, effective["masked"], mode="original")
                    self.assertEqual(report["restored"], before["source"]["text"])
                    self.assertFalse(prepare_masked(current, window.engine).external_allowed)
                    self.assertTrue(window.undo_review_choice())
                    self.assertIn(VALUE, effective_analysis(store.current())[0]["masked"])
            finally:
                window.close()

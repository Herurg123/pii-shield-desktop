"""Сквозные GUI регрессии выделения сущностей и точности координат."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QDialog, QPlainTextEdit, QListWidget
from PySide6.QtCore import Qt
from PySide6.QtGui import QPalette, QTextCursor
from PySide6.QtTest import QTest

from pii_shield_windows.engine import PublicDocsMaskedProbe, fingerprint
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.review import inspect_masked
from pii_shield_windows.ui import MainWindow


class MatchAndHighlightTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = PortableStore(Path(self.temp.name), "synthetic")
        self.window = MainWindow(self.store, PublicDocsMaskedProbe())
        self.window.create_project("Синтетический")

    def tearDown(self):
        self.window.close()
        self.temp.cleanup()

    def test_manual_selection_gray_and_issue_selection_orange(self):
        from pii_shield_windows.ui import ReviewEditor
        editor = ReviewEditor()
        editor.setPlainText("Синтетический фрагмент")
        editor.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse |
                                       Qt.TextInteractionFlag.TextSelectableByKeyboard)
        editor.show()
        self.app.processEvents()
        cursor = editor.textCursor()
        cursor.setPosition(0)
        cursor.setPosition(5, QTextCursor.MoveMode.KeepAnchor)
        editor.set_issue_cursor(cursor)
        role = QPalette.ColorRole.Highlight
        group = QPalette.ColorGroup.Active
        self.assertEqual(editor.palette().color(group,role).name(),"#ffa747")
        QTest.mouseClick(editor.viewport(),Qt.MouseButton.LeftButton)
        self.assertEqual(editor.palette().color(group,role).name(),"#52616b")
        editor.setTextCursor(cursor)
        self.assertEqual(editor.textCursor().selectedText(),"Синте")
        self.assertEqual(editor.palette().color(group,role).name(),"#52616b")
        editor.set_issue_cursor(cursor)
        QTest.keyClick(editor,Qt.Key.Key_Right,Qt.KeyboardModifier.ShiftModifier)
        self.assertEqual(editor.palette().color(group,role).name(),"#52616b")
        editor.close()

    def test_clicking_original_selects_matching_token(self):
        text = "Почта: alias@example.test, телефон +7 000 111 22 33"
        source = {"text":text, "sha256": fingerprint(text.encode("utf-8")),
                  "format":".paste", "path":""}
        self.window._source_input(source)
        original = self.window.source.objects
        masked = self.window.masked.objects
        self.assertGreater(original.count(), 0)
        self.assertGreater(masked.count(), 0)
        index = next(i for i in range(original.count())
                     if original.item(i).data(Qt.ItemDataRole.UserRole))
        original.setCurrentItem(original.item(index))
        wanted = original.item(index).data(Qt.ItemDataRole.UserRole)
        matched = [masked.item(i) for i in range(masked.count())
                   if masked.item(i).data(Qt.ItemDataRole.UserRole) == wanted]
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0].background().color().name().lower(), "#ffbb65")
        self.assertFalse(matched[0].isSelected())

    def test_many_original_spellings_link_to_one_token(self):
        from pii_shield_windows.entity_links import linked_rows
        # Модельная проверка: один устойчивый ключ допускает две строки.
        fake = {
            "entities": [{"key": "ORG_1", "label": "ORG", "value": "ООО «Пример»",
                          "token": "#ORG_1#", "count": 2}],
            "vault": {"entities": {"ORG_1": {
                "variants": ['ООО «Пример»', 'ООО "ПРИМЕР"']
            }}},
        }
        original, masked = linked_rows(fake)
        self.assertEqual(len(original), 2)
        self.assertEqual(len(masked), 1)
        self.assertEqual(original[0][1], masked[0][1])
        self.assertEqual(original[1][1], masked[0][1])

    def test_stale_suspicion_row_has_no_matching_token(self):
        source = self.window.source.objects
        masked = self.window.masked.objects
        text = "Контакт: test@example.test"
        self.window._source_input({
            "text":text, "sha256": fingerprint(text.encode("utf-8")),
            "format":".paste", "path":"",
        })
        self.assertGreater(masked.count(), 0)
        source.setCurrentItem(source.item(0))
        self.assertTrue(any(
            masked.item(i).background().color().name().lower() == "#ffbb65"
            for i in range(masked.count())
        ))
        source.clearSelection()
        self.assertFalse(masked.selectedItems())
        self.assertFalse(any(
            masked.item(i).background().color().name().lower() == "#ffbb65"
            for i in range(masked.count())
        ))

    def test_csv_review_only_org_hint_is_visible_without_replacement(self):
        from PySide6.QtWidgets import QPushButton
        from pii_shield_windows.engine import ScopedDocsMaskedProbe
        from pii_shield_windows.manual_review import effective_analysis
        # The incomplete quoted name deliberately exercises the accepted
        # engine's ambiguous organization detector, not a simulated finding.
        self.window.close()
        self.window = MainWindow(self.store, ScopedDocsMaskedProbe())
        path = Path(self.temp.name) / "synthetic.csv"
        path.write_bytes('Заголовок;Значение\r\nОрганизация;ООО "Условное название\r\nПримечание;42\r\n'.encode("utf-8"))
        self.window.load_source_path(str(path))
        before = self.store.snapshot()
        effective, issues = effective_analysis(self.store.current())
        expected = [i for i in issues if i["kind"]=="ORG_AMBIGUOUS"]
        self.assertTrue(expected)
        self.assertTrue(all(i["navigation_kind"]=="literal" for i in expected))
        checked = []
        def capture(dialog):
            area = dialog.findChild(QPlainTextEdit,"masked_preview_text")
            items = dialog.findChild(QListWidget,"review_issues")
            for n in range(items.count()):
                item = items.item(n)
                finding = item.data(Qt.ItemDataRole.UserRole+2)
                if finding["kind"] != "ORG_AMBIGUOUS":
                    continue
                items.setCurrentRow(n)
                items.itemClicked.emit(item)
                nav = item.data(Qt.ItemDataRole.UserRole+3)
                self.assertTrue(nav)
                self.assertEqual(area.textCursor().position(),nav[0][0])
                self.assertFalse(area.textCursor().hasSelection())
                self.assertTrue(any(x.cursor.selectedText()==finding["value"]
                                    and x.format.background().color().name()=="#ffa747"
                                    for x in area.extraSelections()))
                self.assertFalse(dialog.findChild(QPushButton,"manual_mask").isEnabled())
                self.assertFalse(dialog.findChild(QPushButton,"manual_ignore").isEnabled())
                checked.append(finding["value"])
            return 0
        with patch.object(QDialog,"exec",capture),patch.object(self.window,"_error") as err:
            self.window.preview_masked()
            err.assert_not_called()
        self.assertEqual(len(checked),len(expected))
        self.assertEqual(self.store.snapshot(),before)

    def test_crlf_and_emoji_spans_select_exact_risky_text(self):
        # Вымышленные регистрационные строки и даты из будущего для проверки координат.
        raw = (
            "Начало 🎯\r\n"
            "Сведения о макетной организации\r\n"
            "Регистрация: № ЛС00000001 00001Н от 01.01.2099\r\n"
            "Деятельность № 0000-00001-00/00000002 от 02.01.2099\r\n"
            "Дополнительные виды № 0000-00001-00/00000003 от 02.01.2099\r\n"
            "Кредитную карту 0000 0011 1178 1325 проверьте."
        )
        self.window._source_input({
            "text":raw, "sha256": fingerprint(raw.encode("utf-8")),
            "format":".paste", "path":"",
        })
        obtained = {}
        def capture(dialog):
            area = dialog.findChildren(QPlainTextEdit)[0]
            displayed = area.toPlainText()
            issues = inspect_masked(displayed)
            initial = [q.cursor.selectedText().replace("\u2029", "\n")
                       for q in area.extraSelections()]
            obtained["expected"] = [i["value"] for i in issues]
            obtained["selected"] = initial
            lst = dialog.findChildren(QListWidget)[0]
            self.assertEqual(lst.count(), len(issues))
            for index in range(lst.count()):
                lst.setCurrentRow(index)
                lst.itemClicked.emit(lst.item(index))
                self.assertEqual(
                    area.textCursor().selectedText().replace("\u2029", "\n"),
                    issues[index]["value"] if issues[index]["replaceable"] else "",
                )
                if not issues[index]["replaceable"]:
                    self.assertTrue(any(
                        q.cursor.selectedText().replace("\u2029", "\n") == issues[index]["value"]
                        and q.format.background().color().name() == "#ffa747"
                        for q in area.extraSelections()
                    ))
            return 0
        with patch("pii_shield_windows.ui.QDialog.exec", capture):
            self.window.preview_masked()
        self.assertGreater(len(obtained["expected"]), 1)
        self.assertEqual(obtained["selected"], obtained["expected"])



if __name__ == "__main__":
    unittest.main()

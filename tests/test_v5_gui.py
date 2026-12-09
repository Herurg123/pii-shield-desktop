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
        import copy
        from PySide6.QtWidgets import QPushButton, QLabel, QMessageBox
        from pii_shield_windows.engine import ScopedDocsMaskedProbe, EngineIssue
        from pii_shield_windows.manual_review import effective_analysis
        from pii_shield_windows.delivery import prepare_masked
        from pii_shield_windows.text_coordinates import qt_text_span
        # Исходный исторический CSV сохранён: реальные незакрытые кавычки,
        # реальный детектор ORG_AMBIGUOUS, никаких подмен findings.
        self.window.close()
        self.window = MainWindow(self.store, ScopedDocsMaskedProbe())
        path = Path(self.temp.name) / "synthetic.csv"
        path.write_bytes('Заголовок;Значение\r\nОрганизация;ООО "Условное название\r\nПримечание;42\r\n'.encode("utf-8"))
        self.window.load_source_path(str(path))
        before = self.store.snapshot()
        project_before = copy.deepcopy(self.store.current())
        original_bytes = path.read_bytes()
        effective, issues = effective_analysis(project_before)
        expected = [i for i in issues if i["kind"] == "ORG_AMBIGUOUS"]
        self.assertEqual(len(expected), 1)
        finding = expected[0]
        self.assertEqual(finding["value"], 'ООО "')
        self.assertEqual(finding["navigation_kind"], "literal")
        self.assertFalse(finding["replaceable"])
        self.assertFalse(finding["structural"])
        self.assertEqual(finding["length"], 0)
        self.assertEqual(len(finding["navigation"]), 1)
        a, b = finding["navigation"][0]
        self.assertEqual(effective["masked"][a:b], finding["value"])
        self.assertEqual(effective["masked"].count(finding["value"]), 1)
        self.assertTrue(effective["masked"][b:].startswith("Условное название"))
        self.assertFalse(prepare_masked(project_before, self.window.engine).external_allowed)
        errors = []
        exceptions = []
        visited = []

        def check_mask(value, start, end):
            current = self.store.current()
            after, _ = effective_analysis(current)
            manual = [e for e in after["entities"] if e.get("manual")]
            self.assertEqual(len(manual), 1)
            token = manual[0]["token"]
            self.assertEqual(manual[0]["label"], "CUSTOM")
            self.assertEqual(manual[0]["value"], value)
            self.assertEqual(manual[0]["count"], 1)
            self.assertEqual(after["masked"], effective["masked"][:start] + token + effective["masked"][end:])
            self.assertEqual(current["review_decisions"],
                             [{"kind": "manual:selection", "value": value, "action": "mask"}])
            self.assertEqual(current["analysis"], project_before["analysis"])
            self.assertEqual(current["source"], project_before["source"])
            self.assertEqual(path.read_bytes(), original_bytes)
            # Сверяем каждое прежнее соответствие, даже если исходный
            # CSV не содержал иных автоматически заменённых объектов.
            for key, entry in effective["vault"]["entities"].items():
                self.assertEqual(after["vault"]["entities"][key], entry)
            for key in ("project_id", "source_sha256", "adapter", "tag_scope_v1"):
                self.assertEqual(after["vault"]["meta"][key], effective["vault"]["meta"][key])
            # Диагностика контракта, а не исправление приложения.
            rejected = self.window.engine.restore(current["id"], after, after["masked"], mode="original")
            self.assertFalse(rejected["substitutions_ok"])
            self.assertIn("Нет эталона исходного текста для посимвольной проверки.", rejected["issues"])
            self.assertEqual(rejected["restored"], project_before["source"]["text"])
            report = self.window.engine.restore(current["id"], {**after, "source_text": project_before["source"]["text"]}, after["masked"], mode="original")
            self.assertEqual(report["issues"], [], report["issues"])
            print("CSV_ORIGINAL_RESTORE_WITH_REFERENCE_PASS", len(value), flush=True)
            self.assertTrue(report["substitutions_ok"])
            self.assertEqual(report["restored"], project_before["source"]["text"])
            delivery = prepare_masked(current, self.window.engine)
            self.assertFalse(delivery.eligible)
            self.assertFalse(delivery.external_allowed)
            self.assertTrue(any("Ручные решения" in msg for msg in delivery.warnings))
            foreign = copy.deepcopy(current)
            foreign["analysis"]["vault"]["meta"]["project_id"] = "foreign"
            with self.assertRaises(EngineIssue):
                effective_analysis(foreign)

        def capture(dialog):
            # Ошибка проверки внутри exec раньше перехватывалась общим
            # обработчиком PREVIEW-OPEN. Возвращаем именно её после выхода,
            # чтобы повторный CI показывал исходное упавшее утверждение.
            try:
                area = dialog.findChild(QPlainTextEdit, "masked_preview_text")
                items = dialog.findChild(QListWidget, "review_issues")
                button = dialog.findChild(QPushButton, "manual_mask")
                ignore = dialog.findChild(QPushButton, "manual_ignore")
                manual = dialog.findChild(QPushButton, "manual_selection")
                undo = dialog.findChild(QPushButton, "manual_undo")
                label = dialog.findChild(QLabel, "manual_proposed_token")
                def select_org():
                    indexes = [n for n in range(items.count())
                               if items.item(n).data(Qt.ItemDataRole.UserRole+2)["kind"] == "ORG_AMBIGUOUS"]
                    self.assertEqual(len(indexes), 1)
                    n = indexes[0]
                    item = items.item(n)
                    items.setCurrentRow(n)
                    items.itemClicked.emit(item)
                    nav = item.data(Qt.ItemDataRole.UserRole+3)
                    self.assertTrue(nav)
                    self.assertEqual(area.textCursor().position(), nav[0][0])
                    self.assertFalse(area.textCursor().hasSelection())
                    self.assertTrue(any(x.cursor.selectedText() == finding["value"]
                                        and x.format.background().color().name() == "#ffa747"
                                        for x in area.extraSelections()))
                    self.assertTrue(button.isEnabled())
                    self.assertFalse(ignore.isEnabled())
                    self.assertTrue(manual.isEnabled())
                    self.assertIn("Если согласны с оранжевым выделением", label.text())
                    self.assertIn("Обезличить выделенное", label.text())
                select_org()
                # Подсветка сама ничего не заменяет.
                self.assertEqual(self.store.snapshot(), before)
                with patch.object(QMessageBox, "question", side_effect=AssertionError("Лишний вопрос при одном совпадении")):
                    button.click()
                self.assertEqual(errors, [])
                check_mask(finding["value"], a, b)
                self.assertTrue(undo.isEnabled())
                undo.click()
                self.assertEqual(errors, [])
                restored_effective, _ = effective_analysis(self.store.current())
                self.assertEqual(restored_effective["masked"], effective["masked"])
                self.assertEqual(restored_effective["vault"], effective["vault"])
                self.assertEqual(self.store.current().get("review_decisions", []),
                                 project_before.get("review_decisions", []))
                select_org()
                # Слишком узкую подсветку можно скорректировать до полного
                # нужного названия. Не затрагиваем соседние ячейки CSV.
                full = 'ООО "Условное название'
                end = a + len(full)
                self.assertEqual(effective["masked"][a:end], full)
                from pii_shield_windows.text_coordinates import project_review_spans, raw_selection
                mapped = project_review_spans(effective["masked"], area.toPlainText(), [
                    {"position": a, "length": len(full), "value": full}
                ])
                _, first, last = mapped[0]
                self.assertEqual(raw_selection(effective["masked"], area.toPlainText(), first, last), full)
                cursor = area.textCursor()
                cursor.setPosition(first)
                cursor.setPosition(last, QTextCursor.MoveMode.KeepAnchor)
                area.setTextCursor(cursor)
                self.assertEqual(area.textCursor().selectedText(), full)
                state_before_cancel = self.store.snapshot()
                with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.No):
                    manual.click()
                self.assertEqual(self.store.snapshot(), state_before_cancel)
                with patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
                    manual.click()
                self.assertEqual(errors, [])
                check_mask(full, a, end)
                undo.click()
                self.assertEqual(errors, [])
                final, _ = effective_analysis(self.store.current())
                self.assertEqual(final["masked"], effective["masked"])
                self.assertEqual(final["vault"], effective["vault"])
                self.assertEqual(self.store.current()["analysis"], project_before["analysis"])
                self.assertEqual(self.store.current().get("review_decisions", []),
                                 project_before.get("review_decisions", []))
                self.assertEqual(path.read_bytes(), original_bytes)
                visited.append(True)
            except Exception as exc:
                exceptions.append(exc)
            return 0
        with patch.object(QDialog, "exec", capture), patch.object(self.window, "_error", side_effect=errors.append):
            self.window.preview_masked()
        if exceptions:
            raise exceptions[0]
        self.assertEqual(errors, [])
        self.assertEqual(visited, [True])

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

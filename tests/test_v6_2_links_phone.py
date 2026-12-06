"""Регрессии по пользовательским скриншотам: окна 4↔5 и остаточный телефон.

Все данные вымышленные. Проверяем ручную замену при уже существующем
PHONE_1, восстановление и соответствие координат CRLF в Qt.
"""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtGui import QTextCursor
from PySide6.QtWidgets import QApplication, QDialog, QListWidget, QPushButton, QPlainTextEdit, QMessageBox

from pii_shield import Vault, unmask_text
from pii_shield_windows.engine import fingerprint, PublicDocsMaskedProbe, EngineIssue
from pii_shield_windows.manual_review import effective_analysis, set_decision, suggestion_for
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.text_coordinates import project_review_spans
from pii_shield_windows.ui import MainWindow


class AnswerRestoreLinks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = PortableStore(Path(self.temp.name), "test-password")
        self.win = MainWindow(self.store, PublicDocsMaskedProbe())
        self.win.create_project("Тестовый")
        raw = "Электронная почта: synthetic@example.test"
        self.win._source_input({
            "text": raw, "sha256": fingerprint(raw.encode("utf-8")),
            "format": ".paste", "path": "",
        })
        self.win._answer_input({
            "text": "Напишите на #EMAIL_1#",
            "sha256": "synthetic-answer",
            "format": ".paste", "path": "",
        })

    def tearDown(self):
        self.win.close()
        self.temp.cleanup()

    @staticmethod
    def find(widget, key):
        for i in range(widget.count()):
            item = widget.item(i)
            if item.data(Qt.ItemDataRole.UserRole) == key:
                return item
        raise AssertionError("Ключ не найден в списке: " + key)

    def test_answer_to_restored_orange_not_masked(self):
        answer = self.win.answer.objects
        restored = self.win.restored.objects
        masked = self.win.masked.objects
        answer.setCurrentItem(self.find(answer, "EMAIL_1"))
        self.assertTrue(self.find(answer, "EMAIL_1").isSelected())
        self.assertEqual(
            self.find(restored, "EMAIL_1").background().color().name(),
            "#ffbb65"
        )
        self.assertNotEqual(
            self.find(masked, "EMAIL_1").background().color().name(),
            "#ffbb65"
        )

    def test_restored_to_answer_orange_not_masked(self):
        restored = self.win.restored.objects
        answer = self.win.answer.objects
        restored.setCurrentItem(self.find(restored, "EMAIL_1"))
        self.assertTrue(self.find(restored, "EMAIL_1").isSelected())
        self.assertEqual(
            self.find(answer, "EMAIL_1").background().color().name(),
            "#ffbb65"
        )
        self.assertNotEqual(
            self.find(self.win.masked.objects, "EMAIL_1").background().color().name(),
            "#ffbb65"
        )

    def test_switching_back_to_source_clears_answer_highlighting(self):
        self.win.answer.objects.setCurrentItem(self.find(self.win.answer.objects, "EMAIL_1"))
        self.win.source.objects.setCurrentItem(self.find(self.win.source.objects, "EMAIL_1"))
        self.assertEqual(
            self.find(self.win.masked.objects, "EMAIL_1").background().color().name(),
            "#ffbb65"
        )
        self.assertNotEqual(
            self.find(self.win.restored.objects, "EMAIL_1").background().color().name(),
            "#ffbb65"
        )


def partial_phone_project():
    """Текстовый снимок CRLF: один телефон скрыт, второй пропущен.

    Это не настоящий DOCX: нет контейнера, пути и исходных единиц.
    Проверки реальных DOCX отдельно в test_v19_022_docx_selection.
    """
    phone = "+7 000 199 00 01"
    original = (
        "Руководитель 🎯\r\n"
        "Телефон: " + phone + "\r\n"
        "Дополнительный контакт: " + phone + "\r\n"
        "Идентификатор 0000001"
    )
    vault = Vault()
    first_tag = vault.assign("PHONE", phone)
    masked = original.replace(phone, first_tag, 1)
    project_id = "test-partial-docx"
    digest = fingerprint(original.encode("utf-8"))
    vault.meta = {
        "project_id": project_id,
        "source_sha256": digest,
        "adapter": "public-docs-masked-v1-probe",
    }
    project = {
        "id": project_id,
        "source": {
            "text": original, "sha256": digest, "format": ".paste", "path": "",
        },
        "analysis": {
            "project_id": project_id,
            "source_sha256": digest,
            "format": ".paste",
            "masked": masked,
            "vault": vault.to_dict(),
            "entities": [{
                "key": "PHONE_1", "label": "PHONE",
                "value": phone, "token": first_tag, "count": 1,
            }],
            "residual": [],
        },
    }
    return project, original, phone


class ManualPhoneRegression(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_original_issue_remains_valid_across_qt_normalized_crlf(self):
        project, original, phone = partial_phone_project()
        analysis, issues = effective_analysis(project)
        issue = next(x for x in issues if x["value"] == phone)
        qt_displayed = analysis["masked"].replace("\r\n", "\n")
        projected = project_review_spans(analysis["masked"], qt_displayed, issues)
        # Отправляем исходную запись finding, не результат повторного
        # сканирования отображаемого текста.
        candidate = next(item for item in projected if item[0]["value"] == phone)[0]
        self.assertEqual(candidate["kind"], issue["kind"])
        self.assertEqual(candidate["value"], issue["value"])
        if candidate["replaceable"]:
            selected = candidate
        else:
            with self.assertRaises(EngineIssue):
                set_decision(project, candidate, "mask")
            selected = {"kind":"manual:selection","value":phone}
        expected = suggestion_for(project, selected)
        modified = set_decision(project, selected, "mask")
        new_analysis, remaining = effective_analysis(modified)
        self.assertNotIn(phone, new_analysis["masked"])
        self.assertIn(expected, new_analysis["masked"])
        self.assertIn("#PHONE_1#", new_analysis["masked"])
        restored, unknown = unmask_text(
            new_analysis["masked"], Vault.from_dict(new_analysis["vault"]),
            mode="sequential",
        )
        self.assertEqual(restored, original)
        self.assertEqual(unknown, [])

    def test_mismatched_previews_fail_closed(self):
        project, _, _ = partial_phone_project()
        analysis, issues = effective_analysis(project)
        with self.assertRaises(ValueError):
            project_review_spans(analysis["masked"], "ДРУГОЙ ТЕКСТ", issues)

    def test_preview_manual_phone_click_works(self):
        project, original, phone = partial_phone_project()
        with tempfile.TemporaryDirectory() as folder:
            store = PortableStore(Path(folder), "test-password")
            store.add_project("Синтетический текст CRLF")
            # Синтетический проект с согласованным Vault; никакие реальные
            # файлы не открываются и не отправляются за пределы runner.
            p = store.current()
            project["id"] = p["id"]
            project["analysis"]["project_id"] = p["id"]
            project["analysis"]["vault"]["meta"]["project_id"] = p["id"]
            store.mutate(lambda state: state["projects"].__setitem__(
                0, {**project, "name": p["name"]}
            ))
            win = MainWindow(store, PublicDocsMaskedProbe())
            captured = {}

            def click_preview(dialog):
                warnings = dialog.findChild(QListWidget, "review_issues")
                button = dialog.findChild(QPushButton, "manual_mask")
                editor = dialog.findChild(QPlainTextEdit, "masked_preview_text")
                self.assertIsNotNone(button)
                idx = next(i for i in range(warnings.count())
                           if phone in warnings.item(i).text())
                warnings.setCurrentRow(idx)
                if button.isEnabled():
                    button.click()
                    captured["expected"]="#PHONE_2#"
                else:
                    entry=warnings.item(idx)
                    cursor=editor.textCursor()
                    cursor.setPosition(entry.data(Qt.ItemDataRole.UserRole))
                    cursor.setPosition(entry.data(Qt.ItemDataRole.UserRole+1), QTextCursor.MoveMode.KeepAnchor)
                    editor.setTextCursor(cursor)
                    with patch.object(QMessageBox,"question",return_value=QMessageBox.StandardButton.Yes):
                        dialog.findChild(QPushButton,"manual_selection").click()
                    captured["expected"]="#CUSTOM_1#"
                captured["masked"] = editor.toPlainText()
                return 0

            with patch("pii_shield_windows.ui.QDialog.exec", click_preview):
                with patch("pii_shield_windows.ui.QMessageBox.warning") as warning:
                    win.preview_masked()
                    warning.assert_not_called()
            self.assertIn(captured["expected"], captured["masked"])
            self.assertIn("#PHONE_1#", captured["masked"])
            self.assertNotIn(phone, captured["masked"])
            self.assertEqual(store.current()["review_decisions"][0]["action"], "mask")
            win.close()


if __name__ == "__main__":
    unittest.main()

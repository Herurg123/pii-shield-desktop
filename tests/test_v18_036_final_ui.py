"""Проверки 0.20.015, только синтетические данные."""
import re
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch
from PySide6.QtCore import Qt, QMimeData, QUrl, QPoint, QEvent
from PySide6.QtGui import QDragEnterEvent, QDropEvent, QDesktopServices
from PySide6.QtWidgets import QApplication, QLabel, QMessageBox, QInputDialog, QLineEdit, QDialog, QPushButton, QListWidget
from docx import Document
from pii_shield_windows.ui import MainWindow, AnswerRichView
from pii_shield_windows.ui_style import IconButton, wrap_tooltip, NAVY, BLUE
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.engine import fingerprint, load_document, ScopedDocsMaskedProbe
from pii_shield_windows.about import ABOUT_LINKS
from pii_shield_windows.delivery import save_local_delivery
from pii_shield_windows.format_views import MD_LAYOUT_WARNING, CONVERT_WARNING

def paste(raw):
    return {"text":raw,"sha256":fingerprint(raw.encode()),"format":".paste","path":""}

class FinalUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.store=PortableStore(self.root/"vault","synthetic-password")
        self.w=MainWindow(self.store)
        self.w.create_project("Синтетика")
        self.w._source_input(paste("Почта: sample@example.test"))
        self.token=self.store.current()["analysis"]["entities"][0]["token"]

    def tearDown(self):
        self.w.close()
        self.temp.cleanup()

    def test_global_buttons_icons_headings(self):
        w=self.w
        self.assertEqual(list(w.global_buttons),["Сохранить","+","−"])
        for button in w.global_buttons.values():
            self.assertIsNot(button.parentWidget(),w.projects)
            self.assertEqual(w.projects.button_grid.indexOf(button),-1)
        for pane in (w.projects,w.source,w.masked,w.answer,w.restored):
            self.assertIn(BLUE,pane.help_button.styleSheet())
            for button in pane.buttons.values():
                self.assertIsInstance(button,IconButton)
                self.assertTrue(button.property("icon_only"))
                self.assertFalse(button.icon().isNull())
                self.assertTrue(button.accessibleName())
                self.assertIn(": ",button.toolTip())
                self.assertFalse(button.toolTip().endswith("."))
                self.assertEqual(pane.button_grid.indexOf(button),-1)
                if button not in w.global_buttons.values():
                    self.assertGreater(pane.header_row.indexOf(button),0)
                    self.assertLess(pane.header_row.indexOf(button),pane.header_row.indexOf(pane.help_button))
            self.assertEqual(pane.layout().indexOf(pane.button_grid),-1)
        self.assertEqual(w.answer.button_grid.indexOf(w.answer_edit_button),-1)
        self.assertIs(w.answer_edit_button.parentWidget(),w.answer_content.toolbar)
        headings=[x for x in w.findChildren(QLabel) if x.property("section_heading")]
        self.assertEqual(len(headings),7)
        for label in headings:
            self.assertIn(NAVY,label.styleSheet())
            self.assertEqual(label.font().pointSize(),self.app.font().pointSize()+2)

    def test_answer_origin_inline_and_review_history(self):
        from pii_shield_windows.manual_review import review_history_text
        from pii_shield_windows.manual_review import effective_analysis
        w = self.w
        self.assertEqual(w.answer.header_row.indexOf(w.answer.origin_label), 1)
        self.assertEqual(w.answer.layout().indexOf(w.answer.origin_label), -1)
        path = self.root / "synthetic_answer.txt"
        path.write_text(self.token, encoding="utf-8")
        w._answer_input(load_document(path))
        self.assertEqual(w.answer.origin_label.full_text, path.name)
        self.assertEqual(w.answer.origin_label.toolTip(), path.name)
        w._answer_input(paste(self.token))
        self.assertTrue(w.answer.origin_label.isHidden())
        # Реальное ручное решение, повторное открытие зашифрованного состояния.
        w.create_project("Ручная проверка")
        w._source_input(paste("Пример: 12345678, 98765432"))
        _, findings = effective_analysis(self.store.current())
        finding = next(x for x in findings if x["value"] == "12345678")
        w._save_review_choice(finding, "ignore")
        _, findings = effective_analysis(self.store.current())
        finding = next(x for x in findings if x["value"] == "98765432")
        self.assertFalse(finding["replaceable"])
        from pii_shield_windows.engine import EngineIssue
        with self.assertRaises(EngineIssue):
            w._save_review_choice(finding, "mask")
        w._save_review_choice({"kind":"manual:selection","value":finding["value"]}, "mask")
        reopened = PortableStore(self.store.root, "synthetic-password")
        journal = review_history_text(reopened.current())
        self.assertIn("Игнорировано — 12345678", journal)
        self.assertIn("Обезличено вручную — 98765432", journal)
        w.undo_review_choice()
        self.assertNotIn("Обезличено вручную — 98765432", review_history_text(self.store.current()))

    def test_review_undo_after_reopen_and_preview_tooltips(self):
        from pii_shield_windows.manual_review import effective_analysis, decisions_of
        w = self.w
        w.create_project("Ручная проверка")
        w._source_input(paste("Почта: sample@example.test. Коды: 12345678, 98765432"))
        _, findings = effective_analysis(self.store.current())
        w._save_review_choice(next(x for x in findings if x["value"] == "12345678"), "ignore")
        _, findings = effective_analysis(self.store.current())
        finding = next(x for x in findings if x["value"] == "98765432")
        self.assertFalse(finding["replaceable"])
        from pii_shield_windows.engine import EngineIssue
        with self.assertRaises(EngineIssue):
            w._save_review_choice(finding, "mask")
        w._save_review_choice({"kind":"manual:selection","value":finding["value"]}, "mask")
        effective, _ = effective_analysis(self.store.current())
        manual = next(e["token"] for e in effective["entities"] if e.get("manual"))
        auto = next(e["token"] for e in effective["entities"] if e["label"] == "EMAIL")
        w._answer_input(paste(manual))
        with patch.object(QMessageBox, "warning") as warn:
            self.assertFalse(w.undo_review_choice())
            warn.assert_called_once()
        self.assertEqual(len(decisions_of(self.store.current())), 2)
        w._answer_input(paste(auto))
        before_answer = self.store.current()["answer"]
        reopened = MainWindow(PortableStore(self.store.root, "synthetic-password"))
        try:
            self.assertTrue(reopened.masked.buttons["Отмена решения"].isEnabled())
            def inspect(dialog):
                undo = dialog.findChild(QPushButton, "manual_undo")
                history = dialog.findChild(QPushButton, "manual_history")
                issues = dialog.findChild(QListWidget, "review_issues")
                for name in ("Обезличить", "Обезличить выделенное", "Игнорировать",
                             "Отменить решение", "Принятые решения (2)", "Копировать", "Сохранить", "Закрыть"):
                    button = next(b for b in dialog.findChildren(QPushButton) if b.text() == name)
                    self.assertIn(": ", button.toolTip())
                    self.assertFalse(button.toolTip().endswith("."))
                self.assertTrue(undo.isEnabled())
                undo.click()
                self.assertEqual(history.text(), "Принятые решения (1)")
                self.assertTrue(any("98765432" in issues.item(i).text() for i in range(issues.count())))
                self.assertEqual(reopened.store.current()["answer"], before_answer)
                undo.click()
                self.assertEqual(history.text(), "Принятые решения (0)")
                self.assertTrue(any("12345678" in issues.item(i).text() for i in range(issues.count())))
                self.assertFalse(undo.isEnabled())
                return 0
            with patch.object(QDialog, "exec", inspect):
                reopened.preview_masked()
            self.assertFalse(reopened.masked.buttons["Отмена решения"].isEnabled())
            persisted = PortableStore(self.store.root, "synthetic-password")
            self.assertEqual(decisions_of(persisted.current()), [])
            self.assertEqual(persisted.current()["answer"], before_answer)
        finally:
            reopened.close()

    def test_answer_header_buttons_stay_compact_without_file(self):
        w = self.w
        w.show()
        w.resize(1350, 850)
        self.app.processEvents()
        pane = w.answer
        def button_geometry():
            pane.header_row.invalidate()
            pane.header_row.activate()
            return [(pane.width() - b.geometry().right(), b.width(), b.height())
                    for b in pane.buttons.values()]
        self.assertTrue(pane.origin_label.isHidden())
        self.assertTrue(pane.origin_label.sizePolicy().retainSizeWhenHidden())
        before = button_geometry()
        for _, width, height in before:
            self.assertEqual(width, height)
        path = self.root / "synthetic_answer_long_filename.txt"
        path.write_text(self.token, encoding="utf-8")
        w._answer_input(load_document(path, answer=True))
        self.app.processEvents()
        self.assertEqual(button_geometry(), before)
        w._answer_input(paste(self.token))
        self.app.processEvents()
        self.assertTrue(pane.origin_label.isHidden())
        self.assertEqual(button_geometry(), before)

    def test_mask_delivery_missing_and_oversize_source(self):
        from pii_shield_windows.engine import MAX_FILE_BYTES, DocumentUnavailable, DocumentTooLarge
        from pii_shield_windows.delivery import prepare_masked
        w = self.w
        w.create_project("Проверка отсутствующего файла")
        path = self.root / "synthetic_source.txt"
        path.write_text("Почта: sample@example.test", encoding="utf-8")
        w._source_input(load_document(path))
        snapshot = self.store.snapshot()
        path.unlink()
        with self.assertRaises(DocumentUnavailable):
            load_document(path)
        with self.assertRaisesRegex(DocumentUnavailable, "секци.*№2"):
            prepare_masked(self.store.current(), w.engine)
        for action in (w.save_masked, w.copy_masked):
            with patch.object(QMessageBox, "warning") as warn:
                action()
                warn.assert_called_once()
                message = warn.call_args.args[2]
                self.assertIn("№2 «Оригинальный файл»", message)
                self.assertIn(str(path.resolve()), message)
                self.assertIn("не найден", message)
                self.assertNotIn("12 МБ", message)
        with path.open("wb") as stream:
            stream.truncate(MAX_FILE_BYTES + 1)
        with self.assertRaises(DocumentTooLarge):
            load_document(path)
        with patch.object(QMessageBox, "warning") as warn:
            w.save_masked()
            warn.assert_called_once()
            self.assertIn("№2 «Оригинальный файл»", warn.call_args.args[2])
            self.assertIn("12 МБ", warn.call_args.args[2])
            self.assertNotIn("не найден", warn.call_args.args[2])
        self.assertEqual(self.store.snapshot(), snapshot)

    def test_already_masked_source_rejected_with_guidance(self):
        from pii_shield_windows.engine import SourceAlreadyMasked
        w = self.w
        original_id = self.store.current()["id"]
        raw = "!*!*! Локальный непроверенный результат.\n" + self.token + "\nКод 12345678"
        w.create_project("Другой проект")
        before = self.store.snapshot()
        undo_before = w._source_undo
        with self.assertRaises(SourceAlreadyMasked):
            w.engine.scan(self.store.current()["id"], paste(raw))
        plain = QMimeData()
        plain.setText(raw)
        rich = QMimeData()
        rich.setHtml("<p>Локальный непроверенный результат</p><p>" + self.token + "</p>")
        path = self.root / "already_masked.docx"
        doc = Document()
        doc.add_paragraph(raw)
        doc.save(path)
        for action in (lambda: w._drop_source(plain),
                       lambda: w._drop_source(rich),
                       lambda: w.load_source_path(str(path))):
            with patch.object(QMessageBox, "warning") as warn:
                action()
                warn.assert_called_once()
                message = warn.call_args.args[2]
                self.assertIn("уже содержит псевдонимы", message)
                self.assertIn("№2 «Оригинальный файл»", message)
                self.assertIn("№4", message)
                self.assertIn("первоначального проекта", message)
                self.assertNotIn(self.token, message)
            self.assertEqual(self.store.snapshot(), before)
            self.assertEqual(w._source_undo, undo_before)
        original = next(p for p in self.store.state["projects"] if p["id"] == original_id)
        restored = w.engine.restore(original_id, original["analysis"], self.token)
        self.assertIn("sample@example.test", restored["restored"])

    def test_title_and_global_save(self):
        w=self.w
        from pii_shield_windows import __version__
        self.assertTrue(w.windowTitle().startswith("Обезличиватель | Версия " + __version__ + " | "))
        self.assertIn(datetime.fromtimestamp(self.store.path.stat().st_mtime).strftime("%d.%m.%Y %H:%M"),w.windowTitle())
        self.assertTrue(w.windowTitle().endswith("Изменения сохранены"))
        w._answer_input(paste(self.token))
        w.answer_edit_button.setChecked(True)
        w.answer_editor.setPlainText("Ответ "+self.token)
        self.assertTrue(w.windowTitle().endswith("Изменения не сохранены !!!"))
        with patch.object(QMessageBox,"information"):
            w.global_buttons["Сохранить"].click()
        self.assertTrue(w.windowTitle().endswith("Изменения сохранены"))
        self.assertEqual(self.store.current()["answer"]["text"],"Ответ "+self.token)
        reopened=PortableStore(self.store.root,"synthetic-password")
        self.assertEqual(reopened.current()["answer"]["text"],"Ответ "+self.token)

    def test_drag_highlight_and_single_drop(self):
        path=self.root/"synthetic.txt"
        path.write_text("Ответ",encoding="utf-8")
        mime=QMimeData()
        mime.setUrls([QUrl.fromLocalFile(str(path))])
        for pane, filter_ in ((self.w.source,self.w._source_drag),(self.w.answer,self.w._answer_drag)):
            enter=QDragEnterEvent(QPoint(2,2),Qt.DropAction.CopyAction,mime,Qt.MouseButton.LeftButton,Qt.KeyboardModifier.NoModifier)
            self.assertTrue(filter_.eventFilter(pane,enter))
            self.assertTrue(pane.property("file_drag_active"))
            filter_.eventFilter(pane,QEvent(QEvent.Type.DragLeave))
            self.assertFalse(pane.property("file_drag_active"))
            with patch.object(filter_,"consumer") as consume:
                filter_.eventFilter(pane,enter)
                drop=QDropEvent(QPoint(2,2),Qt.DropAction.CopyAction,mime,Qt.MouseButton.LeftButton,Qt.KeyboardModifier.NoModifier)
                filter_.eventFilter(pane,drop)
                consume.assert_called_once_with(mime)
            self.assertFalse(pane.property("file_drag_active"))

    def test_tooltip_password_and_about(self):
        html=wrap_tooltip("Название: "+"длинная строка "*30+".",170,self.w.fontMetrics())
        self.assertIn("<br>",html)
        self.assertFalse(html.endswith(".</qt>"))
        dlg=QInputDialog(self.w)
        dlg.setTextEchoMode(QLineEdit.EchoMode.Password)
        dlg.setLabelText("Пароль")
        original=dlg.font().pointSize()
        dlg.show()
        self.app.processEvents()
        self.assertEqual(dlg.font().pointSize(),original+2)
        dlg.close()
        body=self.w.findChild(AnswerRichView,"about_project")
        self.assertIsNotNone(body)
        with patch.object(QDesktopServices,"openUrl") as open_url:
            for url in ABOUT_LINKS:
                body.anchorClicked.emit(QUrl(url))
            body.anchorClicked.emit(QUrl("https://example.test/unknown"))
            self.assertEqual(open_url.call_count,len(ABOUT_LINKS))

    def test_multiline_docx_markdown_export(self):
        path=self.root/"table.docx"
        doc=Document()
        doc.add_heading("Сводка",1)
        table=doc.add_table(rows=2,cols=2)
        table.cell(0,0).text="Поле"
        table.cell(0,1).text="Значение"
        table.cell(1,0).text="Контакты"
        cell=table.cell(1,1)
        cell.paragraphs[0].add_run("Почта: ").bold=True
        cell.paragraphs[0].add_run("sample@example.test")
        cell.add_paragraph("Сумма: 10 000 ₽")
        doc.save(path)
        engine=ScopedDocsMaskedProbe()
        source=load_document(path)
        project={"id":"p","source":source,"analysis":engine.scan("p",source)}
        token=project["analysis"]["entities"][0]["token"]
        out=self.root/"result.md"
        messages = []
        save_local_delivery(project,engine,out,self.store.root,restored=False,warnings_out=messages)
        text=out.read_text(encoding="utf-8")
        self.assertIn("# Сводка",text)
        self.assertIn("|",text)
        self.assertIn(token,text)
        self.assertIn("10 000 ₽",text)
        self.assertNotIn(MD_LAYOUT_WARNING,text)
        self.assertIn(MD_LAYOUT_WARNING,messages)
        self.assertNotIn(CONVERT_WARNING,text)
        self.assertNotIn(CONVERT_WARNING,messages)
        self.assertNotIn("sample@example.test",text)

    def test_roadmap_and_author_utm(self):
        from bs4 import BeautifulSoup
        from pii_shield_windows.about import ABOUT_HTML
        from pii_shield_windows import __version__
        self.assertEqual(__version__,"0.20.015")
        items,height=self.w.notice.roadmap._positions(1000)
        self.assertEqual([i for i,*_ in items],[1,2,3,4,5])
        for _,badge,label,_ in items:
            self.assertEqual(badge.width(),badge.height())
            self.assertGreater(label.left(),badge.right())
        self.assertEqual(self.w.notice.formats.text(),"Поддерживаемые форматы: Файлы DOCX, PDF, XLSX, CSV, MD, TXT | PDF — текстовый слой | Текст и HTML из буфера обмена")
        self.assertFalse(self.w.notice.warning.text().endswith("."))
        self.assertIn("Не передавайте реальные клиентские данные",self.w.notice.warning.text())
        url="https://rybalka.one/?utm_source=rybv_pii#pet-projects"
        self.assertIn(url,ABOUT_LINKS)
        self.assertIn(url,[x["href"] for x in BeautifulSoup(ABOUT_HTML,"html.parser").find_all("a")])
        self.assertEqual(len(ABOUT_LINKS),4)
        self.assertTrue(all(not link.startswith("https://github.com/Herurg123/") or link in {"https://github.com/Herurg123/pii-shield-releases/releases", "https://github.com/Herurg123/pii-shield-core"} for link in ABOUT_LINKS))
        self.assertNotIn("https://rybalka.one/#pet-projects",ABOUT_LINKS)
        soup=BeautifulSoup(ABOUT_HTML,"html.parser")
        from pii_shield_windows.about import ABOUT_ICON_URL, AUTHOR_URL
        from PySide6.QtGui import QTextDocument
        self.assertEqual(AUTHOR_URL,url)
        self.assertEqual(soup.find("img",src=ABOUT_ICON_URL).parent["href"],url)
        self.assertEqual({a.get_text(strip=True):a["href"] for a in soup.find_all("a") if a.get_text(strip=True)}["Репозиторий проекта"],"https://github.com/Herurg123/pii-shield-releases/releases")
        self.assertEqual({a.get_text(strip=True):a["href"] for a in soup.find_all("a") if a.get_text(strip=True)}["собственные доработки"],"https://github.com/Herurg123/pii-shield-core")
        footer=self.w.about_footer
        image=footer.loadResource(QTextDocument.ResourceType.ImageResource.value,QUrl(ABOUT_ICON_URL))
        self.assertFalse(image.isNull())
        self.assertIn(ABOUT_ICON_URL,footer.document().toHtml())
        self.assertIsNone(footer.loadResource(QTextDocument.ResourceType.ImageResource.value,QUrl("https://example.test/unknown.png")))

    def test_zoom_objects_banner_and_footer(self):
        w=self.w
        original=self.store.state["zoom"]
        w._answer_input(paste(self.token))
        for zoom in (100,130,80):
            w.change_zoom(zoom-self.store.state["zoom"])
            size=max(8,int(10*zoom/100))
            self.assertEqual(w.notice.roadmap.font().pointSize(),size)
            self.assertEqual(w.notice.formats.font().pointSize(),size)
            self.assertEqual(w.notice.warning.font().pointSize(),size)
            for pane in (w.projects,w.source,w.masked,w.answer,w.restored):
                self.assertEqual(pane.objects.font().pointSize(),size)
                for i in range(pane.objects.count()):
                    self.assertEqual(pane.objects.item(i).font().pointSize(),size)
            self.assertEqual(w.about_footer.font().pointSize(),size-1)
            self.assertEqual(w.about_footer.document().defaultFont().pointSize(),size-1)
        w.change_zoom(original-self.store.state["zoom"])

    def test_footer_links_and_icon_semantics(self):
        from pii_shield_windows.ui_style import GLYPHS
        w=self.w
        self.assertEqual(GLYPHS["Сброс"],"x")
        self.assertEqual(GLYPHS["Открыть"],"search")
        self.assertEqual(GLYPHS["Открыть файл"],"search")
        self.assertNotIn("Автор:",w.about_body.toPlainText())
        self.assertIn("Автор:",w.about_footer.toPlainText())
        self.assertIs(w.about_footer.parentWidget().layout().itemAt(2).widget(),w.about_footer)
        old=self.app.clipboard().text()
        try:
            for url in ABOUT_LINKS:
                self.assertTrue(w.about_footer.copy_link(url))
                self.assertEqual(self.app.clipboard().text(),url)
            self.assertFalse(w.about_footer.copy_link("https://example.test/unknown"))
        finally:
            self.app.clipboard().setText(old)

    def test_roadmap_wrap_and_scale(self):
        roadmap=self.w.notice.roadmap
        for width in (300,650,1200):
            items,height=roadmap._positions(width)
            self.assertEqual(len(items),5)
            for _,badge,label,arrow in items:
                self.assertEqual(badge.width(),badge.height())
                self.assertLess(badge.right(),width)
                self.assertLess(label.right(),width)
                self.assertLessEqual(badge.bottom(),height)

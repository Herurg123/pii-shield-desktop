"""Точка входа GUI и автономная проверка собранного EXE."""
import sys
import tempfile
from pathlib import Path

from PySide6.QtWidgets import QApplication, QInputDialog, QLineEdit, QMessageBox, QPlainTextEdit, QListWidget

from .engine import ScopedDocsMaskedProbe, fingerprint
from .export_guard import checked_test_text
from .portable import (PortableStore, StorageError, portable_root, writer_lock,
                       weak_password, WEAK_PASSWORD_WARNING, recover_missing_primary)
from .ui import MainWindow
from .app_icon import application_icon, icon_resource_ok
from .dialog_sizing import install_dialog_sizing


# Независимое ожидание пакета: сверяется с ENGINE_SNAPSHOT.json в CI.
SELFTEST_ENGINE_COMMIT = "sha256:6b21a64e9f6d19e8464d34ad20be3159e0142babdec3ae1f691b794412608b14"


def run_selftest() -> int:
    """Самопроверка именно упакованного EXE без пользовательских данных."""
    with tempfile.TemporaryDirectory(prefix="pii-shield-selftest-") as temporary:
        store = PortableStore(Path(temporary), "synthetic-password-for-ci")
        window = MainWindow(store, ScopedDocsMaskedProbe())
        window.create_project("Синтетический проект")
        text = "Контакт: tester@example.test"
        window._source_input({
            "text": text, "sha256": fingerprint(text.encode("utf-8")),
            "format": ".paste", "path": "",
        })
        project = store.current()
        # Проверяем, что упакованы динамически подключаемые DOCX/PDF-модули.
        from docx import Document
        from .engine import load_document
        docx_path = Path(temporary) / "synthetic.docx"
        doc = Document()
        doc.add_paragraph("docx-check@example.test")
        doc.add_paragraph("Кредитная карта 0000 0011 1178 1325")
        doc.save(docx_path)
        docx_data = load_document(docx_path)
        audit_ok = any(x["kind"] == "audit:deep-audit-required"
                       for x in docx_data["document_audit"]["findings"])
        docx_ok = any(
            e["label"] == "EMAIL"
            for e in window.engine.scan("synthetic-packaging", docx_data)["entities"]
        )
        import fitz
        pdf_path = Path(temporary) / "synthetic.pdf"
        pdf = fitz.open()
        page = pdf.new_page()
        page.insert_text((72, 72), "pdf-check@example.test")
        pdf.save(pdf_path)
        pdf.close()
        pdf_data = load_document(pdf_path)
        audit_ok = audit_ok and any(x["kind"] == "audit:deep-audit-required"
                                    for x in pdf_data["document_audit"]["findings"])
        pdf_ok = any(
            e["label"] == "EMAIL"
            for e in window.engine.scan("synthetic-packaging", pdf_data)["entities"]
        )
        # Проверяем реальную запись Unicode внутри собранного EXE.
        from .pdf_text import write_local_pdf
        unicode_pdf = Path(temporary) / "unicode-export.pdf"
        unicode_text = "Сумма: 10 000 ₽; № 1; Москва — пример; +7\u00a0900"
        write_local_pdf([unicode_text], unicode_pdf)
        pdf_ok = pdf_ok and unicode_text in load_document(unicode_pdf)["text"]
        # Длинная строка, неразрывные пробелы, предупреждения и scope
        # проверяются именно внутри собранного EXE.
        long_pdf = Path(temporary) / "unicode-long.pdf"
        scoped = "#PERSON_1#~p" + "0" * 24
        line = ("Сведения: " + scoped + " 10 000 ₽; № 1; Москва — пример. ") * 20
        write_local_pdf(["=" * 90, line, "!*!*! Проверка."], long_pdf)
        long_text = load_document(long_pdf)["text"]
        # Проверяем явное Unicode-кодирование в собранном EXE, а не только
        # короткую строку старого TextWriter.
        from .pdf_text import _pdf_fonts, _render_pdf_explicit, read_pdf_units
        alias_text = "Сумма: 10\u00a0000 ₽; № 1; Москва — пример; два  пробела."
        alias_units = [alias_text] * 90
        alias_ok = False
        for font in _pdf_fonts(alias_units):
            try:
                alias_data = _render_pdf_explicit(alias_units, font, spacious=False)
                alias_lines = [x.strip() for page in read_pdf_units(alias_data)
                               for x in page.splitlines() if x.strip()]
                alias_ok = alias_lines == alias_units
                if alias_ok:
                    break
            except Exception:
                continue
        pdf_ok = pdf_ok and alias_ok
        # Форматированный PDF в packaged EXE: реальный текст, таблица и
        # разные кегли; проверка символов, псевдонима и предупреждения.
        from .pdf_formatted import write_formatted_html
        rich_pdf = Path(temporary) / "rich-pdf.pdf"
        rich_html = ("<h1>Сводка № 1</h1><p><strong>Сумма:</strong> 10 000 ₽.</p>"
                     "<table><tr><th>Поле</th><th>Значение</th></tr><tr><td>Имя</td><td>"
                     + scoped + "</td></tr></table><ul><li>Проверить</li></ul>"
                     "<p>!*!*! Проверка.</p>")
        write_formatted_html(rich_html, rich_pdf, expected_tokens=scoped)
        import fitz
        with fitz.open(rich_pdf) as rich_doc:
            rich_text = "\n".join(page.get_text() for page in rich_doc)
            sizes = {round(span["size"]) for page in rich_doc
                     for block in page.get_text("dict")["blocks"] if block["type"] == 0
                     for line in block["lines"] for span in line["spans"]}
            pdf_ok = pdf_ok and scoped in rich_text and "10 000 ₽" in rich_text and len(sizes) > 1 and any(page.get_drawings() for page in rich_doc)
        pdf_ok = pdf_ok and long_text.count(scoped) == 20 and long_text.count("₽") == 20 and "=" * 90 in long_text and "!*!*! Проверка." in long_text
        # Регрессия для русского Excel: CP1251 должен открываться
        # непосредственно внутри упакованного EXE без изменения файла.
        csv_path = Path(temporary) / "synthetic-excel.csv"
        csv_path.write_bytes(
            "Почта;Контакт;Лицензия\r\nsynthetic@example.test;Пример;0000001\r\n".encode("cp1251")
        )
        csv_data = load_document(csv_path)
        csv_ok = (
            csv_data["encoding"] == "Windows-1251"
            and "Пример" in csv_data["text"]
            and any(e["label"] == "EMAIL"
                    for e in window.engine.scan("synthetic-csv", csv_data)["entities"])
        )
        # Проверка, что упакованный EXE действительно ОТКРЫВАЕТ
        # предпросмотр DOCX и Excel CSV, включая список подозрений.
        # Вызов QDialog.exec заменён тестовой функцией, чтобы EXE не
        # завис в модальном окне без пользователя на CI runner.
        from unittest.mock import patch
        previewed = set()
        def inspect_preview(dialog):
            editors = dialog.findChildren(QPlainTextEdit, "masked_preview_text")
            lists = dialog.findChildren(QListWidget, "review_issues")
            if len(editors) != 1 or len(lists) != 1:
                raise RuntimeError("Packaged preview widgets are missing.")
            # Улучшенный движок может скрыть ВСЕ подозрительные номера
            # автоматически. Пустой список проблем теперь допустим.
            if "#EMAIL_1#" not in editors[0].toPlainText():
                raise RuntimeError("Masked document content is missing.")
            previewed.add((store.current()["source"] or {})["format"])
            return 0
        with patch("pii_shield_windows.ui.QDialog.exec", inspect_preview), \
             patch("pii_shield_windows.ui.QMessageBox.warning",
                   side_effect=RuntimeError("Unexpected Qt error during EXE self-test")):
            # Один проект соответствует ОДНОМУ исходному документу.
            # Иначе GUI закономерно показывает модальное предупреждение,
            # а headless runner ждёт нажатия пользователя.
            window.create_project("Синтетический DOCX")
            window.load_source_path(str(docx_path))
            window.preview_masked()
            window.create_project("Синтетический CSV")
            window.load_source_path(str(csv_path))
            window.preview_masked()
        # Smoke-тест новых НЕПРОВЕРЕННЫХ DOCX/PDF в реально
        # упакованном EXE: кириллица, теги и проверка открываемости.
        # Целевой каталог НЕ внутри зашифрованного хранилища.
        from .document_drafts import create_unverified_document
        with tempfile.TemporaryDirectory(prefix="pii-shield-export-smoke-") as export_dir:
            out = Path(export_dir)
            draft = "Синтетический контакт #EMAIL_1# и организация #ORG_1#"
            out_docx = out / "НЕПРОВЕРЕННЫЙ.docx"
            out_pdf = out / "НЕПРОВЕРЕННЫЙ.pdf"
            create_unverified_document(
                draft, out_docx, source_path="", store_root=store.root
            )
            create_unverified_document(
                draft, out_pdf, source_path="", store_root=store.root
            )
            recheck_docx = Document(out_docx)
            with fitz.open(out_pdf) as recheck_pdf:
                rendered = "\n".join(page.get_text() for page in recheck_pdf)
                documents_ok = (
                    "#EMAIL_1#" in rendered
                    and "#ORG_1#" in rendered
                    and "НЕПРОВЕРЕННЫЙ" in rendered
                    and any("#EMAIL_1#" in p.text for p in recheck_docx.paragraphs)
                )
        # Проверяем именно новый движок и новый writer в упакованном EXE.
        from .clipboard_save import save_clipboard_document
        name = "Ким Хаджар"
        names = window.engine.scan("stage23-smoke", {
            "text": name, "units": [name], "contexts": ["ФИО"], "format": ".docx",
            "sha256": fingerprint(name.encode("utf-8"))
        })
        stage23_ok = len(names["entities"]) == 1 and names["entities"][0]["label"] == "PERSON"
        # Stage 27: точный sequential и подтверждённая форма в EXE.
        full = "Ласточка. Алексей. Ласточке Алексею Николаевичу. Алексея."
        name_source = {"format": ".paste", "path": "", "text": full,
                       "sha256": fingerprint(full.encode("utf-8"))}
        name_analysis = window.engine.scan("stage27-smoke", name_source)
        name_token = name_analysis["entities"][0]["token"]
        stage27_ok = (
            window.engine.restore("stage27-smoke", name_analysis, name_token)["restored"]
            == "Ласточка Алексей Николаевич"
            and window.engine.restore("stage27-smoke", dict(name_analysis, source_text=full), "", mode="original")["restored"] == full
        )
        token = project["analysis"]["entities"][0]["token"]
        answer_text = "# Отчёт\n\n- **" + token + "**\n"
        scope_ok = "~p" in token and not window.engine.restore(project["id"], project["analysis"], "#EMAIL_1#")["substitutions_ok"]
        scope_ok = scope_ok and not window.engine.restore(project["id"], project["analysis"], window.engine.scan("other-project", project["source"])["entities"][0]["token"])["substitutions_ok"]
        from .token_restore import WARNING_MARKER
        partial = window.engine.restore(project["id"], project["analysis"], token + " / " + token + "a")
        scope_ok = scope_ok and partial["local_draft_allowed"] and not partial["substitutions_ok"] and partial["restored"].count(WARNING_MARKER) == 1 and partial["restored"].count("tester@example.test") == 1
        source = project["source"]
        restoration = window.engine.restore(project["id"], project["analysis"], answer_text)
        draft_project = dict(project, answer={
            "text": answer_text, "format": ".paste", "path": "",
            "sha256": fingerprint(answer_text.encode("utf-8"))
        }, restoration=restoration)
        with tempfile.TemporaryDirectory(prefix="pii-clipboard-smoke-") as clipboard_dir:
            docx_out = Path(clipboard_dir) / "restored.docx"
            save_clipboard_document(draft_project, window.engine, docx_out, store.root, restored=True)
            result = Document(docx_out)
            clipboard_ok = any(
                run.bold and "tester@example.test" in run.text
                for para in result.paragraphs for run in para.runs
            )
        experimental_text = checked_test_text(project, window.engine)
        from .delivery import prepare_masked, save_masked_delivery
        delivery = prepare_masked(project, window.engine)
        with tempfile.TemporaryDirectory(prefix="pii-delivery-smoke-") as folder:
            target = Path(folder) / "masked.txt"
            save_masked_delivery(project, window.engine, target, store.root, delivery)
            delivery_ok = delivery.eligible and target.read_text(encoding="utf-8") == delivery.text and "tester@example.test" not in delivery.text
        ok = (
            icon_resource_ok() and not window.windowIcon().pixmap(16, 16).isNull()
            and not QApplication.instance().windowIcon().pixmap(32, 32).isNull()
            and documents_ok and stage23_ok and stage27_ok and clipboard_ok and scope_ok and audit_ok and delivery_ok
            and
            previewed == {".docx", ".csv"}
            and
            csv_ok
            and
            "#EMAIL_1#" in experimental_text
            and window.answer_editor is not None
            and window.source_path is not None
            and hasattr(window, "_select_entity_counterpart")
            and window.open_source_button.isEnabled()
            and docx_ok and pdf_ok
            and window.tabs.count() == 2
            and project is not None
            and window.engine.engine_commit == SELFTEST_ENGINE_COMMIT
            and any(e["label"] == "EMAIL" for e in project["analysis"]["entities"])
            and window.masked.buttons["Копировать"].isEnabled() is True
            and window.restored.buttons["Сохранить"].isEnabled() is False
        )
        window.close()
        return 0 if ok else 2


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("Обезличиватель")
    app.setWindowIcon(application_icon())
    install_dialog_sizing(app)
    if "--self-test" in sys.argv:
        # В --windowed сборке необработанное исключение показывает блокирующее
        # системное окно. В CI вместо этого обязателен код неуспеха.
        try:
            return run_selftest()
        except Exception:
            return 9
    root = portable_root()
    try:
        with writer_lock(root):
            return _open_main_window(app, root)
    except (StorageError, OSError):
        QMessageBox.warning(None, "Хранилище занято",
            "Хранилище уже используется другой копией программы или папка недоступна. "
            "Закройте другой экземпляр и проверьте доступ к папке. Данные не изменены.")
        return 5


def _open_main_window(app, root):
    present = (root / "state.pii").exists()
    recovering = not present and (root / "state.previous.pii").is_file()
    if recovering and QMessageBox.question(
            None, "Восстановление хранилища",
            "Основной файл отсутствует, но найдена предыдущая зашифрованная копия. "
            "Она может не содержать последних изменений. Проверить и восстановить её? "
            "Предыдущая копия не будет перезаписана.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
        return 4
    prompt = ("Пароль предыдущей зашифрованной копии:" if recovering else
              "Пароль переносимого хранилища:" if present else
              "Создайте пароль переносимого хранилища (рекомендуется длинная уникальная фраза):")
    secret, ok = QInputDialog.getText(
        None, "Обезличиватель",
        prompt, QLineEdit.EchoMode.Password,
    )
    if not ok:
        return 0
    if not secret:
        QMessageBox.warning(None, "Пароль", "Пустой пароль недопустим. Слабый пароль ослабляет защиту хранилища.")
        return 3
    if not present and not recovering:
        confirm, ok = QInputDialog.getText(
            None, "Обезличиватель", "Повторите пароль:",
            QLineEdit.EchoMode.Password,
        )
        if not ok or confirm != secret:
            QMessageBox.warning(None, "Пароль", "Подтверждение пароля не совпало.")
            return 3
        if weak_password(secret) and QMessageBox.question(
                None, "Слабый пароль", WEAK_PASSWORD_WARNING,
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return 3
    try:
        if recovering:
            recover_missing_primary(root, secret)
        store = PortableStore(root, secret)
    except (StorageError, OSError):
        QMessageBox.critical(
            None, "Хранилище недоступно",
            "Не удалось открыть зашифрованное хранилище. Проверьте пароль, "
            "целостность файлов и доступность папки рядом с EXE. "
            "Данные не заменены новым хранилищем.",
        )
        return 4
    window = MainWindow(store)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())

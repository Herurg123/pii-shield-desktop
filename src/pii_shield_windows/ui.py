"""GUI v2: две вкладки, пять рабочих областей, автоматические тестовые проверки."""
from __future__ import annotations

import copy
import json
import os
import re
import subprocess
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path
from datetime import datetime

from PySide6.QtCore import QItemSelectionModel, QSignalBlocker, QTimer, QUrl, Qt, Signal, QSettings, QByteArray
from PySide6.QtGui import QBrush, QColor, QDesktopServices, QKeySequence, QTextCursor, QPalette, QFont
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QDialog,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QPlainTextEdit,
    QTextEdit,
    QTextBrowser,
    QStackedWidget,
    QScrollArea,
    QSizePolicy,
    QMenu,
    QSplitter,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from . import __version__
from .app_icon import application_icon
from .engine import (
    EngineIssue, PublicDocsMaskedProbe, ScopedDocsMaskedProbe, fingerprint, load_document,
    DocumentUnavailable, DocumentTooLarge, DocumentUnreadable, SourceAlreadyMasked, CURRENT_ADAPTERS,
)
from .portable import PortableStore, StorageError, weak_password, WEAK_PASSWORD_WARNING
from .export_guard import checked_test_text
from .review import DRAFT_WARNING, inspect_masked, checked_unverified_draft
from .geometry_review import review_page, confirm_page, RECEIPTS
from .geometry_dialog import geometry_dialog, PageSelection
from .entity_links import linked_rows
from .text_coordinates import qt_text_span, project_review_spans, project_review_navigation, project_review_anchor, raw_selection
from .manual_review import (effective_analysis, set_decision, suggestion_for, _candidate_spans,
                            decisions_of, review_history_text, pin_manual_tokens, mask_block_reason, legacy_token_guard,
                            can_review_address, review_pending, highlighted_manual_choice)
from .document_drafts import create_unverified_document
from .restoration_draft import checked_restored_text, write_new_restored_txt
from .formatted_restore import FORMATS, RESTORE_FORMATS, save_formatted_restoration
from .formatted_export import save_formatted_mask
from .rich_clipboard import (from_mime, formatted_mask, formatted_answer, mime_for, _render,
                             MergedClipboardCells, merged_clipboard_markdown)
from .entity_merge import set_merge
from .clipboard_save import save_clipboard_document
from .token_restore import WARNING_MARKER
from .restoration_report import restoration_summary
from pii_shield import Vault
from .name_quality import person_messages, REASONS
from .person_review import review_project, apply_project_corrections
from .format_views import save_choices, restored_html
from .dialog_sizing import install_dialog_sizing, DialogButtons
from .section_help import configure_section, description, StatusLine, show_text_dialog
from .ui_style import IconButton, heading, tooltip, install_tooltips, DropHighlight, PasteFocusHighlight, paint_paste_focus
from .editable_answer import editable_docx_markdown
from .roadmap import RoadmapBanner
from .floating_answer import FloatingAnswerPanel
from .clipboard_views import masked_clipboard, restored_clipboard, COPY_FALLBACK
from .document_audit import audit_messages, attach_paste_audit
from .delivery import (prepare_masked, save_masked_delivery, save_local_delivery, _record_matches,
                       local_restored_text, restoration_warnings, with_rich_warnings, LOCAL_MASK, DOCX_FALLBACK,
                        TEST_ONLY_NOTICE)


class _HTMLText(HTMLParser):
    """Извлечение только видимого текста из буфера HTML, без доступа к сети."""
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.skip_depth = 0

    def handle_starttag(self, tag, attrs):
        if tag in {"style", "script", "head"}:
            self.skip_depth += 1
        if tag in {"br", "p", "div", "li", "tr"}:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in {"style", "script", "head"} and self.skip_depth:
            self.skip_depth -= 1
        if tag in {"p", "div", "li", "tr"}:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self.skip_depth:
            self.parts.append(data)


def text_from_mime(mime) -> str:
    if mime.hasHtml():
        parser = _HTMLText()
        parser.feed(mime.html())
        return "".join(parser.parts).strip()
    if mime.hasText():
        return mime.text().strip()
    return ""


class ReviewEditor(QPlainTextEdit):
    """Ручное выделение серое; выбранное подозрение — оранжевое."""
    def __init__(self, parent=None):
        super().__init__(parent)
        self._selection_colors(False)

    def _selection_colors(self, finding):
        palette = self.palette()
        for group in (QPalette.ColorGroup.Active, QPalette.ColorGroup.Inactive):
            palette.setColor(group, QPalette.ColorRole.Highlight,
                             QColor("#FFA747" if finding else "#52616B"))
            palette.setColor(group, QPalette.ColorRole.HighlightedText,
                             QColor("#382008" if finding else "#FFFFFF"))
        self.setPalette(palette)

    def setTextCursor(self, cursor):
        # Обычный выбор, в том числе через клавиатуру/мышь.
        self._selection_colors(False)
        super().setTextCursor(cursor)

    def set_issue_cursor(self, cursor):
        # Только переход из списка: прежнее оранжевое точное выделение.
        # ExtraSelection остаётся независимым от ручного выбора.
        self._selection_colors(cursor.hasSelection())
        super().setTextCursor(cursor)

    def mousePressEvent(self, event):
        self._selection_colors(False)
        super().mousePressEvent(event)

    def mouseDoubleClickEvent(self, event):
        self._selection_colors(False)
        super().mouseDoubleClickEvent(event)

    def keyPressEvent(self, event):
        self._selection_colors(False)
        if event.matches(QKeySequence.StandardKey.Copy):
            event.accept()
            return
        super().keyPressEvent(event)


class MarkdownEditor(QPlainTextEdit):
    """Редактируем Markdown, а не произвольный HTML."""
    def __init__(self, parent, converter):
        super().__init__(parent)
        self.converter = converter

    def insertFromMimeData(self, mime):
        if mime.hasHtml():
            raw = self.converter(mime)
            if raw is not None:
                self.insertPlainText(raw)
            return
        super().insertFromMimeData(mime)


class AnswerRichView(QTextBrowser):
    """Локальный форматированный вид; исходный Markdown остаётся в Vault."""
    def __init__(self, parent=None, consumer=None):
        super().__init__(parent)
        self.consumer = consumer
        self.setOpenLinks(False)
        self.setOpenExternalLinks(False)
        self.setReadOnly(True)
        self.setAcceptDrops(consumer is not None)
        self.setPlaceholderText("Вставьте ответ нейросети (Ctrl+V) или нажмите «Вставить».")

    def loadResource(self, kind, url):
        # Запрещены любые сетевые/локальные ресурсы из содержимого ответа.
        return None

    def keyPressEvent(self, event):
        if self.consumer and event.matches(QKeySequence.StandardKey.Paste):
            self.consumer(QApplication.clipboard().mimeData())
            event.accept()
            return
        super().keyPressEvent(event)

    def contextMenuEvent(self, event):
        menu = self.createStandardContextMenu()
        if self.consumer:
            menu.addSeparator()
            action = menu.addAction("Вставить ответ из буфера")
            action.triggered.connect(lambda: self.consumer(QApplication.clipboard().mimeData()))
        menu.exec(event.globalPos())

    def dragEnterEvent(self, event):
        if self.consumer and (event.mimeData().hasHtml() or event.mimeData().hasText() or event.mimeData().hasUrls()):
            event.acceptProposedAction()
        else:
            event.ignore()

    def dragMoveEvent(self, event):
        self.dragEnterEvent(event)

    def dropEvent(self, event):
        if self.consumer:
            self.consumer(event.mimeData())
            event.acceptProposedAction()
        else:
            event.ignore()

    def show_answer(self, record):
        raw = (record or {}).get("text", "")
        if raw and (record or {}).get("format") == ".docx":
            try:
                from .docx_preview import docx_html
                self.setHtml(docx_html(record))
                return True
            except Exception:
                self.setPlainText(raw)
                return False
        if raw and (record or {}).get("format") in {".paste", ".md"}:
            try:
                self.setHtml(_render(raw))
                return True
            except EngineIssue:
                self.setPlainText(raw)
                return False
        self.setPlainText(raw)
        return True


class AboutFooter(AnswerRichView):
    """Фиксированный нижний блок, доступный по клавиатуре и мышью."""
    def __init__(self,parent=None):
        super().__init__(parent)
        from .about import ABOUT_FOOTER_HTML, ABOUT_LINKS
        self.allowed_urls=ABOUT_LINKS
        self.setObjectName("about_project")
        self.setFrameShape(self.Shape.NoFrame)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setSizePolicy(QSizePolicy.Policy.Expanding,QSizePolicy.Policy.Fixed)
        self.setPlaceholderText("")
        self.document().setDocumentMargin(3)
        self.anchorClicked.connect(self._open_url)
        self.setHtml(ABOUT_FOOTER_HTML)
        self._fit_height()

    def loadResource(self, kind, url):
        # Единственное разрешённое изображение — встроенный ICO, не файл
        # из документа и не сетевой ресурс.
        from .about import ABOUT_ICON_URL
        from PySide6.QtGui import QTextDocument
        if (kind in (QTextDocument.ResourceType.ImageResource, QTextDocument.ResourceType.ImageResource.value)
                and url.toString() == ABOUT_ICON_URL):
            return application_icon().pixmap(32, 32).toImage()
        return None

    def _open_url(self,url):
        if url.toString() in self.allowed_urls:
            QDesktopServices.openUrl(url)

    def copy_link(self,url):
        if url not in self.allowed_urls:
            return False
        QApplication.clipboard().setText(url)
        return True

    def contextMenuEvent(self,event):
        url=self.anchorAt(event.pos())
        if url in self.allowed_urls:
            menu=QMenu(self)
            action=menu.addAction("Копировать URL")
            action.triggered.connect(lambda: self.copy_link(url))
            menu.exec(event.globalPos())
            return
        super().contextMenuEvent(event)

    def _fit_height(self):
        if self.viewport().width()>0:
            self.document().setTextWidth(self.viewport().width())
            height=max(self.fontMetrics().height()+8,int(self.document().size().height()+1))
            if self.height()!=height:
                self.setFixedHeight(height)

    def resizeEvent(self,event):
        super().resizeEvent(event)
        self._fit_height()

    def set_zoom_font(self,base):
        from .about import ABOUT_FOOTER_HTML
        font=QFont(base)
        font.setPointSize(max(7,base.pointSize()-1))
        self.setFont(font)
        self.document().setDefaultFont(font)
        # HTML статический, без пользовательских данных и размеров в pt.
        self.setHtml(ABOUT_FOOTER_HTML)
        self._fit_height()


class DropList(QListWidget):
    """Список объектов с приёмом файла или текста, но без отображения полного текста."""
    def __init__(self, consumer=None, parent=None):
        super().__init__(parent)
        self.consumer = consumer
        if consumer is not None:
            self.setAcceptDrops(True)

    def dragEnterEvent(self, event):
        if self.consumer and (event.mimeData().hasUrls() or
                              event.mimeData().hasHtml() or event.mimeData().hasText()):
            event.acceptProposedAction()
        else:
            event.ignore()

    def dragMoveEvent(self, event):
        self.dragEnterEvent(event)

    def dropEvent(self, event):
        if self.consumer:
            self.consumer(event.mimeData())
            event.acceptProposedAction()
        else:
            event.ignore()

    def keyPressEvent(self, event):
        if self.consumer and event.matches(QKeySequence.StandardKey.Paste):
            self.consumer(QApplication.clipboard().mimeData())
            event.accept()
            return
        super().keyPressEvent(event)


class SourcePath(QLineEdit):
    """Полный путь копируемый, один щелчок открывает папку с выделением файла."""
    clicked = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setReadOnly(True)
        self.setPlaceholderText("Исходный файл не выбран")
        self.setToolTip("Щёлкните, чтобы открыть папку с выделенным файлом")

    def mouseReleaseEvent(self, event):
        super().mouseReleaseEvent(event)
        if event.button() == Qt.MouseButton.LeftButton and self.text():
            self.clicked.emit()


class Pane(QGroupBox):
    """Единый фильтр по вхождению строки для всех пяти рабочих списков.

    Фильтрация не меняет окраску самих строк, которая используется для
    связи оригинал↔псевдоним и ответ↔восстановление.
    """
    def __init__(self, name: str, actions: list[tuple[str, object]],
                 *, consumer=None, search_placeholder="Поиск объектов",
                 preserve_hidden_selection=False):
        super().__init__(name)
        self.preserve_hidden_selection = preserve_hidden_selection
        box = QVBoxLayout(self)
        buttons = QGridLayout()
        self.button_grid = buttons
        self.buttons = {}
        for index, (label, callback) in enumerate(actions):
            btn = IconButton(label)
            btn.clicked.connect(callback)
            btn.setToolTip(label)
            self.buttons[label] = btn
            buttons.addWidget(btn, index // 3, index % 3)
        box.addLayout(buttons)
        searchbar = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setObjectName("object_filter")
        self.search.setPlaceholderText(search_placeholder)
        searchbar.addWidget(self.search)
        self.reset_filter = IconButton("Сброс")
        self.reset_filter.setObjectName("reset_filter")
        self.reset_filter.clicked.connect(self.search.clear)
        self.reset_filter.setEnabled(False)
        searchbar.addWidget(self.reset_filter)
        box.addLayout(searchbar)
        self.objects = DropList(consumer)
        box.addWidget(self.objects, 1)
        self.status = StatusLine(name,self)
        box.addWidget(self.status)
        self.search.textChanged.connect(self.apply_filter)
        self.apply_filter()

    def paintEvent(self, event):
        super().paintEvent(event)
        paint_paste_focus(self)

    def show_objects(self, lines: list[str], message: str) -> None:
        self.objects.clear()
        for entry in lines:
            self.objects.addItem(entry)
        self.status.setText(message)
        self.apply_filter()

    def apply_filter(self) -> None:
        query = self.search.text().strip().casefold()
        active = bool(query)
        self.reset_filter.setEnabled(active)
        if active:
            self.search.setStyleSheet(
                "QLineEdit { background: #B9DEFF; color: #12273A; "
                "font-weight: bold; border: 1px solid #599ECD; padding: 2px; }"
            )
        else:
            self.search.setStyleSheet("")
        # Никогда не setBackground(): цвет оранжевой связанной строки
        # и голубой выбранной строки управляется независимо фильтром.
        for index in range(self.objects.count()):
            item = self.objects.item(index)
            item.setHidden(active and query not in item.text().casefold())
        # Если ранее выделенная сущность скрылась фильтром, убираем её
        # связанную оранжевую подсветку в парной области. Выбранный
        # проект (область 1) не меняем, даже если он сейчас отфильтрован.
        if not self.preserve_hidden_selection:
            if any(item.isHidden() for item in self.objects.selectedItems()):
                self.objects.clearSelection()



class MainWindow(QMainWindow):
    def __init__(self, store: PortableStore, engine: PublicDocsMaskedProbe | None = None):
        super().__init__()
        install_dialog_sizing()
        install_tooltips()
        self.store = store
        self.engine = engine or ScopedDocsMaskedProbe()
        self._delivery_status = {}
        self._project_undo = None
        self._source_undo = None
        self._answer_undo = None
        self._building = False
        self._linking = False
        self._review_undo = None
        self._answer_timer = QTimer(self)
        self._answer_timer.setSingleShot(True)
        self._answer_timer.timeout.connect(self._commit_answer_editor)
        self.setWindowTitle("Обезличиватель | Версия " + __version__)
        self.setWindowIcon(application_icon())
        self.resize(1420, 870)

        root = QWidget()
        root_layout = QVBoxLayout(root)
        self.notice = RoadmapBanner(root)
        root_layout.addWidget(self.notice)
        self.tabs = QTabWidget()
        root_layout.addWidget(self.tabs)
        self.tabs.addTab(self._build_main(), "Главный экран")
        self.tabs.addTab(self._build_settings(), "Настройки")
        self.setCentralWidget(root)
        if self.engine.partial_restoration:
            global_bar = QWidget(self.tabs)
            bar = QHBoxLayout(global_bar)
            bar.setContentsMargins(0,0,4,0)
            self.global_buttons = {}
            for key in ("Сохранить","+","−"):
                button = self.projects.buttons[key]
                self.projects.button_grid.removeWidget(button)
                bar.addWidget(button)
                self.global_buttons[key] = button
            self.tabs.setCornerWidget(global_bar,Qt.Corner.TopRightCorner)
        self._paste_focus = PasteFocusHighlight(self, self.source, self.answer,
                                               self.answer_editor, getattr(self, "answer_rich", None))
        self._displayed_project_id = None
        self._project_focus_pending = True
        self.tabs.currentChanged.connect(self._apply_project_focus)
        self._refresh_all()
        self._title_timer = QTimer(self)
        self._title_timer.timeout.connect(self._update_title)
        self._title_timer.start(1000)
        self._update_title()

    def showEvent(self, event):
        super().showEvent(event)
        self._apply_project_focus()

    def _apply_project_focus(self, *_):
        """Выбираем область только при открытии или смене проекта."""
        if (not self._project_focus_pending or not self.isVisible()
                or self.tabs.currentIndex() != 0):
            return
        self._project_focus_pending = False
        p = self._current()
        if p is None:
            self.projects.objects.setFocus(Qt.FocusReason.OtherFocusReason)
            return
        # Наличие принятого ответа, а не успешность восстановления:
        # проблемный ответ тоже должен оставаться доступным для исправления.
        has_answer = bool((p.get("answer") or {}).get("text"))
        self._paste_focus.select_pane(self.answer if has_answer else self.source,
                                     Qt.FocusReason.OtherFocusReason)

    def _build_main(self):
        page = QWidget()
        wrap = QVBoxLayout(page)
        header = QHBoxLayout()
        self.selected = QLabel("Проект не выбран")
        self.source_path = SourcePath()
        self.source_path.clicked.connect(self.locate_source)
        self.open_source_button = IconButton("Открыть файл")
        self.open_source_button.clicked.connect(self.open_source)
        header.addWidget(self.selected)
        header.addWidget(self.source_path, 1)
        header.addWidget(self.open_source_button)
        wrap.addLayout(header)
        base = QSplitter(Qt.Orientation.Horizontal)
        wrap.addWidget(base, 1)

        self.projects = Pane("1. Проекты", [
            ("Создать", self.create_project),
            ("Переименовать", self.rename_project),
            ("Сохранить", self.save_all),
            ("Удалить", self.delete_project),
            ("Отмена", self.undo_project),
            ("−", lambda: self.change_zoom(-10)),
            ("+", lambda: self.change_zoom(10)),
        ], search_placeholder="Фильтр проектов",
           preserve_hidden_selection=True)
        self.projects.objects.itemSelectionChanged.connect(self._select_from_list)
        base.addWidget(self.projects)

        right = QSplitter(Qt.Orientation.Vertical)
        base.addWidget(right)
        top = QSplitter(Qt.Orientation.Horizontal)
        bottom = QSplitter(Qt.Orientation.Horizontal)
        right.addWidget(top)
        right.addWidget(bottom)

        self.source = Pane("2. Оригинальный файл", [
            ("Добавить", self.add_source_file),
            ("Вставить", self.paste_source),
            ("Очистить", self.clear_source),
            *([] if self.engine.partial_restoration else [("Отмена", self.undo_source)]),
            ("Открыть", self.open_source),
            *([("Проверить ФИО", self.review_person_names)] if self.engine.partial_restoration else []),
        ], consumer=self._drop_source)
        self.masked = Pane("3. Обезличенный файл", [
            ("Проверить возврат", self.check_original_roundtrip),
            ("Просмотр", self.preview_masked),
            ("Копировать", self.copy_masked),
            ("Сохранить", self.save_masked),
            *([] if self.engine.partial_restoration else [
                ("Тестовый DOCX/PDF", self.save_document_draft),
                ("Сохранить формат (тест)", self.save_formatted_mask),
            ]),
            *([] if self.engine.partial_restoration else [
                ("Копировать оформление (тест)", self.copy_formatted_mask),
                ("Сохранить MD/DOCX (тест)", self.save_clipboard_mask),
            ]),
            ("Объединить объекты", self.merge_objects),
            ("Отмена решения", self.undo_review_choice),
        ])
        self.answer = Pane("4. Файл из интернета", [
            ("Добавить", self.add_answer_file),
            ("Вставить", self.paste_answer),
            ("Очистить", self.request_clear_answer if self.engine.partial_restoration else self.clear_answer),
            *([] if self.engine.partial_restoration else [("Отмена", self.undo_answer)]),
            ("Открыть", self.open_answer),
        ], consumer=self._drop_answer)
        # Ответ виден сразу: прямой Ctrl+V вводит текст сюда. Список токенов
        # остаётся ниже, а анализ запускается после паузы набора.
        self.answer_editor = MarkdownEditor(self.answer, self._clipboard_markdown)
        self.answer_editor.setPlaceholderText(
            "Вставьте здесь ответ нейросети (Ctrl+V) или используйте «Вставить». "
            "Форматированный HTML преобразуется в Markdown. Найденные токены — ниже."
        )
        self.answer_editor.setMinimumHeight(92)
        if self.engine.partial_restoration:
            self.answer_rich = AnswerRichView(self.answer, self._drop_answer)
            self.answer_rich.setObjectName("answer_rich_view")
            self.answer_rich.setMinimumHeight(92)
            self.answer_stack = QStackedWidget(self.answer)
            self.answer_stack.addWidget(self.answer_rich)
            self.answer_stack.addWidget(self.answer_editor)
            answer_index = self.answer.layout().indexOf(self.answer.objects)
            self.answer.layout().removeWidget(self.answer.objects)
            self.answer_splitter = QSplitter(Qt.Orientation.Vertical, self.answer)
            self.answer_splitter.setObjectName("answer_content_splitter")
            self.answer_splitter.setChildrenCollapsible(False)
            self.answer_content = FloatingAnswerPanel(self.answer_stack,self.answer)
            self.answer_splitter.addWidget(self.answer_content)
            self.answer_splitter.addWidget(self.answer.objects)
            self.answer_splitter.setSizes([170,120])
            self.answer.layout().insertWidget(answer_index, self.answer_splitter, 1)
            self.answer_preview_button = IconButton("Просмотр в отдельном окне")
            self.answer_preview_button.clicked.connect(self.preview_answer)
            self.answer_content.add_button(self.answer_preview_button)
            self.answer_edit_button = IconButton("Редактировать текст")
            self.answer_edit_button.setCheckable(True)
            self.answer_edit_button.toggled.connect(self._toggle_answer_edit)
            self.answer_content.add_button(self.answer_edit_button)
        else:
            self.answer.layout().insertWidget(
                self.answer.layout().indexOf(self.answer.objects),
                self.answer_editor, 1,
            )
        self.answer_editor.textChanged.connect(self._schedule_answer_text)
        self.restored = Pane("5. Итоговый файл", [
            ("Просмотр", self.preview_restored),
            ("Копировать", self.copy_restored),
            ("Сохранить", self.save_restored),
            *([] if self.engine.partial_restoration else [
                ("Открыть", self.open_restored),
                ("Копировать НЕПРОВЕРЕННОЕ", self.copy_restored_draft),
                ("Сохранить TXT (НЕПРОВЕРЕННЫЙ)", self.save_restored_draft),
                ("Восстановить файл (тест)", self.save_formatted_answer),
                ("Копировать оформление (тест)", self.copy_formatted_answer),
                ("Сохранить MD/DOCX (тест)", self.save_clipboard_answer),
            ]),
        ])
        top.addWidget(self.source)
        top.addWidget(self.masked)
        bottom.addWidget(self.answer)
        bottom.addWidget(self.restored)
        base.setStretchFactor(0, 2)
        base.setStretchFactor(1, 7)
        top.setSizes([520, 520])
        bottom.setSizes([520, 520])
        right.setSizes([350, 350])
        base.setSizes([310, 1050])
        if self.engine.partial_restoration:
            self.masked.buttons["Проверить возврат"].setText("Проверить обратимость")
            self.masked.buttons["Отмена решения"].setText("Отменить последнее")
            for number, pane in enumerate((self.projects, self.source, self.masked, self.answer, self.restored),1):
                extra = (("Просмотр в отдельном окне",self.answer_preview_button),
                         ("Редактировать текст",self.answer_edit_button)) if number == 4 else ()
                configure_section(pane, number, extra)
                buttons = list(pane.buttons.items())
                # Плавающие кнопки внутри контентной области секции 4.
                for _,button in extra:
                    button.enable_icon()
                for _, button in buttons:
                    pane.button_grid.removeWidget(button)
                    button.enable_icon()
                local_buttons = [(key, button) for key, button in buttons
                                 if number != 1 or key not in {"Сохранить","+","−"}]
                for _,button in local_buttons:
                    if number == 4:
                        button.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
                    pane.header_row.insertWidget(pane.header_row.count()-1,button)
                # Оставляем объект пустой сетки для совместимости; исключаем
                # его из геометрии, чтобы не резервировать лишнюю строку.
                pane.layout().removeItem(pane.button_grid)
                pane.reset_filter.enable_icon()
                tooltip(pane.reset_filter,"Сброс","Очистить фильтр и показать все строки")
            self.open_source_button.enable_icon()
            tooltip(self.open_source_button,"Открыть файл","Открывает сохранённый исходник в системном приложении")
            self._source_drag = DropHighlight(self.source,self._drop_source)
            self._answer_drag = DropHighlight(self.answer,self._drop_answer)
            # Только пропорции областей. Ни путей документов, ни имён, ни Vault
            # в этом INI нет; хранилище проекта остаётся зашифрованным.
            self._layout_settings = QSettings(str(self.store.root / "ui-layout.ini"), QSettings.Format.IniFormat)
            self._splitters = {"main":base, "rows":right, "upper":top, "lower":bottom,
                               "answer":self.answer_splitter}
            for key, splitter in self._splitters.items():
                splitter.setChildrenCollapsible(False)
                saved = self._layout_settings.value("splitters/" + key)
                if isinstance(saved,QByteArray):
                    splitter.restoreState(saved)
                splitter.splitterMoved.connect(lambda pos,index,k=key: self._save_splitter(k))

        # Экспорт итогового файла остаётся недоступен; тестовый экспорт
        # обезличенного текста проверяется заново при каждом клике.
        for key in ("Копировать", "Сохранить", "Открыть"):
            if key in self.restored.buttons:
                self.restored.buttons[key].setEnabled(False)
        for pane in (self.source, self.masked, self.answer, self.restored):
            pane.objects.setStyleSheet(
                "QListWidget::item:selected { background: #B9DEFF; color: #12273A; }"
            )
        self.source.objects.itemSelectionChanged.connect(
            lambda: self._select_entity_counterpart("source")
        )
        self.masked.objects.itemSelectionChanged.connect(
            lambda: self._select_entity_counterpart("masked")
        )
        self.answer.objects.itemSelectionChanged.connect(
            lambda: self._select_entity_counterpart("answer")
        )
        self.restored.objects.itemSelectionChanged.connect(
            lambda: self._select_entity_counterpart("restored")
        )
        return page

    def _save_splitter(self, key):
        splitter = self._splitters[key]
        self._layout_settings.setValue("splitters/" + key, splitter.saveState())
        self._layout_settings.sync()
        self._update_title()

    def _update_title(self):
        try:
            stamp = datetime.fromtimestamp(self.store.path.stat().st_mtime).strftime("%d.%m.%Y %H:%M")
        except OSError:
            stamp = "недоступно"
        pending = hasattr(self,"_answer_editor_baseline") and self.answer_editor.toPlainText() != self._answer_editor_baseline
        unsaved_layout = hasattr(self,"_layout_settings") and self._layout_settings.status()!=QSettings.Status.NoError
        dirty = pending or unsaved_layout or self.store.has_unsaved_changes or stamp=="недоступно"
        self.setWindowTitle("Обезличиватель | Версия " + __version__ +
                            " | Последнее обновление проектов " + stamp +
                            (" | Изменения не сохранены !!!" if dirty else " | Изменения сохранены"))

    def _build_settings(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        settings = QGroupBox()
        layout.addWidget(settings)
        layout = QVBoxLayout(settings)
        title = QLabel("Настройки приложения")
        heading(title)
        layout.addWidget(title)
        self.engine_label = QLabel()
        layout.addWidget(self.engine_label)
        layout.addWidget(QLabel("Версия приложения: " + __version__))
        self.location_label = QLabel("Хранилище: " + str(self.store.root))
        self.location_label.setWordWrap(True)
        layout.addWidget(self.location_label)
        self.store_label = QLabel("Хранилище: AES-256-GCM, ключ из пароля через scrypt. Запись атомарна.")
        layout.addWidget(self.store_label)
        self.project_count = QLabel()
        layout.addWidget(self.project_count)
        layout.addWidget(QLabel(
            "Папка PII-Shield-Data находится РЯДОМ с EXE. Для переноса необходимо "
            "копировать приложение и эту папку вместе. Без пароля данные не восстановить."
        ))
        layout.addWidget(QLabel(
            "DOCX/PDF анализируются только как извлечённый текст; "
            "скрытые данные, метаданные и форматирование не подтверждены."
        ))
        layout.addWidget(QLabel(
            "Пароль: можно использовать любую длину и символы, но пустой пароль "
            "недопустим. Короткий пароль существенно ослабляет защиту."
        ))
        change_pass = QPushButton("Изменить пароль хранилища")
        change_pass.clicked.connect(self.change_password)
        tooltip(change_pass,"Изменить пароль хранилища","Перешифровать локальное хранилище новым паролем; прежние отдельные архивы сохраняют старый пароль")
        layout.addWidget(change_pass)
        buttons = QHBoxLayout()
        backup = QPushButton("Создать зашифрованную резервную копию")
        backup.clicked.connect(self.make_backup)
        tooltip(backup,"Создать зашифрованную резервную копию","Сохранить отдельный зашифрованный архив проектов для переноса или восстановления")
        buttons.addWidget(backup)
        restore = QPushButton("Восстановить зашифрованную копию")
        restore.clicked.connect(self.import_backup)
        tooltip(restore,"Восстановить зашифрованную копию","После подтверждения заменить текущие проекты содержимым проверенного архива")
        buttons.addWidget(restore)
        layout.addLayout(buttons)
        for label in settings.findChildren(QLabel):
            label.setWordWrap(True)
        about = QGroupBox()
        page.layout().addWidget(about,1)
        about_layout = QVBoxLayout(about)
        title = QLabel("О проекте")
        heading(title)
        about_layout.addWidget(title)
        from .about import ABOUT_BODY_HTML
        body = AnswerRichView(about)
        body.setObjectName("about_description")
        body.setPlaceholderText("")
        body.setHtml(ABOUT_BODY_HTML)
        self.about_body=body
        about_layout.addWidget(body,1)
        self.about_footer=AboutFooter(page)
        page.layout().addWidget(self.about_footer,0)
        return page

    def closeEvent(self,event):
        if self.engine.partial_restoration and not self._flush_pending_restoration():
            event.ignore()
            return
        if hasattr(self,"_layout_settings"):
            self._layout_settings.sync()
            if self._layout_settings.status()!=QSettings.Status.NoError:
                self._error("Настройки размеров областей не сохранены.")
        super().closeEvent(event)

    def _current(self):
        return self.store.current()

    def _error(self, label: str):
        if self.engine.partial_restoration:
            QMessageBox.warning(self, "Предупреждение", label if label.startswith(WARNING_MARKER) else WARNING_MARKER + label)
        else:
            QMessageBox.warning(self, "Операция заблокирована", label)

    def _filter_projects(self):
        # Оставлено как совместимый вызов при переотрисовке проектов.
        self.projects.apply_filter()

    def _populate_projects(self):
        self._building = True
        self.projects.objects.clear()
        for project in self.store.state["projects"]:
            item = QListWidgetItem(project["name"])
            item.setData(Qt.ItemDataRole.UserRole, project["id"])
            self.projects.objects.addItem(item)
            if project["id"] == self.store.state["active"]:
                item.setSelected(True)
                self.projects.objects.setCurrentItem(item)
        self._building = False
        self._filter_projects()
        self.projects.status.setText(
            f"Проектов: {len(self.store.state['projects'])}. Один проект — один исходный документ."
        )

    def _select_from_list(self):
        if self._building:
            return
        item = self.projects.objects.currentItem()
        if item is None:
            return
        key = item.data(Qt.ItemDataRole.UserRole)
        if key and key != self.store.state["active"]:
            if not self._flush_pending_restoration():
                self._populate_projects()
                return
            try:
                self.store.select(key)
            except StorageError:
                self._error("Не удалось сохранить выбор проекта.")
                return
        self._refresh_all()

    def _select_entity_counterpart(self, origin_name: str):
        """Голубой активный, оранжевый только в парной области: 2↔3, 4↔5.

        Каждая строка несёт стабильный ключ Vault. Важно не связывать
        необработанный ответ ИИ (4) с обезличенным оригиналом (3):
        пользователь ищет именно восстановленное значение в окне 5.
        """
        if self._linking:
            return
        lists = {
            "source": self.source.objects,
            "masked": self.masked.objects,
            "answer": self.answer.objects,
            "restored": self.restored.objects,
        }
        partners = {
            "source": "masked",
            "masked": "source",
            "answer": "restored",
            "restored": "answer",
        }
        source = lists[origin_name]
        selected = source.selectedItems()
        key = selected[0].data(Qt.ItemDataRole.UserRole) if selected else None
        related_name = partners[origin_name]
        self._linking = True
        try:
            for name, items in lists.items():
                if name != origin_name:
                    with QSignalBlocker(items):
                        items.clearSelection()
                first = None
                for index in range(items.count()):
                    item = items.item(index)
                    related = (
                        bool(key)
                        and name == related_name
                        and item.data(Qt.ItemDataRole.UserRole) == key
                    )
                    item.setBackground(QBrush(
                        QColor("#FFBB65") if related else QColor("transparent")
                    ))
                    if related and first is None:
                        first = item
                if first is not None:
                    items.scrollToItem(first)
        finally:
            self._linking = False

    def _refresh_all(self):
        self.engine_label.setText("Движок: " + self.engine.version)
        self._populate_projects()
        p = self._current()
        project_id = p["id"] if p else None
        if project_id != self._displayed_project_id:
            self._displayed_project_id = project_id
            self._project_focus_pending = True
        self._linking = True
        self.selected.setText(
            ("Активный проект: " + p["name"]) if p else
            "Проект не выбран. Создайте проект для начала работы."
        )
        path = ((p.get("source") or {}).get("path") or "") if p else ""
        self.source_path.setText(path if path else "")
        self.source_path.setToolTip(
            ("Щёлкните для открытия папки с выделением: " + path)
            if path else "Для текста из буфера обмена исходного файла нет"
        )
        self.open_source_button.setEnabled(bool(path))
        if self.engine.partial_restoration:
            answer_record = (p or {}).get("answer") or {}
            answer_path = answer_record.get("path") or ""
            edited_path = answer_record.get("edited_from_path") or ""
            origin = answer_path or edited_path
            if origin:
                label = Path(origin).name + (" (изменён)" if edited_path and not answer_path else "")
                self.answer.origin_label.set_origin(label, Path(origin).name)
            else:
                self.answer.origin_label.set_origin("")
            self.answer.buttons["Открыть"].setEnabled(bool(origin and Path(origin).is_file()))
            self.source.buttons["Открыть"].setEnabled(bool(path and Path(path).is_file()))
            self.projects.buttons["Отмена"].setEnabled(self._project_undo is not None)
            self.masked.buttons["Отмена решения"].setEnabled(self._can_undo_review(p))
        if not p:
            for pane in (self.source, self.masked, self.answer, self.restored):
                pane.show_objects([], "Сначала создайте или выберите проект.")
        else:
            try:
                analysis, current_issues = effective_analysis(p) if p.get("analysis") else ({}, [])
                decisions = decisions_of(p) if p.get("analysis") else []
            except EngineIssue:
                analysis, current_issues, decisions = {}, [], []
            entities = analysis.get("entities") or []
            ignored_count = sum(x["action"] == "ignore" for x in decisions)
            manual_count = sum(x["action"] == "mask" for x in decisions)
            if self.engine.partial_restoration:
                current_issues = [x for x in current_issues if review_pending(x)]
            original_rows, token_rows = linked_rows(analysis)
            source_audit = audit_messages(p.get("source")) if self.engine.partial_restoration else []
            answer_audit = audit_messages(p.get("answer")) if self.engine.partial_restoration else []
            name_warnings = self._name_messages(analysis) if self.engine.partial_restoration else []
            self.source.show_objects(
                [caption for caption, key in original_rows]
                + [f"ПОДОЗРЕНИЕ ({x['kind']}): {x['value']}" for x in current_issues] + source_audit + name_warnings,
                ("Обнаружено объектов: " + str(len(entities)) +
                 ". Предварительная проверка.")
                if p.get("source") else "Добавьте файл или вставьте текст: сканирование начнётся автоматически.",
            )
            self.masked.show_objects(
                [caption for caption, key in token_rows] + source_audit,
                ("Подозрительных фрагментов: " +
                 str(len(current_issues)) +
                 (f"; обезличено вручную: {manual_count}; принято решений «Игнорировать»: {ignored_count}" if self.engine.partial_restoration else "") +
                 ". Ручные правки — только в непроверенный черновик; "
                 "в реальную нейросеть документы отправлять нельзя.")
                if analysis else "Нет результатов.",
            )
            for index, (caption, key) in enumerate(original_rows):
                self.source.objects.item(index).setData(Qt.ItemDataRole.UserRole, key)
            for index, (caption, key) in enumerate(token_rows):
                self.masked.objects.item(index).setData(Qt.ItemDataRole.UserRole, key)
            restoration = p.get("restoration") or {}
            used_tokens = restoration.get("used_tokens", [])
            restored_name_warnings = self._name_messages(analysis, set(used_tokens)) if self.engine.partial_restoration and restoration else []
            self.answer.show_objects(
                [f"Найден токен: {tag}" for tag in used_tokens] +
                [f"НЕИЗВЕСТНЫЙ токен: {tag}" for tag in restoration.get("unknown_tokens", [])] +
                [f"ИЗМЕНЁННЫЙ токен: {tag}" for tag in restoration.get("altered_tokens", [])] + answer_audit,
                (f"Текст принят: {len((p.get('answer') or {}).get('text', ''))} символов. " +
                 restoration_summary(restoration) + " Проверка содержания документа не завершена.")
                if p.get("answer") else "Вставьте текст сверху: он появится в поле ввода.",
            )
            for i, tag in enumerate(used_tokens):
                self.answer.objects.item(i).setData(Qt.ItemDataRole.UserRole, tag)
            known_tokens = [
                key for key in used_tokens
                if key not in restoration.get("unknown_tokens", [])
            ]
            self.restored.show_objects(
                [f"Восстановлен: {key} → {self._entity_value(analysis, key)}"
                 for key in known_tokens] +
                ([issue if issue.startswith(WARNING_MARKER) else WARNING_MARKER + issue
                  for issue in restoration.get("issues", [])] if self.engine.partial_restoration else []) + answer_audit + restored_name_warnings,
                (restoration_summary(restoration) + " " +
                 ("Форма ФИО: " + ("ТРЕБУЕТ ПРОВЕРКИ" if restored_name_warnings else "нет выявленных замечаний") + ". " if self.engine.partial_restoration else "") +
                 "Проверка безопасности/структуры: НЕ ЗАВЕРШЕНА. " +
                 "Локальный результат доступен после проверки; найдите предупреждения по !*!*! . "
                 "Сохранение по подтверждению. " +
                 " ".join(restoration.get("issues", [])))
                if restoration else "Нет восстановленного ответа.",
            )
            for index, key in enumerate(known_tokens):
                self.restored.objects.item(index).setData(
                    Qt.ItemDataRole.UserRole, key
                )
        # Блокируем сигнал, иначе восстановление выбранного проекта
        # рекурсивно запустит повторную обработку вставленного текста.
        self._answer_timer.stop()
        record = (p or {}).get("answer") or {}
        saved_text = record.get("text", "")
        if self.engine.partial_restoration and record.get("format") == ".docx" and self.answer_edit_button.isChecked():
            # При смене проекта/загрузке другого DOCX не оставляем
            # редактор с неформатированным текстом нового файла.
            with QSignalBlocker(self.answer_edit_button):
                self.answer_edit_button.setChecked(False)
            self.answer_stack.setCurrentIndex(0)
            self.answer_edit_button.setText("Редактировать текст")
        self._editor_text_only = False
        with QSignalBlocker(self.answer_editor):
            if self.answer_editor.toPlainText() != saved_text:
                self.answer_editor.setPlainText(saved_text)
        self._answer_editor_baseline = self.answer_editor.toPlainText()
        if self.engine.partial_restoration:
            rendered = self.answer_rich.show_answer(record)
            self.answer_preview_button.setEnabled(bool(record.get("text")))
            if not rendered:
                self.answer.status.setText(self.answer.status.text() +
                    " " + WARNING_MARKER + "Оформление не поддерживается; показан исходный текст.")
        ready = bool(p and p.get("analysis"))
        if self.engine.partial_restoration:
            self.source.buttons["Проверить ФИО"].setEnabled(ready)
        for key in ("Копировать", "Сохранить"):
            self.masked.buttons[key].setEnabled(ready)
        draft_ready = bool(p and p.get("answer") and p.get("restoration"))
        if self.engine.partial_restoration:
            for key in ("Копировать", "Сохранить"):
                self.restored.buttons[key].setEnabled(draft_ready and bool(p["restoration"].get("local_draft_allowed")))
        if not self.engine.partial_restoration:
            for key in ("Копировать НЕПРОВЕРЕННОЕ",
                        "Сохранить TXT (НЕПРОВЕРЕННЫЙ)"):
                self.restored.buttons[key].setEnabled(draft_ready)
            self.masked.buttons["Копировать оформление (тест)"].setEnabled(
                ready and ((p or {}).get("source") or {}).get("format") in {".paste", ".md"}
            )
            self.restored.buttons["Копировать оформление (тест)"].setEnabled(
                draft_ready and ((p or {}).get("answer") or {}).get("format") in {".paste", ".md"}
            )
            self.masked.buttons["Сохранить MD/DOCX (тест)"].setEnabled(
                ready and ((p or {}).get("source") or {}).get("format") in {".paste", ".md"}
            )
            self.restored.buttons["Сохранить MD/DOCX (тест)"].setEnabled(
                draft_ready and ((p or {}).get("answer") or {}).get("format") in {".paste", ".md"}
            )
        self.masked.buttons["Объединить объекты"].setEnabled(ready)
        if not self.engine.partial_restoration:
            self.masked.buttons["Сохранить формат (тест)"].setEnabled(
                ready and ((p or {}).get("source") or {}).get("format") in FORMATS
            )
        if not self.engine.partial_restoration:
            self.restored.buttons["Восстановить файл (тест)"].setEnabled(
                draft_ready and ((p or {}).get("answer") or {}).get("format") in RESTORE_FORMATS
            )
        self._restore_delivery_status(p)
        self.project_count.setText(f"Проектов в зашифрованном хранилище: {len(self.store.state['projects'])}")
        self._linking = False
        font = QApplication.font()
        font.setPointSize(max(8, int(10 * self.store.state["zoom"] / 100)))
        QApplication.instance().setFont(font)
        self.notice.set_zoom_font(font)
        for pane in (self.projects,self.source,self.masked,self.answer,self.restored):
            pane.status.set_zoom_font(font)
            pane.objects.setFont(font)
            for i in range(pane.objects.count()):
                pane.objects.item(i).setFont(font)
            pane.objects.doItemsLayout()
            pane.objects.viewport().update()
        if self.engine.partial_restoration:
            self.answer.origin_label.set_zoom_font(font)
        self.about_body.setFont(font)
        self.about_body.document().setDefaultFont(font)
        self.about_footer.set_zoom_font(font)
        for label in self.findChildren(QLabel):
            if label.property("section_heading"):
                heading(label,font.pointSize())
        self._update_title()
        self._apply_project_focus()

    @staticmethod
    def _entity_value(analysis, key):
        # В восстановленном ответе main engine использует nominative,
        # а не исходное падежное написание canonical.
        raw = (analysis.get("vault") or {}).get("entities", {}).get(key, {})
        if isinstance(raw, dict) and (raw.get("nominative") or raw.get("canonical")):
            return raw.get("nominative") or raw["canonical"]
        return next((e["value"] for e in analysis.get("entities", [])
                     if e["key"] == key), "(нет значения)")

    def create_project(self, name=None):
        if not self._flush_pending_restoration():
            return
        if not isinstance(name, str):
            name, ok = QInputDialog.getText(self, "Новый проект", "Название проекта:")
            if not ok:
                return
        try:
            prior_active = self.store.state["active"]
            key = self.store.add_project(name)
            self._project_undo = ("create", key, copy.deepcopy(self._current()), prior_active)
        except (StorageError, OSError) as exc:
            self._error(str(exc))
        self._refresh_all()

    def rename_project(self, name=None):
        if not self._flush_pending_restoration():
            return
        p = self._current()
        if not p:
            self._error("Сначала выберите проект.")
            return
        if not isinstance(name, str):
            name, ok = QInputDialog.getText(
                self, "Переименовать проект", "Новое название:", text=p["name"]
            )
            if not ok:
                return
        try:
            self.store.rename(p["id"], name)
            self._project_undo = ("rename", p["id"], p["name"], self._current()["name"])
        except (StorageError, OSError) as exc:
            self._error(str(exc))
        self._refresh_all()

    def delete_project(self):
        if not self._flush_pending_restoration():
            return
        p = self._current()
        if not p:
            return
        if QMessageBox.question(
            self, "Удалить проект?",
            "Удалить проект и зашифрованные соответствия? "
            "Перед удалением убедитесь, что есть резервная копия.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            return
        try:
            index = next(i for i, x in enumerate(self.store.state["projects"]) if x["id"] == p["id"])
            self.store.delete(p["id"])
            self._project_undo = ("delete", p["id"], copy.deepcopy(p), index)
        except (StorageError, OSError) as exc:
            self._error(str(exc))
        self._refresh_all()

    def undo_project(self):
        if not self._flush_pending_restoration():
            return
        if self._project_undo is None:
            return
        action, key, before, extra = self._project_undo
        def change(state):
            projects = state["projects"]
            item = next((x for x in projects if x["id"] == key), None)
            if action == "create":
                if item != before:
                    raise StorageError("Созданный проект уже изменён. Отмена создания заблокирована; при необходимости удалите его явно.")
                projects.remove(item)
                if state["active"] == key:
                    state["active"] = extra if any(x["id"] == extra for x in projects) else (
                        projects[0]["id"] if projects else None)
            elif action == "rename":
                if item is None or item["name"] != extra:
                    raise StorageError("Название проекта уже изменилось. Отмена заблокирована.")
                item["name"] = before
            elif action == "delete":
                if item is not None:
                    raise StorageError("Проект с таким идентификатором уже существует.")
                projects.insert(min(extra, len(projects)), copy.deepcopy(before))
                if state["active"] is None:
                    state["active"] = key
            else:
                raise StorageError("Неизвестное действие отмены.")
        try:
            self.store.mutate(change)
        except (StorageError, OSError) as exc:
            self._error(str(exc) if isinstance(exc, StorageError) else "Не удалось записать отмену.")
            return
        self._project_undo = None
        if action == "create":
            # Снимки удалённого проекта не могут восстановить чужой проект.
            self._source_undo = self._answer_undo = self._review_undo = None
        self._refresh_all()

    def save_all(self):
        if not self._flush_pending_restoration():
            return
        try:
            if hasattr(self,"_layout_settings"):
                self._layout_settings.sync()
                if self._layout_settings.status()!=QSettings.Status.NoError:
                    raise StorageError("Настройки не записаны.")
            self.store.save()
        except Exception:
            self._error("Не удалось записать зашифрованное хранилище.")
            return
        self._update_title()
        QMessageBox.information(self, "Сохранено", "Проекты и настройки сохранены.")

    def change_zoom(self, delta):
        if not self._flush_pending_restoration():
            return
        val = max(80, min(160, self.store.state["zoom"] + delta))
        self.store.mutate(lambda s: s.update(zoom=val))
        self._refresh_all()

    _SOURCE_FIELDS = ("source", "analysis", "answer", "restoration",
                      "review_decisions", "entity_merges", "manual_token_registry", RECEIPTS)

    @classmethod
    def _source_fields(cls, project):
        return {key: copy.deepcopy(project[key]) for key in cls._SOURCE_FIELDS if key in project}

    def _source_input(self, document: dict):
        if self.engine.partial_restoration:
            if not self._flush_pending_restoration():
                return
            document = attach_paste_audit(document)
        p = self._current()
        if not p:
            self._error("Сначала создайте проект.")
            return
        old = p.get("source")
        if old and ((p.get("analysis") or {}).get("vault") or {}).get("meta", {}).get("adapter") != self.engine.adapter:
            self._error("Старый проект сохранён для восстановления. Для нового анализа создайте отдельный проект.")
            return
        if old is not None and old.get("sha256") != document.get("sha256"):
            self._error(
                "Проект уже связан с другим исходным документом. "
                "Создайте новый проект, чтобы не смешивать соответствия."
            )
            return
        prior = self._source_fields(p)
        try:
            analysis = self.engine.scan(p["id"], document)
            def change(s):
                item = next(x for x in s["projects"] if x["id"] == p["id"])
                item["source"] = document
                item["analysis"] = analysis
                item["answer"] = None
                item["restoration"] = None
                item["review_decisions"] = []
                item.pop(RECEIPTS, None)
                item["entity_merges"] = {}
                registry = item.get("manual_token_registry")
                if registry is not None:
                    scope = analysis["vault"]["meta"].get("tag_scope_v1")
                    if not isinstance(registry, dict) or registry.get("scope") != scope:
                        item.pop("manual_token_registry", None)
                    else:
                        effective_analysis(item)
            self.store.mutate(change)
            self._source_undo = (p["id"], prior, self._source_fields(self._current()))
            self._answer_undo = self._review_undo = None
        except SourceAlreadyMasked as exc:
            self._error(str(exc))
        except (EngineIssue, StorageError, OSError, ValueError):
            self._error("Не удалось обработать и сохранить исходный документ. Проверьте формат и состояние хранилища.")
        self._refresh_all()

    def add_source_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Оригинальный файл", "",
                                              "Документы (*.txt *.md *.csv *.docx *.pdf *.xlsx)")
        if path:
            self.load_source_path(path)

    def _confirm_hidden_sheets(self, record):
        hidden = record.get("hidden_sheets") or []
        if not hidden:
            return True
        reply = QMessageBox.question(
            self, "Скрытые листы XLSX",
            "Обнаружены скрытые листы:\n" + "\n".join(hidden) +
            "\n\nПродолжить локальный анализ всех листов, включая скрытые? "
            "Оформление и видимость листов при восстановлении сохраняются. "
            "Чтобы удалить или отобразить листы, сначала измените копию файла в Excel.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        return reply == QMessageBox.StandardButton.Yes

    def load_source_path(self, path: str):
        try:
            source = load_document(path)
        except EngineIssue as exc:
            # EngineIssue содержит только контролируемые сообщения, без
            # строк исходника или содержимого файла.
            self._error(str(exc))
            return
        except Exception:
            self._error("Не удалось открыть документ. Проверьте, что файл существует и не повреждён.")
            return
        if self._confirm_hidden_sheets(source):
            self.request_source_input(source)

    def paste_source(self):
        self._drop_source(QApplication.clipboard().mimeData())

    def _clipboard_markdown(self, mime, diagnostics=None):
        try:
            raw, links = from_mime(mime)
        except MergedClipboardCells:
            try:
                raw = merged_clipboard_markdown(mime, content_only=True)
            except Exception:
                self._error("В таблице есть объединённые ячейки. Вставить текст без потерь не удалось. "
                            "Сохраните документ в DOCX или XLSX и загрузите его кнопкой открытия файла.")
                return None
            if QMessageBox.question(
                self, "Таблица с объединёнными ячейками",
                "Markdown не сохраняет объединения ячеек.\n\n"
                "Да — вставить только текст без оформления таблицы. Содержимое и псевдонимы проверены.\n"
                "Нет — отменить вставку. Для сохранения таблицы загрузите файл DOCX или XLSX.",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            ) != QMessageBox.StandardButton.Yes:
                return None
            if diagnostics is not None:
                diagnostics.append(True)
            else:
                self._editor_text_only = True
            return raw
        except EngineIssue as exc:
            self._error(str(exc))
            return None
        except Exception:
            self._error("Не удалось преобразовать форматированный текст.")
            return None
        if links:
            QMessageBox.information(
                self, "Ссылки в буфере",
                "В Markdown сохранён видимый текст ссылок. Скрытые адреса ссылок не перенесены."
            )
        return raw

    def _drop_source(self, mime):
        if mime.hasUrls():
            urls = [u for u in mime.urls() if u.isLocalFile()]
            if len(urls) != 1:
                self._error("Перетащите ровно один локальный файл.")
                return
            self.load_source_path(urls[0].toLocalFile())
            return
        diagnostics = []
        raw = self._clipboard_markdown(mime, diagnostics)
        if raw is None:
            return
        if not raw:
            self._error("Буфер не содержит текста HTML или Markdown.")
            return
        if len(raw) > 350_000:
            self._error("Текст слишком большой.")
            return
        record = {"text": raw, "sha256": fingerprint(raw.encode("utf-8")),
                  "format": ".paste", "path": ""}
        if diagnostics:
            record["clipboard_text_only"] = True
        self.request_source_input(record)

    def _rebind_identical_file(self, field, document):
        """Перепривязать путь, не меняя сохранённый анализ или ответ."""
        p = self._current()
        old = (p or {}).get(field) or {}
        if (not old.get("path") or not document.get("path")
                or old["path"] == document["path"]
                or old.get("sha256") != document.get("sha256")):
            return False
        adapter = (((p.get("analysis") or {}).get("vault") or {}).get("meta") or {}).get("adapter")
        historical_pdf = field == "source" and adapter not in CURRENT_ADAPTERS
        if not _record_matches(document,old,historical_pdf=historical_pdf):
            self._error("Файл не совпадает с сохранённой записью. Перепривязка заблокирована.")
            return True
        if not self._flush_pending_restoration():
            return True
        p = self._current()
        if not p or p.get(field) != old:
            self._error("Документ изменился. Повторите выбор файла.")
            return True
        if QMessageBox.question(
                self, "Обновить путь к файлу",
                "Контрольная сумма и извлечённое содержимое совпадают. "
                "Обновить только путь, сохранив проект и все псевдонимы?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return True
        try:
            def change(s):
                item = next(x for x in s["projects"] if x["id"] == p["id"])
                item[field]["path"] = document["path"]
            self.store.mutate(change)
        except (StorageError, OSError):
            self._error("Не удалось сохранить новый путь. Данные не изменены.")
            return True
        self._source_undo = self._answer_undo = self._review_undo = None
        self._refresh_all()
        return True

    def request_source_input(self, document):
        if self.engine.partial_restoration and self._rebind_identical_file("source", document):
            return
        old = ((self._current() or {}).get("source") or {})
        if self.engine.partial_restoration and old.get("sha256") == document.get("sha256"):
            # Повторный анализ может создать другой scope. Не заменяем
            # существующий Vault при случайном повторном выборе файла.
            QMessageBox.information(self,"Исходник уже загружен",
                "Этот документ уже связан с проектом. Для нового анализа создайте отдельный проект.")
            return
        self._source_input(document)

    def clear_source(self):
        if self.engine.partial_restoration and not self._flush_pending_restoration():
            return
        p = self._current()
        if not p or not p.get("source"):
            return
        choice = QMessageBox.question(
            self, "Очистить исходный файл?",
            "Сбросить документ, обезличенный результат и привязанное локальное хранилище "
            "в этом проекте? Сохранённые копии отдельно не удаляются.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if choice != QMessageBox.StandardButton.Yes:
            return
        prior = self._source_fields(p)
        def change(s):
            item = next(x for x in s["projects"] if x["id"] == p["id"])
            item["source"] = None
            item["analysis"] = None
            item["answer"] = None
            item["restoration"] = None
            item["review_decisions"] = []
            item.pop(RECEIPTS, None)
            item["entity_merges"] = {}
        try:
            self.store.mutate(change)
        except (StorageError, OSError):
            self._error("Не удалось очистить исходник. Данные не изменены.")
            return
        self._source_undo = (p["id"], prior, self._source_fields(self._current()))
        self._answer_undo = self._review_undo = None
        self._refresh_all()

    def undo_source(self):
        if self.engine.partial_restoration and not self._flush_pending_restoration():
            return
        p = self._current()
        if not p or not self._source_undo or self._source_undo[0] != p["id"]:
            return
        _, before, after = self._source_undo
        if self._source_fields(p) != after:
            self._error("Исходник или связанный результат изменился после операции. Отмена заблокирована.")
            return
        def change(s):
            item = next(x for x in s["projects"] if x["id"] == p["id"])
            for key in self._SOURCE_FIELDS:
                if key in before:
                    item[key] = copy.deepcopy(before[key])
                else:
                    item.pop(key, None)
        try:
            self.store.mutate(change)
        except (StorageError, OSError):
            self._error("Не удалось сохранить отмену исходника.")
            return
        self._source_undo = self._answer_undo = self._review_undo = None
        self._refresh_all()

    def open_source(self):
        p = self._current()
        doc = p.get("source") if p else None
        self._open_path(doc.get("path", "") if doc else "")

    def locate_source(self):
        """Открыть Проводник с выделением исходного файла, без запуска самого документа."""
        p = self._current()
        path_value = ((p.get("source") or {}).get("path") or "") if p else ""
        if not path_value:
            self._error("Исходный файл не выбран: текст был вставлен из буфера.")
            return
        path = Path(path_value)
        if not path.is_file():
            self._error("Файл не найден по сохранённому пути. Выберите «Добавить» в секции №2 "
                        "и укажите его новое расположение. При совпадении контрольной суммы "
                        "проект и псевдонимы сохранятся.")
            return
        if sys.platform != "win32":
            # Нативное выделение есть только на Windows.
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(path.parent)))
            return
        try:
            subprocess.Popen(["explorer.exe", "/select,", str(path)])
        except OSError:
            self._error("Проводник Windows не удалось запустить.")

    def _answer_input(self, answer: dict):
        if self.engine.partial_restoration:
            answer = attach_paste_audit(answer)
        p = self._current()
        if not p or not p.get("analysis"):
            self._error("Сначала обработайте исходный документ в этом проекте.")
            return
        if (not p.get("source") or
                p["source"].get("sha256") != p["analysis"].get("source_sha256")):
            self._error("Исходный документ и локальное хранилище принадлежат разным состояниям проекта.")
            return
        previous = copy.deepcopy(p.get("answer"))
        try:
            effective, _ = effective_analysis(p)
            restoration = self.engine.restore(p["id"], effective, answer["text"], mode="ai_answer")
            def change(s):
                item = next(x for x in s["projects"] if x["id"] == p["id"])
                item["answer"] = answer
                item["restoration"] = restoration
            self.store.mutate(change)
            self._answer_undo = (p["id"], previous, copy.deepcopy(answer),
                                 p["source"]["sha256"])
        except (EngineIssue, StorageError, OSError, ValueError):
            self._error("Проверка или обратная подстановка заблокирована. Изменения ответа не сохранены.")
            self._update_title()
            return False
        self._refresh_all()
        return True

    def _toggle_answer_edit(self, editing):
        if editing:
            record = ((self._current() or {}).get("answer") or {})
            if record.get("format") == ".docx":
                try:
                    markdown = editable_docx_markdown(record)
                except (EngineIssue, RuntimeError, OSError, ValueError, TypeError) as exc:
                    with QSignalBlocker(self.answer_edit_button):
                        self.answer_edit_button.setChecked(False)
                    # Не включаем произвольные сообщения сторонних библиотек:
                    # они могут содержать пути и фрагменты документа.
                    reason = str(exc) if isinstance(exc, EngineIssue) else "Ошибка локального преобразования (" + type(exc).__name__ + ")."
                    self._error(WARNING_MARKER + "Не удалось подтвердить сохранность оформления при подготовке редактирования DOCX.\n" + reason + "\nИсходный ответ не изменён.")
                    return
                with QSignalBlocker(self.answer_editor):
                    self.answer_editor.setPlainText(markdown)
                self._answer_editor_baseline = self.answer_editor.toPlainText()
                # При входе курсор после синтаксиса первого заголовка:
                # дописанный текст не превращает заголовок в обычный абзац.
                match = re.match(r"^#{1,6} ",markdown)
                if match:
                    cursor = self.answer_editor.textCursor()
                    cursor.setPosition(match.end())
                    self.answer_editor.setTextCursor(cursor)
        if not editing and not self._flush_pending_restoration():
            with QSignalBlocker(self.answer_edit_button):
                self.answer_edit_button.setChecked(True)
            return
        self.answer_stack.setCurrentIndex(1 if editing else 0)
        self.answer_edit_button.setText("Показать оформление" if editing else "Редактировать текст")
        tooltip(self.answer_edit_button,self.answer_edit_button.text(),description(4,self.answer_edit_button.text()))
        self._update_title()
        if editing:
            self.answer_editor.setFocus()

    def _expanded_answer(self):
        """Перемещаем существующую панель, а не копируем её редактор.
        Один QTextDocument, один таймер и одна запись в Vault.
        """
        owner = self
        class AnswerDialog(QDialog):
            def done(self,result):
                if owner._flush_pending_restoration():
                    super().done(result)
        popup = AnswerDialog(self)
        popup.setWindowTitle("Ответ нейросети — просмотр / редактирование")
        popup.setWindowFlags(popup.windowFlags() | Qt.WindowType.WindowMaximizeButtonHint)
        popup.resize(1100,780)
        layout = QVBoxLayout(popup)
        splitter = self.answer_splitter
        sizes = splitter.sizes()
        placeholder = QWidget(splitter)
        # placeholder должен быть новым виджетом, не частью splitter.
        placeholder.setParent(None)
        if splitter.replaceWidget(0,placeholder) is not self.answer_content:
            raise EngineIssue("Не удалось открыть область ответа.")
        self.answer_preview_button.hide()
        self.answer_content.set_expanded(True)
        self.answer_rich.setObjectName("answer_preview_rich")
        layout.addWidget(self.answer_content,1)
        self.answer_content.show()
        close = QPushButton("Закрыть")
        close.clicked.connect(popup.accept)
        layout.addWidget(close)
        try:
            popup.exec()
        finally:
            layout.removeWidget(self.answer_content)
            self.answer_content.setParent(None)
            splitter.replaceWidget(0,self.answer_content)
            placeholder.deleteLater()
            self.answer_preview_button.show()
            self.answer_content.set_expanded(False)
            self.answer_rich.setObjectName("answer_rich_view")
            self.answer_content.show()
            splitter.setSizes(sizes)
            popup.deleteLater()

    def preview_answer(self):
        if self.engine.partial_restoration and not self._flush_pending_restoration():
            return
        p = self._current()
        answer = (p or {}).get("answer")
        if not answer or not answer.get("text"):
            self._error("Сначала вставьте или загрузите ответ нейросети.")
            return
        if self.engine.partial_restoration:
            self._expanded_answer()
            return
        popup = QDialog(self)
        popup.setWindowTitle("Ответ нейросети — форматированный просмотр")
        popup.setWindowFlags(popup.windowFlags() | Qt.WindowType.WindowMaximizeButtonHint)
        popup.resize(1100, 780)
        layout = QVBoxLayout(popup)
        view = AnswerRichView(popup)
        view.setObjectName("answer_preview_rich")
        if not view.show_answer(answer):
            notice = QLabel(WARNING_MARKER + "Оформление не поддерживается; показан исходный текст.")
            notice.setWordWrap(True)
            layout.addWidget(notice)
        layout.addWidget(view, 1)
        close = QPushButton("Закрыть")
        close.clicked.connect(popup.accept)
        layout.addWidget(close)
        popup.exec()

    def _schedule_answer_text(self):
        # Вставка через Ctrl+V и обычный ввод в видимое поле.
        self._answer_timer.start(450)
        self._update_title()

    def _commit_answer_editor(self):
        raw = self.answer_editor.toPlainText()
        if not raw.strip():
            p = self._current()
            if p and p.get("answer"):
                self.clear_answer()
            return
        if len(raw) > 350_000:
            self._error("Текст ответа превышает 350 000 символов.")
            return
        previous = ((self._current() or {}).get("answer") or {})
        if raw == previous.get("text") or raw == getattr(self,"_answer_editor_baseline",None):
            return
        record = {"text": raw, "sha256": fingerprint(raw.encode("utf-8")),
                  "format": ".paste", "path": ""}
        if self.engine.partial_restoration:
            if previous.get("clipboard_text_only") is True or getattr(self, "_editor_text_only", False):
                record["clipboard_text_only"] = True
            origin = previous.get("path") or previous.get("edited_from_path")
            if origin:
                record["edited_from_path"] = origin
        self._answer_input(record)

    def add_answer_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Ответ нейросети", "", "Ответ (*.txt *.md *.csv *.docx *.pdf *.xlsx)")
        if path:
            self.load_answer_path(path)

    def load_answer_path(self, path: str):
        try:
            answer = load_document(path, answer=True)
        except EngineIssue as exc:
            self._error(str(exc))
            return
        except Exception:
            self._error("Не удалось открыть файл ответа. Поддерживаются TXT, MD, CSV, DOCX, PDF, XLSX.")
            return
        if self._confirm_hidden_sheets(answer):
            self.request_answer_input(answer)

    def paste_answer(self):
        self._drop_answer(QApplication.clipboard().mimeData())

    def _drop_answer(self, mime):
        if mime.hasUrls():
            urls = [u for u in mime.urls() if u.isLocalFile()]
            if len(urls) != 1:
                self._error("Перетащите ровно один локальный файл.")
                return
            self.load_answer_path(urls[0].toLocalFile())
            return
        diagnostics = []
        raw = self._clipboard_markdown(mime, diagnostics)
        if raw is None:
            return
        if not raw or len(raw) > 350_000:
            self._error("Нужен текст ответа размером до 350 000 символов.")
            return
        record = {"text": raw, "sha256": fingerprint(raw.encode("utf-8")),
                  "format": ".paste", "path": ""}
        if diagnostics:
            record["clipboard_text_only"] = True
        self.request_answer_input(record)

    def request_answer_input(self, answer):
        if self.engine.partial_restoration:
            if self._rebind_identical_file("answer", answer):
                return
            if not self._flush_pending_restoration():
                return
            previous = ((self._current() or {}).get("answer") or {})
            if previous.get("text") and QMessageBox.question(
                self, "Заменить ответ?",
                "Новый ответ заменит предыдущий ответ и итоговый результат проекта. Исходник и локальное хранилище не изменятся.",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            ) != QMessageBox.StandardButton.Yes:
                return
        self._answer_input(answer)

    def request_clear_answer(self):
        if not ((self._current() or {}).get("answer") or self.answer_editor.toPlainText()):
            return
        if QMessageBox.question(
            self, "Очистить ответ?",
            "Удалить ответ и восстановленный результат текущего проекта? Исходный документ и локальное хранилище сохранятся.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            return
        self.clear_answer()

    def clear_answer(self):
        p = self._current()
        if not p:
            return
        previous = copy.deepcopy(p.get("answer"))
        def change(s):
            item = next(x for x in s["projects"] if x["id"] == p["id"])
            item["answer"] = None
            item["restoration"] = None
        try:
            self.store.mutate(change)
        except (StorageError, OSError):
            self._error("Не удалось очистить ответ. Данные не изменены.")
            return
        self._answer_undo = (p["id"], previous, None, (p.get("source") or {}).get("sha256"))
        self._refresh_all()

    def undo_answer(self):
        if self.engine.partial_restoration and not self._flush_pending_restoration():
            return
        p = self._current()
        if not p or not self._answer_undo or p["id"] != self._answer_undo[0]:
            return
        _, old_answer, after, source_sha = self._answer_undo
        if p.get("answer") != after or (p.get("source") or {}).get("sha256") != source_sha:
            self._error("Ответ или исходник изменился после операции. Отмена заблокирована.")
            return
        try:
            report = None
            if old_answer is not None:
                effective, _ = effective_analysis(p)
                report = self.engine.restore(p["id"], effective, old_answer["text"], mode="ai_answer")
            def change(s):
                item = next(x for x in s["projects"] if x["id"] == p["id"])
                item["answer"] = copy.deepcopy(old_answer)
                item["restoration"] = report
            self.store.mutate(change)
        except (EngineIssue, StorageError, OSError, ValueError):
            self._error("Не удалось подтвердить или сохранить отмену ответа.")
            return
        self._answer_undo = None
        self._refresh_all()

    def open_answer(self):
        p = self._current()
        answer = (p or {}).get("answer") or {}
        self._open_path(answer.get("path") or answer.get("edited_from_path") or "")

    def _open_path(self, path):
        if not path:
            self._error("Файл не выбран: текст поступил из буфера обмена.")
            return
        if not Path(path).is_file():
            self._error("Исходный файл больше недоступен.")
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(path))

    @staticmethod
    def _name_messages(analysis, tags=None):
        raw = analysis.get("vault")
        if not raw:
            return []
        try:
            return person_messages(Vault.from_dict(copy.deepcopy(raw)), tags)
        except Exception:
            return [WARNING_MARKER + "Не удалось проверить формы ФИО."]

    def review_person_names(self):
        if not self._flush_pending_restoration():
            return
        before = copy.deepcopy(self._current())
        try:
            proposals = review_project(before, self.engine)
        except Exception:
            self._error("Не удалось подтвердить связь исходника, ответа и локального хранилища. ФИО не изменены.")
            return
        approved = []
        unresolved = []
        for item in proposals:
            if item["status"] != "correction":
                unresolved.append(WARNING_MARKER + item["tag"] + ": " +
                                  REASONS.get(item["status"], "Проверьте форму ФИО вручную."))
                continue
            # Имена показываются только локально. PlainText не интерпретирует
            # содержимое поля как HTML; кнопка по умолчанию — отказ.
            dialog = QMessageBox(self)
            dialog.setWindowTitle("Подтверждение формы ФИО")
            dialog.setIcon(QMessageBox.Icon.Question)
            dialog.setTextFormat(Qt.TextFormat.PlainText)
            dialog.setText(item["tag"] + "\nСейчас: " + item["current"] +
                           "\nПредлагается: " + item["proposed"] +
                           "\n\nИсправить только форму имени для нового ответа? " +
                           "Псевдоним и исходные написания не изменятся. " +
                           "Перед записью будет создан зашифрованный архив.")
            dialog.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
            dialog.setDefaultButton(QMessageBox.StandardButton.No)
            dialog.button(QMessageBox.StandardButton.Yes).setText("Исправить")
            dialog.button(QMessageBox.StandardButton.No).setText("Оставить")
            if dialog.exec() == QMessageBox.StandardButton.Yes:
                approved.append(item)
        if not approved:
            QMessageBox.information(self, "Проверка ФИО",
                ("Изменения не внесены.\n" + "\n".join(unresolved))
                if proposals else "Подтверждённых исправлений и замечаний не найдено. Это не гарантия грамматики.")
            return
        try:
            backup = apply_project_corrections(self.store, self.engine, before, approved)
            # Старые RAM-снимки не должны незаметно отменить новую форму.
            self._project_undo = self._source_undo = self._answer_undo = self._review_undo = None
            self._refresh_all()
            QMessageBox.information(self, "ФИО исправлены",
                "Исправлено: " + str(len(approved)) +
                ". Псевдонимы сохранены; прежний ответ восстановлен повторно.\n" +
                "Зашифрованный архив: " + str(backup) +
                "\nДля отката используйте «Настройки → Восстановить зашифрованную копию»." +
                ("\n" + "\n".join(unresolved) if unresolved else ""))
        except (EngineIssue, StorageError) as exc:
            self._error(str(exc))
        except Exception:
            self._error("Исправление не выполнено. Проверьте зашифрованную резервную копию.")

    def check_original_roundtrip(self):
        p = self._current()
        if not p or not p.get("analysis") or not p.get("source"):
            self._error("Сначала добавьте исходный документ.")
            return
        try:
            original, _ = effective_analysis(p)
            original["source_text"] = p["source"]["text"]
            check = self.engine.restore(p["id"], original, "", mode="original")
            if check["issues"]:
                self._error("Точный возврат исходного текста не подтверждён. " + " ".join(check["issues"]))
            else:
                QMessageBox.information(
                    self, "Локальная проверка исходного",
                    "Обратная подстановка в исходный текст совпала с исходником. "
                    "Это лишь текстовая проверка. Полная безопасность экспорта "
                    "и форматирование документов не подтверждены.",
                )
        except Exception:
            self._error("Не удалось проверить обратную подстановку.")

    def _save_review_choice(self, issue: dict, action: str) -> None:
        """Атомарно сохранить решение, пересобрать Vault и обновить ответ."""
        p = self._current()
        if not p:
            raise EngineIssue("Проект не выбран.")
        if self.engine.partial_restoration and not self._flush_pending_restoration():
            raise EngineIssue("Сначала сохраните текущий ответ.")
        p = self._current()
        if (self.engine.partial_restoration and action == "mask"
                and not (p["analysis"]["vault"]["meta"].get("tag_scope_v1"))):
            raise EngineIssue("Старый проект без проектной привязки доступен для восстановления. "
                              "Для нового ручного обезличивания создайте новый проект из оригинала.")
        updated = set_decision(p, issue, action)
        if updated.get("answer"):
            effective, _ = effective_analysis(updated)
            updated["restoration"] = self.engine.restore(
                updated["id"], effective, updated["answer"]["text"], mode="ai_answer"
            )
        def change(state):
            index = next(i for i, x in enumerate(state["projects"]) if x["id"] == p["id"])
            state["projects"][index] = updated
        self.store.mutate(change)
        self._review_undo = (p["id"], copy.deepcopy(p), copy.deepcopy(updated))
        self._refresh_all()

    @staticmethod
    def _review_fields(project):
        return (project.get("source"), project.get("analysis"),
                project.get("review_decisions", []), project.get("entity_merges", {}),
                project.get("manual_token_registry"), project.get(RECEIPTS))

    def _matching_review_undo(self, p):
        return bool(p and self._review_undo and self._review_undo[0] == p["id"]
                    and self._review_fields(p) == self._review_fields(self._review_undo[2]))

    def _can_undo_review(self, p):
        if not p or not p.get("analysis"):
            return False
        try:
            return self._matching_review_undo(p) or bool(decisions_of(p))
        except EngineIssue:
            return False

    def undo_review_choice(self):
        if self.engine.partial_restoration and not self._flush_pending_restoration():
            return False
        p = self._current()
        if not self._can_undo_review(p):
            return False
        try:
            before, _ = effective_analysis(p)
            updated = pin_manual_tokens(p)
            if self._matching_review_undo(p):
                prior = self._review_undo[1]
                updated["review_decisions"] = copy.deepcopy(prior.get("review_decisions", []))
                updated["entity_merges"] = copy.deepcopy(prior.get("entity_merges", {}))
            else:
                # После перезапуска отменяем последнее действующее решение
                # по порядку сохранения, не откатывая другие поля проекта.
                updated["review_decisions"] = copy.deepcopy(decisions_of(p)[:-1])
            after, _ = effective_analysis(updated)
            # У оставшихся псевдонимов не может измениться соответствие.
            old = {e["key"]: e for e in before["entities"] if e.get("manual")}
            new = {e["key"]: e for e in after["entities"] if e.get("manual")}
            for key, entity in new.items():
                if key not in old or old[key]["value"] != entity["value"] or old[key]["token"] != entity["token"]:
                    raise EngineIssue("Отмена изменит соответствия других ручных псевдонимов. Действие заблокировано.")
            answer = updated.get("answer")
            if answer:
                if any(key in answer["text"] for key in old.keys() - new.keys()):
                    raise EngineIssue("Ответ использует отменяемый псевдоним. Сначала сохраните нужный результат и очистите ответ.")
                updated["restoration"] = self.engine.restore(
                    updated["id"], after, answer["text"], mode="ai_answer")
            else:
                updated["restoration"] = None
            def change(state):
                index = next(i for i, x in enumerate(state["projects"]) if x["id"] == p["id"])
                state["projects"][index] = updated
            self.store.mutate(change)
            self._review_undo = None
            self._refresh_all()
            return True
        except (EngineIssue, StorageError, ValueError) as exc:
            self._error(str(exc))
        except Exception:
            self._error("Не удалось отменить ручное решение. Данные не изменены.")
        return False

    def _show_local_preview(self, title, text, *, masked=False):
        popup = QDialog(self)
        popup.setWindowTitle(title + " | Локальный тестовый просмотр")
        popup.resize(940, 660)
        layout = QVBoxLayout(popup)
        warning_text = (
            "ЛОКАЛЬНЫЙ ТЕСТОВЫЙ ПРОСМОТР. Полнота обезличивания не подтверждена. "
            "Ручные решения меняют только локальный результат и зашифрованное локальное хранилище. "
            "Результат с ручными решениями можно выдать только как "
            "НЕПРОВЕРЕННЫЙ черновик, не для внешних нейросетей."
        )
        messages = []
        if self.engine.partial_restoration:
            record = (self._current() or {}).get("source" if masked else "answer")
            messages = audit_messages(record)
        audit_summary = (
            "Базовая проверка контейнера/разметки: " +
            (str(len(messages)) + " предупреждений.\n" + "\n".join(messages)
             if messages else "категорий риска не обнаружено; это НЕ гарантия безопасности.")
        )
        if masked:
            status = StatusLine("Предпросмотр", popup)
            status.setObjectName("preview_status")
            status.detail.setObjectName("preview_status_details")
            status.label.setObjectName("document_audit_summary")
            status.set_zoom_font(self.font())
            short = "Локальный непроверенный просмотр. Не для внешних нейросетей."
            if self.engine.partial_restoration:
                short += f" Предупреждений контейнера: {len(messages)}."
            status.setText(short + "\n\n" + warning_text +
                           ("\n\n" + audit_summary if self.engine.partial_restoration else ""))
            layout.addWidget(status)
        else:
            p = self._current()
            report = (p or {}).get("restoration") or {}
            summary = restoration_summary(report) + " Полная безопасность и структура документа: НЕ ПРОВЕРЕНЫ."
            details = [warning_text, audit_summary, summary]
            if self.engine.partial_restoration:
                details.append("Показан сохранённый результат. Перед копированием или сохранением "
                               "программа повторно проверит сохранённые соответствия, файл ответа и подстановку. "
                               "Исходный файл на диске не требуется.")
                try:
                    effective, _ = effective_analysis(p)
                    quality = self._name_messages(effective, set(report.get("used_tokens", [])))
                except Exception:
                    quality = [WARNING_MARKER + "Не удалось проверить формы ФИО."]
                details.append("Форма ФИО: " +
                    ("ТРЕБУЕТ ПРОВЕРКИ.\n" + "\n".join(quality) if quality else "нет выявленных замечаний."))
            status = StatusLine("Восстановленный результат", popup)
            status.setObjectName("restored_preview_status")
            status.detail.setObjectName("restored_preview_status_details")
            status.set_zoom_font(self.font())
            status.setText(summary + "\n\n" + "\n\n".join(details))
            layout.addWidget(status)
        area = ReviewEditor()
        area.setObjectName("masked_preview_text" if masked else "restored_preview_text")
        area.setPlainText(text)
        area.setReadOnly(True)
        area.setTextInteractionFlags(Qt.TextInteractionFlag.NoTextInteraction)
        area.setContextMenuPolicy(Qt.ContextMenuPolicy.NoContextMenu)
        rich_result = None
        if not masked and self.engine.partial_restoration:
            record = (self._current() or {}).get("answer") or {}
            if record.get("format") in {".docx", ".paste", ".md", ".pdf"}:
                try:
                    html = restored_html(self._current(), self.engine)
                    rich_result = AnswerRichView(popup)
                    rich_result.setObjectName("restored_preview_rich")
                    rich_result.setHtml(html)
                    rich_result.setContextMenuPolicy(Qt.ContextMenuPolicy.NoContextMenu)
                except Exception:
                    notice = QLabel(WARNING_MARKER + "Форматированный просмотр недоступен; показан проверенный текст.")
                    notice.setWordWrap(True)
                    layout.addWidget(notice)
        if rich_result is not None:
            area.setParent(popup)
            area.hide()
            layout.addWidget(rich_result, 1)
        elif not masked:
            layout.addWidget(area, 1)

        issue_list = None
        decision_label = None
        mask_button = None
        ignore_button = None
        issue_state = {"issues": [], "mapping_ok": True}

        if masked:
            splitter = QSplitter(Qt.Orientation.Vertical, popup)
            splitter.setObjectName("review_splitter")
            splitter.setChildrenCollapsible(False)
            splitter.setHandleWidth(7)
            # Цвет системной палитры главного окна, видимая полоса и границы.
            splitter.setStyleSheet("QSplitter::handle:vertical {background: palette(midlight); "
                                   "border-top: 1px solid palette(mid); border-bottom: 1px solid palette(mid);}"
                                   "QSplitter::handle:vertical:hover {background: palette(mid);}")
            preview_heading = QLabel("Текст после обезличивания (весь документ, без оформления страниц PDF)")
            preview_heading.setObjectName("review_preview_heading")
            preview_heading.setWordWrap(True)
            layout.addWidget(preview_heading)
            area.setMinimumHeight(60)
            splitter.addWidget(area)
            issue_panel = QWidget(splitter)
            issue_layout = QVBoxLayout(issue_panel)
            issue_layout.setContentsMargins(0,0,0,0)
            issue_layout.setSpacing(3)
            explanation = QLabel("Выберите предупреждение ниже. Голубой — другие подозрения, "
                                 "оранжевый — выбранное подозрение или подсказка, серый — ваш выбор текста.")
            explanation.setObjectName("review_instructions")
            issue_heading = QLabel("Что ещё нужно проверить")
            issue_heading.setObjectName("review_issue_count")
            issue_layout.addWidget(issue_heading)
            explanation.setWordWrap(True)
            issue_layout.addWidget(explanation)
            issue_list = QListWidget()
            issue_list.setObjectName("review_issues")
            issue_list.setStyleSheet(
                "QListWidget::item:selected { background: #FFA747; color: #382008; }"
            )
            issue_list.setMinimumHeight(55)
            issue_list.setWordWrap(True)
            issue_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
            issue_layout.addWidget(issue_list,1)
            splitter.addWidget(issue_panel)
            splitter.setStretchFactor(0, 2)
            splitter.setStretchFactor(1, 1)
            splitter.setSizes([330,180])
            layout.addWidget(splitter,1)
            decision_label = QLabel()
            decision_label.setObjectName("manual_proposed_token")
            decision_label.setWordWrap(True)
            decision_label.setTextFormat(Qt.TextFormat.PlainText)
            layout.addWidget(decision_label)
            actions = DialogButtons(popup)
            mask_button = QPushButton("Обезличить")
            mask_button.setObjectName("manual_mask")
            mask_button.setToolTip("Скрыть найденное значение и все его подтверждённые совпадения.")
            ignore_button = QPushButton("Игнорировать")
            ignore_button.setObjectName("manual_ignore")
            ignore_button.setToolTip("Только если вы проверили значение и точно знаете, что его не нужно скрывать.")
            undo = QPushButton("Отменить решение")
            undo.setObjectName("manual_undo")
            manual_selection = QPushButton("Обезличить выделенное")
            manual_selection.setObjectName("manual_selection")
            manual_selection.setToolTip("Выделите только открытые данные в тексте выше. Существующие псевдонимы не выделяйте.")
            area.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse |
                                         Qt.TextInteractionFlag.TextSelectableByKeyboard)
            actions.addWidget(mask_button)
            actions.addWidget(manual_selection)
            actions.addWidget(ignore_button)
            actions.addWidget(undo)
            geometry_button = QPushButton("Проверить страницу")
            geometry_button.setObjectName("geometry_review_page")
            def set_geometry_action(active):
                # Оранжевый — следующий доступный шаг для выбранной страницы,
                # не статус безопасности. Не выделяем заблокированную кнопку.
                geometry_button.setEnabled(active)
                geometry_button.setStyleSheet(
                    "QPushButton { background-color: #FFA747; color: #382008; "
                    "border: 1px solid #AD5B00; border-radius: 2px; font-weight: bold; } "
                    "QPushButton:hover { background-color: #FFBB70; } "
                    "QPushButton:pressed { background-color: #E88C2B; } "
                    "QPushButton:focus { border: 2px solid #382008; }"
                    if active else ""
                )
            set_geometry_action(False)
            geometry_button.setToolTip("Открыть оригинал и обезличенный текст одной страницы PDF для сравнения.")
            actions.addWidget(geometry_button)
            history = QPushButton("Принятые решения (0)")
            history.setObjectName("manual_history")
            tooltip(history, "Принятые решения", "Показать действующие решения текущего проекта; только локальный просмотр")
            def show_history():
                try:
                    project = self._current()
                    if project:
                        show_text_dialog(popup, "Принятые решения", review_history_text(project),
                                         object_name="manual_history_text")
                except EngineIssue as exc:
                    self._error(str(exc))
            history.clicked.connect(show_history)
            actions.addWidget(history)
            reset_geometry = QPushButton("Сбросить проверку страниц")
            reset_geometry.setObjectName("geometry_reset_reviews")
            actions.addWidget(reset_geometry)
            layout.addLayout(actions)

            def display_issues():
                """Позиции берём из отображаемого Qt текста, а не из исходных байтов."""
                p = self._current()
                if not p:
                    return
                effective, stored_issues = effective_analysis(p)
                area.setPlainText(effective["masked"])
                shown = area.toPlainText()
                # НЕ запускаем второй детектор по нормализованному Qt тексту.
                # Он может вернуть другой value/kind (особенно когда рядом
                # телефон и переносы), после чего set_decision ошибочно
                # сообщает «фрагмент изменился». Берём именно исходные
                # findings и переводим ТОЛЬКО их позиции в координаты Qt.
                if self.engine.partial_restoration:
                    stored_issues = [x for x in stored_issues if review_pending(x)]
                mapped_issues = project_review_spans(
                    effective["masked"], shown, stored_issues
                )
                issues = [issue for issue, _, _ in mapped_issues]
                issue_state["issues"] = issues
                issue_state["masked"] = effective["masked"]
                issue_state["project_id"] = p["id"]
                issue_state["review_fields"] = copy.deepcopy(self._review_fields(p))
                issue_heading.setText(f"Что ещё нужно проверить: {len(issues)}")
                with QSignalBlocker(issue_list):
                    issue_list.clear()
                    for finding, qt_start, qt_end in mapped_issues:
                        ignored = " [Игнорировано, требует внимания]" if finding["ignored"] else ""
                        unit = finding.get("unit_index")
                        location = ""
                        if isinstance(unit,int) and (not finding["length"] or p["source"].get("format") == ".pdf"):
                            name = "стр." if p["source"].get("format") == ".pdf" else "фрагмент"
                            location = f" [{name} {unit+1}]"
                        titles = {
                            "paranoid:address-geometry":"Нужно проверить адреса",
                            "paranoid:address-ambiguous":"Проверьте, остались ли открытые части адреса",
                            "paranoid:address-field":"Возможный остаток адреса",
                            "paranoid:address-tail":"Возможное продолжение адреса",
                            "paranoid:docx-email-boundary":"Проверьте электронную почту",
                            "paranoid:person-boundary":"Проверьте границы ФИО",
                            "paranoid:long-digit-run":"Возможный номер документа или реквизит",
                            "paranoid:phone-like":"Возможный телефон",
                            "paranoid:email-like":"Возможная электронная почта",
                            "card-like:unchecked":"Возможный номер карты",
                            "ORG_AMBIGUOUS":"Проверьте название организации",
                            "ADDRESS":"Возможный адрес", "ORG":"Возможная организация",
                            "PERSON":"Возможное ФИО", "PHONE":"Возможный телефон",
                            "EMAIL":"Электронная почта", "URL":"Ссылка",
                            "IP":"IP-адрес", "CARD":"Номер карты",
                            "INN":"ИНН", "KPP":"КПП", "OGRN":"ОГРН",
                            "IIN":"ИИН / ЖСН (Казахстан)", "BIN":"БИН / БСН (Казахстан)",
                            "KZ_ID_UNRESOLVED":"Проверьте ИИН / БИН (Казахстан)",
                            "KZ_ORG_UNRESOLVED":"Проверьте организацию (Казахстан)",
                            "OGRNIP":"ОГРНИП", "SNILS":"СНИЛС", "ACCOUNT":"Номер счёта",
                            "PASSPORT":"Паспортные данные", "LICENSE":"Номер лицензии",
                            "DOCNUM":"Номер документа",
                        }
                        title = titles.get(finding["kind"],"Возможные идентифицирующие данные")
                        value = finding["value"].replace("\n"," ↵ ").replace("\r"," ")
                        if len(value)>96:
                            value = value[:96] + "…"
                        if finding.get("geometry_group"):
                            suffix = " — сравните оригинал и результат" if finding.get("navigation") else " — точное место неизвестно"
                        else:
                            suffix = (": " + value) if value else " — проверьте вручную"
                        item = QListWidgetItem(title + location + suffix + ignored)
                        item.setToolTip(finding["reason"])
                        item.setData(Qt.ItemDataRole.UserRole, qt_start)
                        item.setData(Qt.ItemDataRole.UserRole + 1, qt_end)
                        item.setData(Qt.ItemDataRole.UserRole + 2, finding)
                        item.setData(Qt.ItemDataRole.UserRole + 3,
                                     project_review_navigation(effective["masked"], shown, finding))
                        item.setData(Qt.ItemDataRole.UserRole + 4,
                                     project_review_anchor(effective["masked"], shown, finding))
                        issue_list.addItem(item)
                    if issues:
                        issue_list.setCurrentRow(0)
                activate_issue()

            def activate_issue():
                """Активный оранжевый, оставшиеся подозрения голубые."""
                issue_state["highlight_choice"] = None
                index = issue_list.currentRow()
                issues = issue_state["issues"]
                if index < 0 or index >= len(issues):
                    preview_heading.setText("Текст после обезличивания (весь документ)")
                    decision_label.setText(
                        "Все замечания в этом списке обработаны. "
                        "Сохранённые решения можно посмотреть или отменить."
                    )
                    mask_button.setEnabled(False)
                    ignore_button.setEnabled(False)
                    set_geometry_action(False)
                    area.setExtraSelections([])
                    return
                selected = issue_list.currentItem()
                finding = issues[index]
                set_geometry_action(bool(finding.get("geometry_group")))
                if finding.get("geometry_group"):
                    page_number = finding["unit_index"] + 1
                    preview_heading.setText(
                        f"Текст после обезличивания: переход к стр. {page_number}. "
                        + ("Оранжевая подсказка указывает возможный фрагмент."
                           if finding.get("navigation") else
                           "Точное место неизвестно, поэтому текст не выделен."))
                else:
                    preview_heading.setText("Текст после обезличивания (весь документ)")
                kz_sensitive = finding["kind"] in {"IIN", "BIN", "KZ_ID_UNRESOLVED", "KZ_ORG_UNRESOLVED"}
                legacy = legacy_token_guard(self._current())
                blocked = mask_block_reason(issue_state["masked"], finding, legacy=legacy)
                if not blocked:
                    candidates = _candidate_spans(issue_state["masked"], finding["kind"],
                                                  finding["value"], issues=issues, legacy=legacy)
                    literal = _candidate_spans(issue_state["masked"], finding["kind"],
                                               finding["value"], replay=True, legacy=legacy)
                    if not candidates or candidates != literal or any(
                        not other.get("replaceable") for other in issues
                        if other["kind"] == finding["kind"] and other["value"] == finding["value"]
                    ):
                        blocked = "Не подтверждены точные границы всех совпадений. Выделите только нужный фрагмент."
                if blocked:
                    # Оранжевый буквальный фрагмент можно принять как ручной
                    # выбор. Ориентир страницы или неоднозначная подсветка
                    # не становится разрешением на замену.
                    p = self._current()
                    if p["analysis"]["vault"]["meta"].get("tag_scope_v1"):
                        proposed_manual = highlighted_manual_choice(
                            issue_state["masked"], finding, p["source"]["format"], legacy=legacy)
                        if proposed_manual is not None:
                            choice, (a, b), count = proposed_manual
                            mapped = project_review_spans(
                                issue_state["masked"], area.toPlainText(),
                                [{"position": a, "length": b-a, "value": choice["value"]}])
                            _, first, last = mapped[0]
                            exact = (selected.data(Qt.ItemDataRole.UserRole),
                                     selected.data(Qt.ItemDataRole.UserRole + 1))
                            navigation = selected.data(Qt.ItemDataRole.UserRole + 3) or []
                            if (exact == (first, last) or
                                    (exact == (None, None) and list(map(tuple, navigation)) == [(first, last)])):
                                if raw_selection(issue_state["masked"], area.toPlainText(), first, last) == choice["value"]:
                                    issue_state["highlight_choice"] = proposed_manual
                if issue_state["highlight_choice"] is not None:
                    decision_label.setText(
                        f"Найдено: {finding['value']}\n" + finding["reason"] + "\n"
                        "Если согласны с оранжевым выделением, нажмите «Обезличить». "
                        "Это ручное подтверждение фрагмента, а не автоматическая проверка его границ. "
                        "Если нужно скорректировать границы, выделите нужный текст и нажмите "
                        "«Обезличить выделенное». Не захватывайте псевдонимы.")
                elif blocked:
                    note = ""
                    if not finding["length"]:
                        mode = finding.get("navigation_kind")
                        note = {
                            "literal": "Ориентир: подтверждённый текстовый фрагмент подозрения. Полные границы не подтверждены.",
                            "diagnostic": "Ориентир движка, не диапазон для автоматической замены.",
                            "anchor": "Ориентир: строка около позиции предупреждения.",
                            "hints": "Ориентиры: возможные адресные строки на этом фрагменте. Границы не подтверждены.",
                            "unit": "Известна только страница. Точное место неизвестно, поэтому подсветки нет.",
                        }.get(mode, "Точное место предупреждения не локализовано.")
                        note = "\n" + note + (" Подсветка не является выделением для замены."
                                               if finding.get("navigation") else "")
                    if finding.get("geometry_group"):
                        decision_label.setText(
                            f"Страница {finding['unit_index']+1}: программа не смогла автоматически проверить все адреса. "
                            "Нажмите «Проверить страницу» — откроются оригинал слева и обезличенный текст справа. "
                            "Сравните их; если адрес остался, скройте его. Если всё скрыто, подтвердите проверку, когда это разрешено."
                            + ("\n" + finding["reason"] if finding.get("geometry_state") not in {"requires_review","requires_boundary_review"} else ""))
                    elif finding["kind"] == "paranoid:address-ambiguous":
                        decision_label.setText(
                            "Только проверка: программа не уверена, где начинается и заканчивается адрес. "
                            "Оранжевая строка — подсказка. Сравните её с оригиналом.\n"
                            "Если остались открытые части адреса, выделите только их и нажмите «Обезличить выделенное». "
                            "Не выделяйте псевдонимы.\n"
                            + ("Если всё уже скрыто или открытые сведения не требуют защиты, нажмите «Игнорировать». "
                               "Решение сохранится в проекте." if can_review_address(finding)
                               else "Если всё уже скрыто, ничего дополнительно заменять не нужно. "
                                    "Для этого замечания пока нельзя сохранить ручное подтверждение.")
                            + " При сомнениях оставьте замечание для дальнейшей проверки."
                        )
                    else:
                        value = ("Найдено: " + finding["value"] + "\n") if finding["value"] else ""
                        can_ignore = (not kz_sensitive and bool(finding["value"])
                                      and finding["length"] > 0 and not finding.get("structural"))
                        choice = (" Если вы уверены, что эти данные не нужно скрывать, нажмите «Игнорировать»." if can_ignore else "")
                        decision_label.setText(value + finding["reason"] + "\n" + blocked + choice + note)
                else:
                    proposed = suggestion_for(self._current(), finding)
                    decision_label.setText(
                        f"Найдено: {finding['value']}  →  Предлагаемая замена: {proposed}. "
                        "Если согласны с оранжевым выделением, нажмите «Обезличить» (все подтверждённые совпадения). "
                        "Для корректировки границ выделите нужный текст и нажмите «Обезличить выделенное». "
                        + ("ИИН/БИН нельзя игнорировать." if kz_sensitive else
                           "Если точно не нужно скрывать — «Игнорировать». При сомнении оставьте предупреждение.")
                    )
                mask_button.setEnabled(not blocked or issue_state["highlight_choice"] is not None)
                ignore_button.setEnabled(not kz_sensitive and (can_review_address(finding) or
                    (bool(finding["value"]) and finding["length"] > 0 and not finding.get("structural"))))
                extra = []
                for number, other in enumerate(issues):
                    entry = issue_list.item(number)
                    if entry.data(Qt.ItemDataRole.UserRole) is None:
                        # Non-selected literal hints are blue; uncertain
                        # page/line hints are shown only on selection.
                        if number != index and other.get("navigation_kind") == "literal":
                            for start,end in entry.data(Qt.ItemDataRole.UserRole + 3) or []:
                                cue = QTextEdit.ExtraSelection()
                                cue.cursor = QTextCursor(area.document())
                                cue.cursor.setPosition(start)
                                cue.cursor.setPosition(end, QTextCursor.MoveMode.KeepAnchor)
                                cue.format.setBackground(QColor("#B9DEFF"))
                                cue.format.setForeground(QColor("#15293C"))
                                extra.append(cue)
                        continue
                    cursor = QTextCursor(area.document())
                    cursor.setPosition(entry.data(Qt.ItemDataRole.UserRole))
                    cursor.setPosition(
                        entry.data(Qt.ItemDataRole.UserRole + 1),
                        QTextCursor.MoveMode.KeepAnchor,
                    )
                    mark = QTextEdit.ExtraSelection()
                    mark.cursor = cursor
                    mark.format.setBackground(
                        QColor("#FFA747") if number == index else QColor("#B9DEFF")
                    )
                    mark.format.setForeground(QColor("#382008" if number == index else "#15293C"))
                    extra.append(mark)
                navigation = selected.data(Qt.ItemDataRole.UserRole + 3) or []
                # Отдельная визуальная разметка: никогда не создаёт
                # пользовательского выделения для кнопки ручной замены.
                for start, end in navigation:
                    hint_cursor = QTextCursor(area.document())
                    hint_cursor.setPosition(start)
                    hint_cursor.setPosition(end, QTextCursor.MoveMode.KeepAnchor)
                    hint = QTextEdit.ExtraSelection()
                    hint.cursor = hint_cursor
                    hint.format.setBackground(QColor("#FFA747"))
                    hint.format.setForeground(QColor("#382008"))
                    extra.append(hint)
                area.setExtraSelections(extra)
                if selected.data(Qt.ItemDataRole.UserRole) is None:
                    cursor = area.textCursor()
                    cursor.clearSelection()
                    anchor = selected.data(Qt.ItemDataRole.UserRole + 4)
                    if navigation:
                        cursor.setPosition(navigation[0][0])
                    elif anchor is not None:
                        cursor.setPosition(anchor)
                    area.setTextCursor(cursor)
                    if navigation or anchor is not None:
                        area.ensureCursorVisible()
                    return
                cursor = QTextCursor(area.document())
                cursor.setPosition(selected.data(Qt.ItemDataRole.UserRole))
                if not blocked:
                    cursor.setPosition(
                        selected.data(Qt.ItemDataRole.UserRole + 1),
                        QTextCursor.MoveMode.KeepAnchor,
                    )
                area.set_issue_cursor(cursor)
                area.ensureCursorVisible()

            def safe_display_issues():
                """Открывать просмотр даже при сбое отображения подозрений.

                При ошибке координат все ручные операции отключены, потому
                что мы не можем гарантировать замену именно нужного места.
                Не включаем фрагменты документа в сообщения и логи.
                """
                try:
                    active_project = self._current() or {}
                    reset_geometry.setVisible(bool(active_project.get(RECEIPTS)))
                    count = len(decisions_of(active_project))
                    history.setText(f"Принятые решения ({count})")
                    history.setEnabled(True)
                    undo.setEnabled(self._can_undo_review(self._current()))
                    display_issues()
                    issue_state["mapping_ok"] = True
                    manual_selection.setEnabled(True)
                    reset_geometry.setEnabled(True)
                except Exception:
                    history.setText("Принятые решения")
                    history.setEnabled(True)
                    undo.setEnabled(False)
                    issue_state["mapping_ok"] = False
                    issue_state["issues"] = []
                    with QSignalBlocker(issue_list):
                        issue_list.clear()
                    area.setExtraSelections([])
                    mask_button.setEnabled(False)
                    ignore_button.setEnabled(False)
                    manual_selection.setEnabled(False)
                    set_geometry_action(False)
                    reset_geometry.setEnabled(False)
                    issue_heading.setText("Предупреждения: не удалось открыть список")
                    preview_heading.setText("Текст после обезличивания (только чтение)")
                    explanation.setText(
                        "Не удалось достоверно сопоставить подозрительные "
                        "фрагменты с текстом предпросмотра. Текст открыт "
                        "ТОЛЬКО ДЛЯ ЧТЕНИЯ. Ручная обработка и экспорт "
                        "из этого окна заблокированы. Исходный файл и локальное хранилище "
                        "не изменены. Код диагностики: PREVIEW-MAP."
                    )
                    decision_label.setText(
                        "Ручная обработка недоступна: проверьте формат "
                        "документа или повторите его анализ."
                    )

            def decide(action):
                index = issue_list.currentRow()
                if index < 0 or index >= len(issue_state["issues"]):
                    return
                finding = issue_state["issues"][index]
                if not issue_state["mapping_ok"]:
                    return
                if action == "mask":
                    if not mask_button.isEnabled():
                        return
                    if issue_state.get("highlight_choice") is not None:
                        shown = area.toPlainText()
                        try:
                            def recheck_highlight():
                                p = self._current()
                                if (not p or p["id"] != issue_state["project_id"]
                                        or self._review_fields(p) != issue_state["review_fields"]):
                                    raise EngineIssue("Проект изменился. Откройте просмотр снова.")
                                effective, current_issues = effective_analysis(p)
                                if (effective["masked"] != issue_state["masked"]
                                        or finding not in current_issues
                                        or not review_pending(finding)):
                                    raise EngineIssue("Подозрение изменилось. Выберите его снова.")
                                choice = highlighted_manual_choice(
                                    effective["masked"], finding, p["source"]["format"],
                                    legacy=legacy_token_guard(p))
                                if (choice != issue_state["highlight_choice"] or
                                        issue_list.currentRow() != index or area.toPlainText() != shown):
                                    raise EngineIssue("Границы подозрения изменились.")
                                proposed, (a, b), _ = choice
                                mapped = project_review_spans(effective["masked"], area.toPlainText(),
                                    [{"position": a, "length": b-a, "value": proposed["value"]}])
                                _, first, last = mapped[0]
                                if raw_selection(effective["masked"], area.toPlainText(), first, last) != proposed["value"]:
                                    raise EngineIssue("Не подтверждён текст оранжевого фрагмента.")
                                return choice
                            choice, span, count = recheck_highlight()
                            if count > 1 and QMessageBox.question(
                                    popup, "Ручной объект",
                                    f"Заменить все точные совпадения оранжевого фрагмента ({count}) "
                                    "отдельным псевдонимом CUSTOM? Проверьте, что это нужные данные.",
                                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                    QMessageBox.StandardButton.No,
                            ) != QMessageBox.StandardButton.Yes:
                                return
                            recheck_highlight()
                            # Тот же проверенный путь, что у «Обезличить выделенное»:
                            # исходный файл, геометрия, границы слов и Vault.
                            self._save_review_choice(choice, "mask")
                            safe_display_issues()
                        except (EngineIssue, StorageError, ValueError) as exc:
                            self._error(str(exc))
                        except Exception:
                            self._error("Не удалось сохранить ручное решение. Изменения заблокированы.")
                        return
                if action == "ignore" and can_review_address(finding):
                    if QMessageBox.question(
                        popup, "Проверка адреса",
                        "Вы сравнили эту строку с оригиналом и убедились, что все сведения, "
                        "которые нужно скрыть, уже обезличены?\n\n"
                        "Замечание будет отмечено как проверенное. Текст и псевдонимы не изменятся.",
                        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                        QMessageBox.StandardButton.No,
                    ) != QMessageBox.StandardButton.Yes:
                        return
                try:
                    self._save_review_choice(finding, action)
                    safe_display_issues()
                except (EngineIssue, StorageError, ValueError) as exc:
                    self._error(str(exc))
                except Exception:
                    self._error("Не удалось сохранить ручное решение. Изменения заблокированы.")

            def mask_selection():
                if not issue_state["mapping_ok"]:
                    return
                try:
                    effective, _ = effective_analysis(self._current())
                    cursor = area.textCursor()
                    value = raw_selection(effective["masked"], area.toPlainText(),
                                          cursor.selectionStart(), cursor.selectionEnd())
                    if not value.strip() or len(value)>300:
                        raise EngineIssue("Выделите от 1 до 300 символов.")
                    multiline=any(c in value for c in "\r\n\u2028\u2029")
                    if multiline and self._current()["source"].get("format")!=".pdf":
                        raise EngineIssue("Выделите текст в пределах одного абзаца или ячейки.")
                    kind="manual:pdf-cell" if multiline else "manual:selection"
                    spans = _candidate_spans(effective["masked"],kind,value, legacy=legacy_token_guard(self._current()))
                    mapped = project_review_spans(
                        effective["masked"], area.toPlainText(),
                        [{"position": a, "length": b-a, "value": value} for a,b in spans]
                    )
                    if not any(a == cursor.selectionStart() and b == cursor.selectionEnd()
                               for _,a,b in mapped):
                        raise EngineIssue("Выделите целое значение, не часть слова или псевдонима.")
                    if QMessageBox.question(
                        popup, "Ручной объект",
                        "Заменить все точные совпадения выделенного текста отдельным псевдонимом CUSTOM? "
                        "Проверьте, что выделены только нужные данные.",
                        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                        QMessageBox.StandardButton.No,
                    ) != QMessageBox.StandardButton.Yes:
                        return
                    self._save_review_choice({"kind":kind,"value":value},"mask")
                    safe_display_issues()
                except (EngineIssue, StorageError, ValueError) as exc:
                    self._error(str(exc))
                except Exception:
                    self._error("Не удалось сохранить ручной объект.")

            def inspect_geometry_page():
                index = issue_list.currentRow()
                if not issue_state["mapping_ok"] or not 0 <= index < len(issue_state["issues"]):
                    return
                item = issue_state["issues"][index]
                if not item.get("geometry_group"):
                    return
                saved = False
                try:
                    if not self._flush_pending_restoration():
                        return
                    project = self._current()
                    page = item["unit_index"]
                    effective, active = effective_analysis(project)
                    if not any(i.get("geometry_group") and i["unit_index"] == page for i in active):
                        safe_display_issues()
                        return
                    def snapshot(p, effective=None, active=None):
                        if effective is None:
                            effective, active = effective_analysis(p)
                        vault = Vault.from_dict(effective["vault"])
                        result, old, current, data = review_page(p,effective["masked"],vault,page)
                        return result,old,current,vault,data,active
                    before = copy.deepcopy(project)
                    current_snapshot = snapshot(project,effective,active)

                    def apply_page_mask(selection):
                        nonlocal before,current_snapshot,saved
                        if self._current() != before:
                            raise EngineIssue("Проект изменился. Откройте проверку страницы заново.")
                        _,_,current,_,_,_ = current_snapshot
                        if (not isinstance(selection,PageSelection) or selection.page != page
                                or not 0 <= selection.start < selection.end <= len(current[page])):
                            raise EngineIssue("Не подтверждены границы выделения.")
                        if self.engine.partial_restoration and not before["analysis"]["vault"]["meta"].get("tag_scope_v1"):
                            raise EngineIssue("Старый проект доступен для восстановления. Для новых замен создайте отдельный проект из оригинала.")
                        masked = "\n".join(current)
                        checked, _ = effective_analysis(before)
                        if checked["masked"] != masked:
                            raise EngineIssue("Текст изменился. Откройте проверку страницы заново.")
                        offset = sum(len(u)+1 for u in current[:page])
                        value = current[page][selection.start:selection.end]
                        kind = "manual:pdf-cell" if any(c in value for c in "\r\n\u2028\u2029") else "manual:selection"
                        spans = _candidate_spans(masked,kind,value, legacy=legacy_token_guard(before))
                        if (offset+selection.start,offset+selection.end) not in spans:
                            raise EngineIssue("Выделите целое значение, не часть слова или псевдонима.")
                        # Тот же проверенный путь, что и в основном просмотре:
                        # PDF guards, закреплённые псевдонимы, сброс подтверждений.
                        updated = set_decision(before,{"kind":kind,"value":value},"mask")
                        after, active = effective_analysis(updated)
                        if updated.get("answer"):
                            updated["restoration"] = self.engine.restore(
                                updated["id"],after,updated["answer"]["text"],mode="ai_answer")
                        # Сначала проверить возможность показать новый снимок,
                        # только затем записывать решение атомарно.
                        fresh = snapshot(updated,after,active)
                        previous = before
                        def change(state):
                            index = next(i for i,x in enumerate(state["projects"]) if x["id"] == previous["id"])
                            if state["projects"][index] != previous:
                                raise EngineIssue("Проект изменился. Замена не записана.")
                            state["projects"][index] = updated
                        self.store.mutate(change)
                        saved = True
                        self._review_undo = (previous["id"],copy.deepcopy(previous),copy.deepcopy(updated))
                        before = copy.deepcopy(updated)
                        current_snapshot = fresh
                        return fresh

                    result,old,current,vault,data,active = current_snapshot
                    classified = geometry_dialog(popup,result,old,current,vault,data,page,
                                                 issues=active,apply_mask=apply_page_mask)
                    if classified is None:
                        return
                    if self._current() != before:
                        raise EngineIssue("Проект изменился. Откройте проверку страницы заново.")
                    result = current_snapshot[0]
                    updated = confirm_page(before,page,result.review_id,True,classified)
                    def change(state):
                        n = next(i for i,x in enumerate(state["projects"]) if x["id"] == before["id"])
                        if state["projects"][n] != before:
                            raise EngineIssue("Проект изменился. Подтверждение не сохранено.")
                        state["projects"][n] = updated
                    self.store.mutate(change)
                    saved = True
                    self._review_undo = None
                except (EngineIssue, StorageError, ValueError) as exc:
                    self._error(str(exc))
                except Exception:
                    self._error("Не удалось открыть или завершить проверку страницы. Проверьте доступность исходного PDF. Если были сохранены замены, они останутся в проекте.")
                finally:
                    if saved:
                        self._refresh_all()
                        safe_display_issues()

            def reset_geometry_pages():
                project = self._current()
                if not project or not project.get(RECEIPTS):
                    return
                if QMessageBox.question(popup,"Проверка страниц",
                                        "Отменить все локальные подтверждения адресных областей этого проекта?",
                                        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                        QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
                    return
                try:
                    def change(state):
                        item = next(x for x in state["projects"] if x["id"] == project["id"])
                        item.pop(RECEIPTS,None)
                    self.store.mutate(change)
                    self._review_undo = None
                    self._refresh_all()
                    safe_display_issues()
                except Exception:
                    self._error("Не удалось отменить подтверждения страниц.")

            geometry_button.clicked.connect(inspect_geometry_page)
            reset_geometry.clicked.connect(reset_geometry_pages)
            manual_selection.clicked.connect(mask_selection)
            issue_list.currentRowChanged.connect(lambda index: activate_issue())
            issue_list.itemClicked.connect(lambda item: activate_issue())
            mask_button.clicked.connect(lambda: decide("mask"))
            ignore_button.clicked.connect(lambda: decide("ignore"))
            def undo_choice():
                try:
                    if self.undo_review_choice():
                        safe_display_issues()
                except Exception:
                    self._error("Не удалось отменить ручное решение.")
            undo.clicked.connect(undo_choice)
            safe_display_issues()

        controls = DialogButtons(popup)
        if not masked and self.engine.partial_restoration:
            next_warning = QPushButton("Следующее предупреждение (" + str(text.count(WARNING_MARKER)) + ")")
            next_warning.setObjectName("next_restoration_warning")
            next_warning.setEnabled(WARNING_MARKER in text)
            def jump_warning():
                if not area.find(WARNING_MARKER):
                    area.moveCursor(QTextCursor.MoveOperation.Start)
                    area.find(WARNING_MARKER)
                area.ensureCursorVisible()
                if rich_result is not None:
                    if not rich_result.find(WARNING_MARKER):
                        rich_result.moveCursor(QTextCursor.MoveOperation.Start)
                        rich_result.find(WARNING_MARKER)
                    rich_result.ensureCursorVisible()
            next_warning.clicked.connect(jump_warning)
            controls.addWidget(next_warning)
        if masked:
            if self.engine.partial_restoration:
                copy_button = QPushButton("Копировать")
                copy_button.clicked.connect(self.copy_masked)
                controls.addWidget(copy_button)
                save_button = QPushButton("Сохранить")
                save_button.clicked.connect(self.save_masked)
                controls.addWidget(save_button)
                if not issue_state["mapping_ok"]:
                    copy_button.setEnabled(False)
                    save_button.setEnabled(False)
            else:
                copy_button = QPushButton("Копировать (тест)")
                copy_button.clicked.connect(self.copy_masked)
                controls.addWidget(copy_button)
                save_button = QPushButton("Сохранить TXT/CSV (тест)")
                save_button.clicked.connect(self.save_masked)
                controls.addWidget(save_button)
                unsafe_copy = QPushButton("Копировать НЕПРОВЕРЕННОЕ")
                unsafe_copy.clicked.connect(self.copy_unverified)
                controls.addWidget(unsafe_copy)
                unsafe_save = QPushButton("Сохранить ЧЕРНОВИК")
                unsafe_save.clicked.connect(self.save_unverified)
                controls.addWidget(unsafe_save)
                draft_document = QPushButton("Тестовый DOCX/PDF")
                draft_document.clicked.connect(self.save_document_draft)
                draft_document.setEnabled(
                    ((self._current() or {}).get("source") or {}).get("format")
                    in {".docx", ".pdf"}
                )
                controls.addWidget(draft_document)
                format_mask = QPushButton("Сохранить формат (тест)")
                format_mask.clicked.connect(self.save_formatted_mask)
                format_mask.setEnabled(
                    ((self._current() or {}).get("source") or {}).get("format") in FORMATS
                )
                controls.addWidget(format_mask)
                if not issue_state["mapping_ok"]:
                    for button in (
                        copy_button, save_button, unsafe_copy, unsafe_save,
                        draft_document, format_mask
                    ):
                        button.setEnabled(False)
        if not masked:
            if self.engine.partial_restoration:
                copy_local = QPushButton("Копировать")
                copy_local.clicked.connect(self.copy_restored)
                save_local = QPushButton("Сохранить")
                save_local.clicked.connect(self.save_restored)
                for button in (copy_local, save_local):
                    button.setEnabled(bool(((self._current() or {}).get("restoration") or {}).get("local_draft_allowed")))
                    controls.addWidget(button)
            else:
                copy_local = QPushButton("Копировать НЕПРОВЕРЕННОЕ")
                copy_local.clicked.connect(self.copy_restored_draft)
                controls.addWidget(copy_local)
                save_local = QPushButton("Сохранить TXT (НЕПРОВЕРЕННЫЙ)")
                save_local.clicked.connect(self.save_restored_draft)
                controls.addWidget(save_local)
                formatted = QPushButton("Восстановить файл (тест)")
                formatted.clicked.connect(self.save_formatted_answer)
                formatted.setEnabled(
                    ((self._current() or {}).get("answer") or {}).get("format") in RESTORE_FORMATS
                )
                controls.addWidget(formatted)
        close = QPushButton("Закрыть")
        close.clicked.connect(popup.accept)
        controls.addWidget(close)
        layout.addLayout(controls)
        if masked:
            explanations = {
                "Обезличить": "Заменить все точные совпадения выбранного подозрения псевдонимом",
                "Обезличить выделенное": "Заменить все точные совпадения выделенного текста отдельным псевдонимом",
                "Игнорировать": "Сохранить решение и убрать выбранное подозрение из активного списка; значение останется в тексте",
                "Отменить решение": "Отменить последнее сохранённое ручное решение или доступное объединение; прежние выданные копии не использовать",
                "Копировать": description(3,"Копировать"),
                "Сохранить": description(3,"Сохранить"),
                "Закрыть": "Закрыть просмотр; принятые решения уже сохранены в проекте",
                "Копировать (тест)": "Копировать локальный тестовый результат",
                "Сохранить TXT/CSV (тест)": "Сохранить локальный тестовый текст",
                "Копировать НЕПРОВЕРЕННОЕ": "Копировать непроверенный черновик только для локального теста",
                "Сохранить ЧЕРНОВИК": "Сохранить непроверенный черновик только для локального теста",
                "Тестовый DOCX/PDF": "Сохранить тестовую копию документа",
                "Сохранить формат (тест)": "Сохранить тестовый результат с доступным оформлением",
            }
            for button in popup.findChildren(QPushButton):
                if button.text() in explanations:
                    tooltip(button, button.text(), explanations[button.text()])
        popup.exec()

    def preview_masked(self):
        p = self._current()
        if not p or not p.get("analysis"):
            self._error("Сначала обработайте исходный документ.")
            return
        try:
            effective, _ = effective_analysis(p)
        except EngineIssue as exc:
            self._error(str(exc))
            return
        try:
            self._show_local_preview(
                "Обезличенный текст", effective["masked"], masked=True,
            )
        except Exception:
            # Windowed EXE не показывает traceback: исключение в Qt-слоте
            # раньше приводило к незаметному отказу без окна предпросмотра.
            self._error(
                "Не удалось открыть предпросмотр. Данные и локальное хранилище не изменены. "
                "Повторите анализ файла. Код диагностики: PREVIEW-OPEN."
            )

    def preview_restored(self):
        p = self._current()
        if not p or not p.get("restoration"):
            self._error("Нет результата тестового восстановления.")
            return
        self._show_local_preview("Восстановленный текст", p["restoration"]["restored"])

    def _review_test_export(self):
        try:
            text = checked_test_text(self._current(), self.engine)
        except EngineIssue as exc:
            p = self._current()
            try:
                a, problems = effective_analysis(p)
            except EngineIssue:
                problems = []
            samples = "\n".join(
                f"• {x['kind']}: {x['value']}" for x in problems[:8]
            )
            additional = (
                f"\n\nПодозрительных фрагментов: {len(problems)}.\n"
                + samples + "\n\nНажмите «Просмотр», чтобы увидеть подсветку."
            ) if problems else ""
            self._error(str(exc) + additional)
            return None
        except Exception:
            self._error("Неожиданная ошибка повторной проверки. Экспорт заблокирован.")
            return None
        confirmation = QMessageBox.question(
            self, "Только тестовый экспорт",
            "Повторная проверка текста не обнаружила подозрительных фрагментов, "
            "НО ЭТО НЕ ГАРАНТИЯ БЕЗОПАСНОСТИ. Базовая проверка не заменяет полный аудит. "
            "Разрешено использовать только вымышленные тестовые данные. "
            "Продолжить копирование/сохранение?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if confirmation != QMessageBox.StandardButton.Yes:
            return None
        return text

    def _standard_mask_delivery(self, *, copy_only, force_local=False, text_only_docx=False):
        project = self._current()
        try:
            delivery = prepare_masked(project, self.engine)
        except Exception as exc:
            self._error(str(exc) if isinstance(exc, EngineIssue) else "Не удалось проверить исходник и локальное хранилище.")
            return
        local = force_local or not delivery.eligible
        project = copy.deepcopy(project)
        candidate = None
        messages = []
        if copy_only:
            try:
                candidate = masked_clipboard(project, self.engine, delivery, local=local, warnings_out=messages)
                # Форматирование и резервный вывод остаются локальными.
                if not local and (candidate[0] != delivery.text or messages):
                    local = True
                    messages = []
                    candidate = masked_clipboard(project, self.engine, delivery, local=True, warnings_out=messages)
            except Exception:
                self._error("Не удалось подтвердить содержимое буфера.")
                return
        message = (
            TEST_ONLY_NOTICE if not local else LOCAL_MASK +
            "\n" + "\n".join(dict.fromkeys(messages if copy_only else delivery.warnings)) +
            "\nПредупреждения остаются в приложении, не в документе."
        )
        if copy_only:
            message += "\nОтключите синхронизацию буфера обмена Windows."
            self._record_delivery_status(False, "Проверка перед копированием.\n\n" + message)
        if QMessageBox.question(self, "Выдача обезличенного текста", message + "\nПродолжить?",
                                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return
        try:
            if copy_only:
                fresh_messages = []
                if (self._current() != project or prepare_masked(self._current(), self.engine) != delivery or
                        masked_clipboard(self._current(), self.engine, delivery, local=local,
                                         warnings_out=fresh_messages) != candidate or fresh_messages != messages):
                    raise EngineIssue("Проект или текст изменился.")
                self.store.save()
                QApplication.clipboard().setMimeData(mime_for(*candidate))
                self._masked_delivery_notice("Обезличенный текст скопирован.", messages)
                return
            preferred, filters = save_choices(delivery.source_format)
            source_path = (project.get("source") or {}).get("path")
            name = ("НЕПРОВЕРЕННЫЙ" if local else "ТЕСТОВЫЙ_ОБЕЗЛИЧЕННЫЙ") + preferred
            suggested = str(Path(source_path).parent / name) if source_path else name
            target, _ = QFileDialog.getSaveFileName(self, "Сохранить результат", suggested, filters)
            if not target:
                return
            current = self._current()
            if prepare_masked(current, self.engine) != delivery:
                raise EngineIssue("Проект или текст изменился.")
            self.store.save()
            suffix = Path(target).suffix.lower()
            if suffix == ".txt" and not local:
                from .format_views import plain_text_conversion
                _, conversion = plain_text_conversion(current, self.engine, delivery.text, restored=False)
                if conversion:
                    if QMessageBox.question(self, "Конвертация в TXT",
                            "TXT будет выдан локально без Markdown-оформления или с предупреждением о невозможности конвертации. Продолжить?",
                            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                            QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
                        return
                    local = True
                    current = self._current()
                    if prepare_masked(current, self.engine) != delivery:
                        raise EngineIssue("Проект или текст изменился.")
            if current != project:
                raise EngineIssue("Проект изменился.")
            messages = []
            approve = self._delivery_approval(current, restored=False)
            if suffix in {".docx", ".pdf"} or (suffix != ".txt" and (local or suffix != delivery.source_format)):
                saved = save_local_delivery(current, self.engine, Path(target), self.store.root,
                                            restored=False, text_only_docx=text_only_docx,
                                            warnings_out=messages, approve=approve)
            else:
                saved = save_masked_delivery(current, self.engine, Path(target), self.store.root, delivery,
                                             local=local, warnings_out=messages, approve=approve)
            if saved is not None:
                self._masked_delivery_notice("Обезличенный файл записан.", messages)
        except (DocumentUnavailable, DocumentTooLarge, DocumentUnreadable) as exc:
            self._error(str(exc))
        except Exception as exc:
            self._error((str(exc) if isinstance(exc, EngineIssue) else "Не удалось записать результат.") +
                        " При проблеме форматирования выберите TXT.")

    def _legacy_report_confirmation(self):
        # Повторный расчёт буфера не должен второй раз спрашивать о том же
        # отчёте. При изменении отчёта старое согласие недействительно.
        decision = []
        def confirm(report):
            if decision:
                if decision[0][0] != report:
                    raise EngineIssue("Предлагаемый старый отчёт изменился.")
                return decision[0][1]
            dialog = QDialog(self)
            dialog.setWindowTitle("Возможный отчёт прежней версии")
            dialog.resize(720, 520)
            layout = QVBoxLayout(dialog)
            label = QLabel("Найден блок с точным началом старого служебного отчёта. "
                           "Происхождение текста автоматически не подтверждается. "
                           "Проверьте весь предложенный блок. Исходный ответ не изменится.")
            label.setWordWrap(True)
            layout.addWidget(label)
            view = QPlainTextEdit(dialog)
            view.setReadOnly(True)
            view.setPlainText("\n\n".join(report))
            layout.addWidget(view, 1)
            buttons = QHBoxLayout()
            choice = "cancel"
            def choose(value):
                nonlocal choice
                choice = value
                dialog.accept()
            for title, value in (("Отделить отчёт", "separate"),
                                 ("Оставить как текст", "keep"), ("Отмена", "cancel")):
                button = QPushButton(title, dialog)
                button.setAutoDefault(False)
                button.clicked.connect(lambda checked=False, v=value: choose(v))
                buttons.addWidget(button)
            layout.addLayout(buttons)
            dialog.exec()
            decision.append((report, choice))
            return choice
        return confirm

    @staticmethod
    def _delivery_status_key(project, restored):
        # Привязка только к точному состоянию; отчёт не является разрешением.
        fields = {k: v for k, v in project.items() if k != "name"}
        if not restored:
            fields.pop("answer", None)
            fields.pop("restoration", None)
        return fingerprint(json.dumps(fields, sort_keys=True, ensure_ascii=False).encode("utf-8"))

    def _record_delivery_status(self, restored, status):
        pane = self.restored if restored else self.masked
        pane.status.setText(status)
        project = self._current()
        if project:
            self._delivery_status[(project["id"], restored)] = (self._delivery_status_key(project, restored), status)

    def _restore_delivery_status(self, project):
        live = {p["id"] for p in self.store.state["projects"]}
        for key in list(self._delivery_status):
            if key[0] not in live:
                self._delivery_status.pop(key)
        if not project:
            return
        for restored in (False, True):
            key = (project["id"], restored)
            previous = self._delivery_status.get(key)
            if previous is None:
                continue
            if previous[0] != self._delivery_status_key(project, restored):
                self._delivery_status.pop(key)
                continue
            pane = self.restored if restored else self.masked
            pane.status.setText(previous[1])

    def _delivery_approval(self, project, *, restored):
        expected = copy.deepcopy(project)
        def approve(messages):
            if self._current() != expected:
                raise EngineIssue("Проект изменился до подтверждения выдачи.")
            if messages:
                self._record_delivery_status(restored, "Предупреждения выдачи. Только локальный тест.\n\n" + "\n".join(messages))
                if QMessageBox.question(
                        self, "Отчёт перед сохранением",
                        "Служебная диагностика остаётся в приложении. "
                        "Это не подтверждение безопасности. Не передавайте результат внешним нейросетям.\n\n"
                        + "\n".join(messages) + "\n\nСохранить только содержимое?",
                        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                        QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
                    return False
            if self._current() != expected:
                raise EngineIssue("Проект изменился после подтверждения выдачи.")
            return True
        return approve

    def _masked_delivery_notice(self, action, messages):
        self._record_delivery_status(False, action + " Только локальный тест. "
                                     "Служебные предупреждения только в приложении.\n\n"
                                     + "\n".join(dict.fromkeys(messages)))

    def _restored_delivery_notice(self, title, action, messages):
        report = (self._current() or {}).get("restoration") or {}
        details = "\n".join(dict.fromkeys(messages))
        self._record_delivery_status(True,
            restoration_summary(report) + " " + action +
            " Служебные предупреждения только в приложении.\n\n" + details)
        QMessageBox.information(
            self, title, action + "\n\n"
            "Результат содержит восстановленные данные. Проверьте текст и оформление. "
            "Полная безопасность не подтверждена; не передавайте внешним нейросетям.\n"
            f"Предупреждений: {len(dict.fromkeys(messages))}. "
            "Полный отчёт доступен в подробностях строки состояния секции 5.")

    def _delivery_saved(self, target, *, restored_messages=None):
        if restored_messages is not None:
            self._restored_delivery_notice("Файл создан", "Восстановленный файл записан.", restored_messages)
            return
        message = "Локальный тестовый результат записан. Проверьте содержимое и предупреждения !*!*!. " \
                  "Полная безопасность внешней передачи не подтверждена."
        if target.suffix.lower() == ".docx":
            try:
                if DOCX_FALLBACK in load_document(target, answer=True)["text"]:
                    message = DOCX_FALLBACK + "\nФайл сохранён: " + target.name
            except Exception:
                pass  # проверка записи уже выполнена до публикации
        QMessageBox.information(self, "Файл создан", message)

    def copy_masked(self):
        if self.engine.partial_restoration:
            self._standard_mask_delivery(copy_only=True)
            return
        text = self._review_test_export()
        if text is None:
            return
        # Перед записью в буфер повторно проверяется текущее состояние.
        try:
            if checked_test_text(self._current(), self.engine) != text:
                raise EngineIssue("Данные изменились до копирования.")
        except Exception:
            self._error("Тестовый экспорт заблокирован после повторной проверки.")
            return
        QApplication.clipboard().setText(text)
        QMessageBox.information(
            self, "Скопировано (тест)",
            "Обезличенный текст помещён в буфер обмена. "
            "Используйте только вымышленные данные, не отправляйте реальные документы.",
        )

    def save_masked(self):
        if self.engine.partial_restoration:
            self._standard_mask_delivery(copy_only=False)
            return
        text = self._review_test_export()
        if text is None:
            return
        project = self._current()
        origin = (project.get("source") or {}).get("path", "") if project else ""
        is_csv = bool(project and (project.get("source") or {}).get("format") == ".csv")
        ext = ".csv" if is_csv else ".txt"
        name = "obezlicheno-test" + ext
        suggested = str(Path(origin).parent / name) if origin else name
        target, _ = QFileDialog.getSaveFileName(
            self, "Сохранить тестовый обезличенный текст", suggested,
            "CSV UTF-8 (*.csv);;Текст UTF-8 (*.txt)" if is_csv else "Текст UTF-8 (*.txt)",
        )
        if not target:
            return
        path = Path(target)
        if path.suffix.lower() not in ({".txt", ".csv"} if is_csv else {".txt"}):
            self._error("Для исходного CSV можно сохранить CSV/TXT; для остальных текстов только TXT.")
            return
        if (origin and path.resolve() == Path(origin).resolve()) or path.resolve().is_relative_to(self.store.root.resolve()):
            self._error("Нельзя перезаписывать исходный файл или сохранять незашифрованный файл в папку локального хранилища.")
            return
        try:
            if checked_test_text(self._current(), self.engine) != text:
                raise EngineIssue("Данные изменились перед записью.")
            fd, temporary = tempfile.mkstemp(prefix=".pii-export-", dir=path.parent)
            try:
                with os.fdopen(fd, "wb") as output:
                    # UTF-8 с BOM для CSV: Excel на Windows корректнее
                    # открывает кириллицу; прочие TXT пишутся без BOM.
                    output.write(text.encode("utf-8-sig" if path.suffix.lower() == ".csv" else "utf-8"))
                    output.flush()
                    os.fsync(output.fileno())
                os.replace(temporary, path)
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)
        except Exception:
            self._error("Не удалось сохранить тестовый TXT или повторная проверка не прошла.")
            return
        QMessageBox.information(
            self, "Сохранено (тест)",
            "Создан тестовый TXT/CSV. Содержимое не прошло проверку полным аудитом. "
            "Не используйте для реальных документов.",
        )

    def save_document_draft(self):
        """Новый тестовый DOCX/PDF из обезличенного текста, БЕЗ исходных частей файла.

        Это не очистка первоначального DOCX/PDF и не статус
        успешного обезличивания. Для внешних нейросетей НЕ использовать.
        """
        if self.engine.partial_restoration:
            self._standard_mask_delivery(copy_only=False, force_local=True, text_only_docx=False)
            return
        project = self._current()
        source = (project or {}).get("source") or {}
        suffix = source.get("format")
        if suffix not in {".docx", ".pdf"}:
            self._error(
                "Тестовая копия DOCX/PDF доступна только для исходного "
                "DOCX или PDF. Для других форматов используйте сохранение TXT/CSV."
            )
            return
        try:
            text, issues = checked_unverified_draft(
                project, self.engine, allow_clean=True
            )
        except EngineIssue as exc:
            self._error(str(exc))
            return
        except Exception:
            self._error("Не удалось повторно проверить документ и локальное хранилище. Сохранение заблокировано.")
            return

        response, ok = QInputDialog.getText(
            self,
            "Создать НЕПРОВЕРЕННЫЙ документ для локального теста",
            f"Найдено подозрений: {len(issues)}. "
            "В файл попадёт только извлечённый и обезличенный ТЕКСТ. "
            "Форматирование, таблицы, изображения, ссылки и метаданные "
            "ИСХОДНОГО файла НЕ сохранятся. "
            "В документе могут остаться реальные персональные данные. "
            "НЕ ОТПРАВЛЯЙТЕ ЕГО ВО ВНЕШНИЕ НЕЙРОСЕТИ. "
            "Для подтверждения локального теста введите РИСК:"
        )
        if not ok or response.strip().upper() != "РИСК":
            return
        origin = source.get("path") or ""
        suggested = (
            str(Path(origin).with_name(
                Path(origin).stem + "-НЕПРОВЕРЕННЫЙ" + suffix
            ))
            if origin else "НЕПРОВЕРЕННЫЙ" + suffix
        )
        choice, _ = QFileDialog.getSaveFileName(
            self, "Сохранить только НЕПРОВЕРЕННУЮ копию", suggested,
            "Word (*.docx)" if suffix == ".docx" else "PDF (*.pdf)"
        )
        if not choice:
            return
        target = Path(choice)
        if target.suffix.lower() != suffix:
            self._error("Расширение тестового файла должно совпадать с исходным.")
            return
        try:
            verified_again, _ = checked_unverified_draft(
                self._current(), self.engine, allow_clean=True
            )
            if verified_again != text:
                raise EngineIssue("Текст изменился после проверки.")
            create_unverified_document(
                text, target, source_path=origin, store_root=self.store.root
            )
        except EngineIssue as exc:
            self._error(str(exc))
            return
        except Exception:
            self._error(
                "Не удалось создать тестовый DOCX/PDF. Исходный документ и "
                "зашифрованное локальное хранилище не изменены."
            )
            return
        QMessageBox.information(
            self,
            "Создан НЕПРОВЕРЕННЫЙ документ",
            "Тестовая текстовая копия создана с предупреждением. "
            "Это НЕ документ с проверенным обезличиванием и НЕ "
            "форматированная копия исходника. Не отправляйте её в "
            "нейросети до отдельной проверки."
        )

    def _unverified_review(self):
        try:
            text, issues = checked_unverified_draft(self._current(), self.engine)
        except EngineIssue as exc:
            self._error(str(exc))
            return None
        except Exception:
            self._error("Проверка черновика завершилась ошибкой. Операция заблокирована.")
            return None
        source_format = ((self._current() or {}).get("source") or {}).get("format")
        format_notice = (
            "Для DOCX/PDF создаётся только ТЕКСТОВЫЙ черновик без форматирования "
            "и без проверки скрытых элементов. "
            if source_format in {".docx", ".pdf"} else ""
        )
        response, ok = QInputDialog.getText(
            self,
            "НЕПРОВЕРЕННЫЙ ТЕКСТ: риск раскрытия данных",
            f"Обнаружено {len(issues)} подозрительных фрагментов. "
            f"{format_notice}"
            "Текст может содержать настоящие персональные данные. "
            "НЕ ПЕРЕДАВАЙТЕ ЭТОТ ЧЕРНОВИК В НЕЙРОСЕТИ!\n"
            "Для локальной работы с черновиком введите слово РИСК:",
        )
        if not ok or response.strip().upper() != "РИСК":
            return None
        return text

    def copy_unverified(self):
        if self.engine.partial_restoration:
            self._standard_mask_delivery(copy_only=True, force_local=True)
            return
        text = self._unverified_review()
        if text is None:
            return
        try:
            current, _ = checked_unverified_draft(self._current(), self.engine)
            if current != text:
                raise EngineIssue("Текст изменён.")
        except Exception:
            self._error("Результат изменился, копирование отменено.")
            return
        QApplication.clipboard().setText(DRAFT_WARNING + text)
        QMessageBox.information(
            self, "НЕПРОВЕРЕННЫЙ текст скопирован",
            "В буфере есть предупреждающий заголовок и текст с возможными "
            "утечками. Это только для локальной ручной доработки.",
        )

    def save_unverified(self):
        if self.engine.partial_restoration:
            self._standard_mask_delivery(copy_only=False, force_local=True)
            return
        text = self._unverified_review()
        if text is None:
            return
        target, _ = QFileDialog.getSaveFileName(
            self, "Сохранить НЕПРОВЕРЕННЫЙ черновик",
            "НЕПРОВЕРЕННЫЙ-ЧЕРНОВИК.txt", "Текст UTF-8 (*.txt)",
        )
        if not target:
            return
        path = Path(target)
        source = (self._current() or {}).get("source") or {}
        source_path = source.get("path", "")
        if path.suffix.lower() != ".txt":
            self._error("Черновик можно сохранить только в TXT.")
            return
        if ((source_path and path.resolve() == Path(source_path).resolve())
                or path.resolve().is_relative_to(self.store.root.resolve())):
            self._error("Нельзя перезаписывать исходный документ или файл в папке локального хранилища.")
            return
        try:
            current, _ = checked_unverified_draft(self._current(), self.engine)
            if current != text:
                raise EngineIssue("Текст изменён.")
            fd, temporary = tempfile.mkstemp(prefix=".pii-risk-", dir=path.parent)
            try:
                with os.fdopen(fd, "wb") as out:
                    out.write((DRAFT_WARNING + text).encode("utf-8"))
                    out.flush()
                    os.fsync(out.fileno())
                os.replace(temporary, path)
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)
        except Exception:
            self._error("Черновик не записан: ошибка или повторная проверка не прошла.")
            return
        QMessageBox.information(
            self, "ЧЕРНОВИК СОХРАНЁН",
            "Сохранён НЕПРОВЕРЕННЫЙ TXT с предупреждением в начале. "
            "Не отправляйте его во внешние ИИ до ручного устранения проблем.",
        )

    def _confirm_restoration_risk(self, messages=()):
        text, approved = QInputDialog.getText(
            self, "НЕПРОВЕРЕННОЕ восстановление (только локально)",
            "Подстановка тегов не подтверждает правильность ФИО, полноту "
            "адресов, форматирование или очистку документа. "
            "Результат содержит реальные восстановленные данные. "
            "Буфер обмена может синхронизироваться с другими устройствами.\n\n"
            "Используйте ТОЛЬКО для локального теста.\n"
            + ("\nОтчёт (только в приложении):\n" + "\n".join(messages) + "\n\n" if messages else "")
            + "Для подтверждения введите РИСК:"
        )
        return approved and text.strip().upper() == "РИСК"

    def _flush_pending_restoration(self):
        pending = self.answer_editor.toPlainText()
        if not self._answer_timer.isActive() and pending == getattr(self,"_answer_editor_baseline",None):
            return True
        self._answer_timer.stop()
        if pending == getattr(self,"_answer_editor_baseline",None):
            return True
        self._commit_answer_editor()
        saved = ((self._current() or {}).get("answer") or {}).get("text","")
        if saved != pending and (saved or pending.strip()):
            self._error("Новый ответ не сохранён. Повторите проверку.")
            return False
        return True

    def copy_restored_draft(self):
        if self.engine.partial_restoration:
            return self.copy_restored()
        checked = checked_restored_text
        try:
            text = checked(self._current(), self.engine)
        except EngineIssue as exc:
            self._error(str(exc))
            return
        except Exception:
            self._error("Проверка восстановленного черновика не завершена.")
            return
        if not self._confirm_restoration_risk():
            return
        try:
            fresh = checked(self._current(), self.engine)
            if fresh != text:
                raise EngineIssue("Восстановленный текст изменился.")
        except EngineIssue as exc:
            self._error(str(exc))
            return
        QApplication.clipboard().setText(fresh)
        QMessageBox.information(
            self, "НЕПРОВЕРЕННЫЙ текст скопирован",
            "В буфер скопирован текст с предупреждением. "
            "Не отправляйте его во внешние ИИ или несинхронизированный буфер."
        )

    def _copy_formatted(self, restored=False):
        # Не читать кеш результата после редактирования ответа.
        if restored and not self._flush_pending_restoration():
            return
        p = self._current()
        record = (p or {}).get("answer" if restored else "source") or {}
        if record.get("format") not in {".paste", ".md"}:
            self._error("Форматированный буфер доступен для Markdown и вставленного текста.")
            return
        if self.engine.partial_restoration:
            if restored:
                return self.copy_restored()
            return self._standard_mask_delivery(copy_only=True, force_local=True)
        operation = formatted_answer if restored else formatted_mask
        try:
            plain, html = operation(p, self.engine)
        except EngineIssue as exc:
            self._error(str(exc))
            return
        except Exception:
            self._error("Не удалось подготовить форматированный буфер.")
            return
        if QMessageBox.question(
            self, "Локальный тест буфера",
            "Только локальная проверка. В буфере могут быть реальные данные. "
            "Отключите синхронизацию буфера обмена Windows. "
            "Не отправляйте результат во внешние нейросети. Продолжить?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            return
        try:
            current = self._current()
            if current["id"] != p["id"] or operation(current, self.engine)[0] != plain:
                raise EngineIssue("Проект или текст изменился.")
            QApplication.clipboard().setMimeData(mime_for(plain, html))
        except Exception:
            self._error("Копирование заблокировано: повторная проверка не пройдена.")
            return

    def copy_formatted_mask(self):
        self._copy_formatted()

    def copy_formatted_answer(self):
        self._copy_formatted(restored=True)

    def _save_clipboard(self, restored=False):
        if restored and not self._flush_pending_restoration():
            return
        p = self._current()
        record = (p or {}).get("answer" if restored else "source") or {}
        if record.get("format") not in {".paste", ".md"}:
            self._error("Выберите вставленный текст или Markdown.")
            return
        if QMessageBox.question(
            self, "Тестовое сохранение",
            "Только локальный тест. Файл может содержать реальные данные. "
            "Полнота проверки не подтверждена; не передавать внешней нейросети. Продолжить?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            return
        target, _ = QFileDialog.getSaveFileName(
            self, "Сохранить тестовый текст",
            "ВОССТАНОВЛЕННЫЙ-ТЕСТ.docx" if restored else "НЕПРОВЕРЕННЫЙ.docx",
            (save_choices(".paste")[1] if self.engine.partial_restoration else "Документ Word (*.docx);;Markdown (*.md)"))
        if not target:
            return
        messages = []
        try:
            if (self._current() or {}).get("id") != p["id"]:
                raise EngineIssue("Активный проект изменился.")
            self.store.save()
            if self.engine.partial_restoration:
                saved = save_local_delivery(self._current(), self.engine, Path(target), self.store.root,
                                            restored=restored, clipboard=True, warnings_out=messages,
                                            approve=self._delivery_approval(self._current(), restored=restored),
                                            confirm_legacy=self._legacy_report_confirmation() if restored else None)
                if saved is None:
                    return
            else:
                save_clipboard_document(self._current(), self.engine, Path(target), self.store.root, restored=restored)
        except EngineIssue as exc:
            self._error(str(exc))
            return
        except Exception:
            self._error("Не удалось сохранить форматированный текст.")
            return
        if self.engine.partial_restoration:
            if restored:
                self._delivery_saved(Path(target), restored_messages=messages)
            else:
                self._masked_delivery_notice("Обезличенный файл записан.", messages)
        else:
            QMessageBox.information(self, "Файл создан", "Тестовый файл сохранён. Проверьте оформление.")

    def save_clipboard_mask(self):
        self._save_clipboard()

    def save_clipboard_answer(self):
        self._save_clipboard(restored=True)

    def merge_objects(self):
        p = self._current()
        try:
            effective, _ = effective_analysis(p)
            items = [e for e in effective["entities"] if not e.get("manual") and e["label"] in {"PERSON", "ORG"}]
            options = [e["token"] + " — " + e["value"] for e in items]
            if len(items) < 2:
                raise EngineIssue("Нужны два обнаруженных ФИО или две организации.")
            primary, ok = QInputDialog.getItem(self, "Объединение", "Основное значение для новых ответов:", options, 0, False)
            if not ok:
                return
            first = items[options.index(primary)]
            others = [e for e in items if e["key"] != first["key"] and e["label"] == first["label"]]
            if not others:
                raise EngineIssue("Нет второго объекта того же типа.")
            other_options = [e["token"] + " — " + e["value"] for e in others]
            choice, ok = QInputDialog.getItem(self, "Объединение", "Вариант того же объекта:", other_options, 0, False)
            if not ok:
                return
            second = others[other_options.index(choice)]
            if QMessageBox.question(
                self, "Подтвердите совпадение",
                "Подтвердите, что это один человек или организация. Новая маска использует основной тег; "
                "ранее выданные теги и их значения сохраняются для восстановления.",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            ) != QMessageBox.StandardButton.Yes:
                return
            if (self._current() or {}).get("id") != p["id"]:
                raise EngineIssue("Активный проект изменился.")
            updated = set_merge(p, second["key"], first["key"])
            if updated.get("answer"):
                merged, _ = effective_analysis(updated)
                updated["restoration"] = self.engine.restore(updated["id"], merged, updated["answer"]["text"])
            def change(state):
                index = next(i for i, x in enumerate(state["projects"]) if x["id"] == p["id"])
                state["projects"][index] = updated
            self.store.mutate(change)
            self._review_undo = (p["id"], copy.deepcopy(p), copy.deepcopy(updated))
            self._refresh_all()
        except EngineIssue as exc:
            self._error(str(exc))
        except Exception:
            self._error("Объединение заблокировано: соответствия не изменены.")

    def save_formatted_mask(self):
        project = self._current()
        source = (project or {}).get("source") or {}
        fmt = source.get("format")
        if fmt not in FORMATS:
            self._error("Форматированный тестовый экспорт: DOCX, XLSX, MD, CSV, TXT.")
            return
        try:
            masked, issues = checked_unverified_draft(project, self.engine, allow_clean=True)
        except Exception:
            self._error("Повторная проверка исходника не пройдена.")
            return
        reply = QMessageBox.question(
            self, "Непроверенный файл для локального теста",
            f"Активных подозрений: {sum(review_pending(x) for x in issues) if self.engine.partial_restoration else len(issues)}. "
            "Попытка сохранить оформление; полнота обезличивания и скрытое "
            "содержимое не проверены. Только вымышленные данные. "
            "Не отправлять этот файл во внешние нейросети. Создать тестовую копию?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        origin = Path(source["path"])
        suggested = str(origin.with_name(origin.stem + "-НЕПРОВЕРЕННЫЙ" + fmt))
        target, _ = QFileDialog.getSaveFileName(
            self, "Сохранить непроверенную копию", suggested, f"Документ (*{fmt})"
        )
        if not target:
            return
        try:
            if (self._current() or {}).get("id") != project["id"]:
                raise EngineIssue("Активный проект изменился.")
            self.store.save()
            if self.engine.partial_restoration:
                messages = []
                saved = save_local_delivery(self._current(), self.engine, Path(target), self.store.root,
                                            restored=False, warnings_out=messages,
                                            approve=self._delivery_approval(self._current(), restored=False))
                if saved is None:
                    return
            else:
                save_formatted_mask(self._current(), self.engine, Path(target), self.store.root)
        except EngineIssue as exc:
            self._error(str(exc))
            return
        except Exception:
            self._error("Не удалось сохранить копию. Исходные данные не изменены.")
            return
        if self.engine.partial_restoration:
            self._masked_delivery_notice("Обезличенный файл записан.", messages)
            return
        QMessageBox.information(
            self, "Непроверенная копия создана",
            "Текстовые единицы и обратимость проверены. "
            "Оформление и полноту обезличивания проверьте самостоятельно. "
            "Только локальный тест."
        )

    def save_formatted_answer(self):
        if self.engine.partial_restoration and not self._flush_pending_restoration():
            return
        project = self._current()
        answer = (project or {}).get("answer") or {}
        fmt = answer.get("format")
        if fmt not in RESTORE_FORMATS:
            self._error("Тестовый вывод: DOCX, XLSX, MD, CSV, TXT, PDF.")
            return
        try:
            checked_restored_text(project, self.engine)
        except EngineIssue as exc:
            self._error(str(exc))
            return
        except Exception:
            self._error("Повторная проверка перед сохранением не завершена. "
                        "Данные проекта не изменены. Код диагностики: RESTORE-PREFLIGHT.")
            return
        reply = QMessageBox.question(
            self, "Локальное восстановление файла",
            "В итоговом файле будут реальные данные. Проверьте текст и оформление "
            "перед использованием. Полный аудит не выполнен. "
            "Не отправляйте восстановленный файл во внешнюю нейросеть. "
            + ("PDF будет создан заново из текста; исходная вёрстка не сохраняется. " if fmt == ".pdf" else "")
            + "Продолжить?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        origin = Path(answer["path"])
        suggested = str(origin.with_name(origin.stem + "-ВОССТАНОВЛЕННЫЙ-ТЕСТ" + fmt))
        target, _ = QFileDialog.getSaveFileName(
            self, "Сохранить тестовое восстановление", suggested,
            (save_choices(fmt)[1] if self.engine.partial_restoration else f"Документ (*{fmt})")
        )
        if not target:
            return
        messages = []
        try:
            if (self._current() or {}).get("id") != project["id"]:
                raise EngineIssue("Активный проект изменился.")
            if self.engine.partial_restoration:
                saved = save_local_delivery(self._current(), self.engine, Path(target), self.store.root,
                                            restored=True, warnings_out=messages,
                                            approve=self._delivery_approval(self._current(), restored=True),
                                            confirm_legacy=self._legacy_report_confirmation())
                if saved is None:
                    return
            else:
                save_formatted_restoration(self._current(), self.engine, Path(target), self.store.root)
        except EngineIssue as exc:
            self._error(str(exc))
            return
        except Exception:
            self._error("Не удалось сохранить форматированный результат. Исходные файлы не изменены.")
            return
        if self.engine.partial_restoration:
            self._delivery_saved(Path(target), restored_messages=messages)
            return
        QMessageBox.information(
            self, "Локальный тестовый файл создан",
            "Подстановки и текстовые единицы проверены повторным чтением. "
            "Визуальное оформление и корректность значений проверьте самостоятельно."
        )

    def save_restored_draft(self):
        if self.engine.partial_restoration and not self._flush_pending_restoration():
            return
        checked = local_restored_text if self.engine.partial_restoration else checked_restored_text
        try:
            text = checked(self._current(), self.engine)
        except EngineIssue as exc:
            self._error(str(exc))
            return
        except Exception:
            self._error("Проверка восстановленного черновика не завершена.")
            return
        if not self._confirm_restoration_risk():
            return
        suggested = "НЕПРОВЕРЕННОЕ-ВОССТАНОВЛЕНИЕ.txt"
        target, _ = QFileDialog.getSaveFileName(
            self, "Сохранить только НЕПРОВЕРЕННЫЙ TXT",
            suggested, "Текст UTF-8 (*.txt)"
        )
        if not target:
            return
        p = self._current()
        source_path = ((p or {}).get("source") or {}).get("path", "")
        answer_path = ((p or {}).get("answer") or {}).get("path", "")
        try:
            fresh = checked(p, self.engine)
            if fresh != text:
                raise EngineIssue("Результат изменился после проверки.")
            messages = []
            if self.engine.partial_restoration:
                saved = save_local_delivery(p, self.engine, Path(target), self.store.root,
                                            restored=True, warnings_out=messages,
                                            approve=self._delivery_approval(p, restored=True),
                                            confirm_legacy=self._legacy_report_confirmation())
                if saved is None:
                    return
            else:
                write_new_restored_txt(
                    fresh, Path(target), self.store.root, (source_path, answer_path)
                )
        except EngineIssue as exc:
            self._error(str(exc))
            return
        except Exception:
            self._error("Не удалось сохранить НЕПРОВЕРЕННЫЙ TXT.")
            return
        if self.engine.partial_restoration:
            self._delivery_saved(Path(target), restored_messages=messages)
            return
        QMessageBox.information(
            self, "Создан НЕПРОВЕРЕННЫЙ TXT",
            "Сохранено восстановление с предупреждением. "
            "Это не форматированный DOCX/PDF и не безопасный документ."
        )

    def copy_restored(self):
        if not self.engine.partial_restoration:
            self._error("Восстановление не прошло обязательную проверку, копирование заблокировано.")
            return
        if not self._flush_pending_restoration():
            return
        try:
            project = copy.deepcopy(self._current())
            messages = []
            confirm_legacy = self._legacy_report_confirmation()
            plain, html = restored_clipboard(project, self.engine, warnings_out=messages,
                                             confirm_legacy=confirm_legacy)
            self._record_delivery_status(True, "Предупреждения перед копированием. Только локальный тест.\n\n" + "\n".join(messages))
            if not self._confirm_restoration_risk(messages):
                return
            current = self._current()
            fresh_messages = []
            if (current != project or
                    restored_clipboard(current, self.engine, warnings_out=fresh_messages,
                                       confirm_legacy=confirm_legacy) != (plain, html)
                    or messages != fresh_messages):
                raise EngineIssue("Проект или результат изменился.")
            QApplication.clipboard().setMimeData(mime_for(plain, html))
            self._restored_delivery_notice("Скопирован текст", "Восстановленный текст скопирован.", messages)
        except Exception as exc:
            self._error(str(exc) if isinstance(exc, EngineIssue) else "Не удалось подтвердить восстановленный буфер.")

    def save_restored(self):
        if self.engine.partial_restoration:
            if not self._flush_pending_restoration():
                return
            fmt = ((self._current() or {}).get("answer") or {}).get("format")
            if fmt in RESTORE_FORMATS:
                self.save_formatted_answer()
            elif fmt == ".paste":
                self.save_clipboard_answer()
            else:
                self.save_restored_draft()
        else:
            self.copy_restored()

    def open_restored(self):
        self.copy_restored()

    def change_password(self):
        if not self._flush_pending_restoration():
            return
        old, ok = QInputDialog.getText(
            self, "Изменить пароль", "Текущий пароль:",
            QLineEdit.EchoMode.Password,
        )
        if not ok:
            return
        new, ok = QInputDialog.getText(
            self, "Изменить пароль",
            "Новый пароль (рекомендуется длинная уникальная парольная фраза):",
            QLineEdit.EchoMode.Password,
        )
        if not ok:
            return
        confirm, ok = QInputDialog.getText(
            self, "Изменить пароль", "Повторите новый пароль:",
            QLineEdit.EchoMode.Password,
        )
        if not ok:
            return
        if not new or new != confirm:
            self._error("Новый пароль не должен быть пустым и должен совпадать с подтверждением.")
            return
        if weak_password(new) and QMessageBox.question(
                self, "Слабый пароль", WEAK_PASSWORD_WARNING,
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return
        try:
            backup_updated = self.store.change_password(old, new)
        except (StorageError, OSError):
            self._error("Не удалось сменить пароль. Проверьте старый пароль и доступ к папке.")
            return
        message = (
            "Основное хранилище перешифровано. Для следующих запусков используйте новый пароль. "
            "Ранее созданные отдельные архивы по-прежнему открываются СТАРЫМ паролем."
        )
        if not backup_updated:
            message += " ВНИМАНИЕ: не удалось обновить внутреннюю резервную копию."
        QMessageBox.information(self, "Пароль изменён", message)

    def make_backup(self):
        if not self._flush_pending_restoration():
            return
        filename, _ = QFileDialog.getSaveFileName(
            self, "Зашифрованная резервная копия", "pii-shield-backup.pii", "Архив PII (*.pii)"
        )
        if filename:
            try:
                self.store.backup(Path(filename))
                QMessageBox.information(self, "Создано", "Зашифрованная резервная копия сохранена.")
            except Exception:
                self._error("Не удалось создать резервную копию.")

    def import_backup(self):
        if not self._flush_pending_restoration():
            return
        filename, _ = QFileDialog.getOpenFileName(
            self, "Восстановление зашифрованной копии", "", "Архив PII (*.pii)"
        )
        if not filename:
            return
        confirm = QMessageBox.question(
            self, "Восстановление",
            "Текущие проекты заменятся содержимым резервной копии. "
            "Перед заменой будет создан отдельный зашифрованный архив текущего состояния. Продолжить?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return
        archive_password, ok = QInputDialog.getText(
            self, "Пароль резервной копии",
            "Введите пароль АРХИВА (он может отличаться от текущего):",
            QLineEdit.EchoMode.Password,
        )
        if not ok:
            return
        try:
            backup = self.store.restore_backup(Path(filename), archive_password=archive_password)
            self._project_undo = self._source_undo = self._answer_undo = self._review_undo = None
            self._project_focus_pending = True
            self._refresh_all()
            QMessageBox.information(self, "Архив восстановлен",
                "Проекты проверены и восстановлены. Предыдущее состояние сохранено в отдельном "
                "зашифрованном архиве:\n" + str(backup))
        except (StorageError, OSError) as exc:
            self._error(str(exc) if isinstance(exc, StorageError) else
                        "Не удалось прочитать или записать архив.")
        except Exception:
            self._error("Архив не восстановлен. Проверьте пароль и целостность файла.")

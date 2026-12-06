"""Понятная локальная проверка адресов на странице PDF."""
from __future__ import annotations

from dataclasses import dataclass

from PySide6.QtCore import QEvent, Qt, QTimer, QRectF
from PySide6.QtGui import QColor, QPixmap, QTextCursor, QPainter, QPalette, QKeySequence
from PySide6.QtWidgets import (QCheckBox, QDialog, QLabel, QPlainTextEdit,
                               QPushButton, QScrollArea, QSplitter, QTabWidget,
                               QTextEdit, QVBoxLayout, QHBoxLayout, QWidget)

from .engine import EngineIssue, CURRENT_ADAPTERS
from .geometry_review import STATE_TEXT, _checked_ranges, _navigation
from .text_coordinates import project_review_navigation, raw_selection, qt_text_span
from .manual_review import _candidate_spans


@dataclass(frozen=True)
class PageSelection:
    """Выбранный пользователем диапазон текущей маски."""
    page: int
    start: int
    end: int


def _label(text, name=""):
    label = QLabel(text)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setWordWrap(True)
    if name:
        label.setObjectName(name)
    return label


class PageText(QPlainTextEdit):
    def keyPressEvent(self,event):
        if event.matches(QKeySequence.StandardKey.Copy):
            event.accept()
            return
        super().keyPressEvent(event)


def _plain(text, ranges, name=""):
    view = PageText()
    view.setObjectName(name)
    view.setReadOnly(True)
    view.setContextMenuPolicy(Qt.ContextMenuPolicy.NoContextMenu)
    view.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
    palette = view.palette()
    for group in (QPalette.ColorGroup.Active,QPalette.ColorGroup.Inactive):
        palette.setColor(group,QPalette.ColorRole.Highlight,QColor("#52616B"))
        palette.setColor(group,QPalette.ColorRole.HighlightedText,QColor("#FFFFFF"))
    view.setPalette(palette)
    _show_text(view,text,(),ranges)
    return view


def _show_text(view,text,blue,orange):
    view.setPlainText(text)
    marks = []
    for ranges,color,foreground in ((blue,"#B9DEFF","#15293C"),(orange,"#FFA747","#382008")):
        for a,b in project_review_navigation(text,view.toPlainText(),{"navigation":ranges}):
            cursor = QTextCursor(view.document())
            cursor.setPosition(a)
            cursor.setPosition(b,QTextCursor.MoveMode.KeepAnchor)
            mark = QTextEdit.ExtraSelection()
            mark.cursor = cursor
            mark.format.setBackground(QColor(color))
            mark.format.setForeground(QColor(foreground))
            marks.append(mark)
    view.setExtraSelections(marks)


def page_hints(result,old,current,vault,page,issues):
    """Только подтверждённые диапазоны текста; не разрешение на замену."""
    from .exact_edits import mask_edits
    source_orange = list(result.open_source_ranges)+list(result.open_boundary_ranges)
    for f in result.evidence:
        if f.coordinate_space == "source" and f.unit_index == page:
            source_orange.extend(f.diagnostic_ranges)
    source_orange = _checked_ranges(source_orange,old[page])
    nav, anchor = _navigation(result,old,current,vault,page)
    current_orange = [(a-anchor,b-anchor) for a,b in nav]
    blue = []
    end = anchor+len(current[page])
    for issue in issues:
        if issue.get("ignored") or issue.get("geometry_group"):
            continue
        a, length = issue.get("position"), issue.get("length")
        if type(a) is int and type(length) is int and length>0 and anchor<=a<a+length<=end:
            if current[page][a-anchor:a+length-anchor] == issue.get("value"):
                blue.append((a-anchor,a+length-anchor))
        # Review-only cues are hints, not confirmed replacement spans.
        for x,y in issue.get("navigation",[]):
            if type(x) is int and type(y) is int and anchor<=x<y<=end:
                current_orange.append((x-anchor,y-anchor))
    blue = _checked_ranges(blue,current[page])
    current_orange = _checked_ranges(current_orange,current[page])
    # Map only unchanged intervals back to the original. Never project
    # a suspected span through a pseudonym or an unverified cell boundary.
    edits = mask_edits(old,current,vault)[page]
    def inverse(spans):
        intervals = []
        source_pos = current_pos = 0
        for a,b,tag in edits:
            length = a-source_pos
            intervals.append((current_pos,current_pos+length,source_pos))
            current_pos += length+len(tag)
            source_pos = b
        intervals.append((current_pos,len(current[page]),source_pos))
        mapped = []
        for a,b in spans:
            for x,y,z in intervals:
                if x<=a<b<=y:
                    lo,hi = z+a-x,z+b-x
                    if old[page][lo:hi]==current[page][a:b]:
                        mapped.append((lo,hi))
                    break
        return _checked_ranges(mapped,old[page])
    source_blue = inverse(blue)
    source_orange = _checked_ranges(source_orange+inverse(current_orange),old[page])
    return source_blue,source_orange,blue,current_orange


def exact_image_hints(pdf_page,text,blue,orange):
    """Лишь уникальные буквальные совпадения с подтверждённым PDF-текстом.

    PDF search может нормализовать регистр/переносы: прямоугольник принимаем
    только при единственном совпадении и точном чтении текста внутри него.
    Никаких координат по приблизительному совпадению.
    """
    result = []
    for spans,color in ((blue,"#B9DEFF"),(orange,"#FFA747")):
        for a,b in spans[:100]:
            value = text[a:b]
            if not value.strip() or len(value)>300 or any(c in value for c in "\r\n\u2028\u2029"):
                continue
            if text.count(value)!=1:
                continue
            try:
                rects = pdf_page.search_for(value)
                if len(rects)==1 and pdf_page.get_textbox(rects[0])==value:
                    rect = rects[0]
                    if not rect.is_empty and not rect.is_infinite:
                        result.append((rect,color))
            except (RuntimeError,ValueError,TypeError):
                continue
    return result


class OriginalPageView(QWidget):
    """Масштабируется из исходных PDF-байтов, без записи файлов и сети.

    Ограничение длинной стороны изображения защищает память. При неудачной
    попытке зума сохраняется последний достоверно отрисованный оригинал.
    """
    def __init__(self,data,page,parent=None):
        super().__init__(parent)
        import fitz
        self._data = data
        self._page = page
        with fitz.open(stream=data,filetype="pdf") as doc:
            rect = doc[page].rect
            self._w,self._h = rect.width,rect.height
        longest = max(self._w,self._h)
        if not (0 < min(self._w,self._h) <= longest < 100000):
            raise EngineIssue("Неподдерживаемый размер страницы PDF.")
        self._maximum = min(4.0,4800.0/longest)
        self._minimum = min(0.10,self._maximum)
        self._scale = 0.0
        self._mode = "width"
        self._hint_text = ""
        self._hint_blue = ()
        self._hint_orange = ()
        self._hint_count = 0

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0,0,0,0)
        bar = QHBoxLayout()
        self.minus = QPushButton("−")
        self.minus.setObjectName("geometry_zoom_out")
        self.minus.setToolTip("Уменьшить оригинал")
        self.plus = QPushButton("+")
        self.plus.setObjectName("geometry_zoom_in")
        self.plus.setToolTip("Увеличить оригинал")
        self.percent = QLabel()
        self.percent.setObjectName("geometry_zoom_percent")
        self.width_button = QPushButton("По ширине")
        self.width_button.setObjectName("geometry_fit_width")
        self.page_button = QPushButton("Вся страница")
        self.page_button.setObjectName("geometry_fit_page")
        for control in (self.minus,self.percent,self.plus,self.width_button,self.page_button):
            bar.addWidget(control)
        bar.addStretch(1)
        layout.addLayout(bar)

        self.image = QLabel()
        self.image.setObjectName("geometry_original_image")
        self.image.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
        self.scroll = QScrollArea()
        self.scroll.setObjectName("geometry_original_scroll")
        self.scroll.setWidget(self.image)
        self.scroll.setWidgetResizable(False)
        self.scroll.setAlignment(Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop)
        self.scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
        layout.addWidget(self.scroll,1)
        self.notice = _label("")
        self.notice.hide()
        layout.addWidget(self.notice)
        self.timer = QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self._fit)
        self.scroll.viewport().installEventFilter(self)
        self.minus.clicked.connect(lambda: self._manual(self._scale/1.25))
        self.plus.clicked.connect(lambda: self._manual(self._scale*1.25))
        self.width_button.clicked.connect(lambda: self._set_fit("width"))
        self.page_button.clicked.connect(lambda: self._set_fit("page"))
        # Первая отрисовка обязательна: ошибку не превращаем в разрешение
        # подтверждать страницу без видимого оригинала.
        self._render(min(1.0,self._maximum))
        self.timer.start(0)

    def eventFilter(self,obj,event):
        if obj is self.scroll.viewport() and event.type()==QEvent.Type.Resize and self._mode!="manual":
            self.timer.start(80)
        return super().eventFilter(obj,event)

    def _render(self,scale,*,force=False):
        import fitz
        scale = max(self._minimum,min(self._maximum,scale))
        if not force and abs(scale-self._scale)<0.0001:
            return
        with fitz.open(stream=self._data,filetype="pdf") as doc:
            pdf_page = doc[self._page]
            matrix = fitz.Matrix(scale,scale)
            pix = pdf_page.get_pixmap(matrix=matrix,alpha=False)
            image = QPixmap()
            if not image.loadFromData(pix.tobytes("png"),"PNG"):
                raise EngineIssue("Не удалось показать исходную страницу PDF.")
            hints = exact_image_hints(pdf_page,self._hint_text,self._hint_blue,self._hint_orange)
            painter = QPainter(image)
            try:
                for rect,color in hints:
                    box = rect * pdf_page.rotation_matrix * matrix
                    ink = QColor(color)
                    ink.setAlpha(100)
                    painter.fillRect(QRectF(box.x0-pix.x,box.y0-pix.y,box.width,box.height),ink)
            finally:
                painter.end()
            self._hint_count = len(hints)
        self.image.setPixmap(image)
        self.image.setFixedSize(image.size())
        self._scale = scale
        self.percent.setText(f"{scale*100:.0f} %")
        self.minus.setEnabled(scale>self._minimum+0.0001)
        self.plus.setEnabled(scale<self._maximum-0.0001)
        self.notice.hide()

    def set_hints(self,text,blue,orange):
        self._hint_text,self._hint_blue,self._hint_orange = text,tuple(blue),tuple(orange)
        self._render(self._scale,force=True)

    def _try_render(self,scale):
        try:
            self._render(scale)
        except Exception:
            self.notice.setText("Не удалось изменить масштаб. Показан предыдущий масштаб оригинала.")
            self.notice.show()

    def _manual(self,scale):
        self._mode = "manual"
        self.timer.stop()
        self._try_render(scale)

    def _set_fit(self,mode):
        self._mode = mode
        self.timer.stop()
        self._fit()

    def _fit(self):
        if self._mode == "manual":
            return
        size = self.scroll.viewport().size()
        if size.width() < 30 or size.height() < 30:
            return
        scale = (size.width()-4)/self._w
        if self._mode == "page":
            scale = min(scale,(size.height()-4)/self._h)
        self._try_render(scale)


def geometry_dialog(parent, result, old, current, vault, data, page, *, issues=(), apply_mask=None):
    """Все правки сохраняются в открытом окне. Подтверждение — отдельно."""
    dlg = QDialog(parent)
    dlg.setObjectName("address_geometry_dialog")
    dlg.setWindowTitle(f"Проверка адресов — страница {page+1} из {len(old)}")
    dlg.resize(1180,800)
    layout = QVBoxLayout(dlg)
    layout.addWidget(_label(
        f"Зачем это нужно: программа не смогла автоматически подтвердить, что на странице {page+1} не осталось открытых адресов. "
        "Это не обязательно ошибка обезличивания.", "geometry_purpose"))
    layout.addWidget(_label(
        "1. Слева найдите адреса в оригинале. 2. Справа проверьте, что вместо них стоят псевдонимы. "
        "3. Если нашли открытые данные, выделите их справа и нажмите «Обезличить выделенное». "
        "Если все адреса скрыты или адресов нет, подтвердите проверку всей страницы.", "geometry_steps"))
    notice = _label("","geometry_state")
    layout.addWidget(notice)
    hints_label = _label("","geometry_no_hint")
    layout.addWidget(hints_label)
    split = QSplitter(Qt.Orientation.Horizontal)
    split.setChildrenCollapsible(False)
    left = QWidget()
    left_layout = QVBoxLayout(left)
    left_layout.setContentsMargins(0,0,0,0)
    left_layout.addWidget(_label(f"СЛЕВА: оригинал, страница {page+1} (до обезличивания)"))
    original_tabs = QTabWidget()
    original_view = OriginalPageView(data,page)
    original_tabs.addTab(original_view,"Изображение PDF")
    source_view = _plain(old[page],(),"geometry_source_text")
    original_tabs.addTab(source_view,"Текст оригинала")
    left_layout.addWidget(original_tabs,1)
    split.addWidget(left)
    right = QWidget()
    right_layout = QVBoxLayout(right)
    right_layout.setContentsMargins(0,0,0,0)
    right_layout.addWidget(_label(f"СПРАВА: текст страницы {page+1} после обезличивания"))
    current_view = _plain(current[page],(),"geometry_masked_text")
    right_layout.addWidget(current_view,1)
    transfer = QPushButton("Обезличить выделенное")
    transfer.setObjectName("geometry_transfer_selection")
    transfer.setEnabled(False)
    transfer.setToolTip("Сразу скрыть выбранные данные и все точные совпадения в документе; сохранить в проекте.")
    right_layout.addWidget(transfer)
    selection_note = _label("Выделите только данные, которые нужно скрыть.","geometry_selection_note")
    right_layout.addWidget(selection_note)
    action_status = _label("","geometry_action_status")
    right_layout.addWidget(action_status)
    split.addWidget(right)
    split.setSizes([570,570])
    layout.addWidget(split,1)

    check_panel = QWidget()
    checks_layout = QVBoxLayout(check_panel)
    checks_layout.setContentsMargins(0,0,0,0)
    layout.addWidget(check_panel)
    boxes = []
    whole = QCheckBox("Проверил всю страницу: открытых адресов нет")
    whole.setObjectName("geometry_whole_page")
    layout.addWidget(whole)
    layout.addWidget(_label("Если не уверены, вернитесь без подтверждения. Проверка адресов не отменяет другие предупреждения и не разрешает отправку документа в нейросеть."))
    buttons = QHBoxLayout()
    buttons.addStretch(1)
    close = QPushButton("Вернуться без подтверждения")
    close.clicked.connect(dlg.reject)
    buttons.addWidget(close)
    confirm = QPushButton("Подтвердить проверку страницы")
    confirm.setObjectName("geometry_confirm_page")
    confirm.setEnabled(False)
    confirm.clicked.connect(dlg.accept)
    buttons.addWidget(confirm)
    layout.addLayout(buttons)
    healthy = True

    def refresh_confirm():
        confirm.setEnabled(healthy and result.can_confirm and whole.isChecked()
                           and all(box.isChecked() for _,box in boxes))

    def show_review():
        blue_source,orange_source,blue,orange = page_hints(result,old,current,vault,page,issues)
        _show_text(source_view,old[page],blue_source,orange_source)
        scroll = current_view.verticalScrollBar().value()
        _show_text(current_view,current[page],blue,orange)
        current_view.verticalScrollBar().setValue(scroll)
        original_view.set_hints(old[page],blue_source,orange_source)
        prefix = ("Точное место адреса неизвестно: проверьте всю страницу. " if not orange_source and not orange else
                  "Оранжевый — спорные адресные фрагменты. ")
        hints_label.setText(prefix + "Голубой — другие обнаруженные подозрения. Серый — ваш выбор. "
                            "Подсветка в оригинале только при точном совпадении; остальные подсказки — в текстовых панелях.")
        notice.setText(STATE_TEXT.get(result.state,STATE_TEXT["unavailable"]))
        # После любой новой замены предыдущая классификация не действует.
        while checks_layout.count():
            item=checks_layout.takeAt(0)
            if item.widget() is not None:
                item.widget().hide()
                item.widget().deleteLater()
        boxes.clear()
        whole.setChecked(False)
        whole.setVisible(result.can_confirm)
        confirm.setVisible(result.can_confirm)
        if result.can_confirm:
            if not result.review_id:
                raise EngineIssue("Движок не выдал идентификатор проверки.")
            ranges = _checked_ranges(result.open_boundary_ranges,old[page])
            if ranges:
                checks_layout.addWidget(_label("Проверьте каждый фрагмент ниже: отмечайте только то, что точно не относится к адресу."))
                scroll_area = QScrollArea()
                scroll_area.setWidgetResizable(True)
                scroll_area.setMaximumHeight(150)
                body = QWidget()
                checks = QVBoxLayout(body)
                for i,(a,b) in enumerate(ranges):
                    checks.addWidget(_label(old[page][a:b]))
                    box = QCheckBox(f"Фрагмент {i+1}: это не адресные данные")
                    box.setObjectName(f"geometry_non_address_{i}")
                    checks.addWidget(box)
                    boxes.append(((a,b),box))
                    box.toggled.connect(refresh_confirm)
                scroll_area.setWidget(body)
                checks_layout.addWidget(scroll_area)
        else:
            checks_layout.addWidget(_label("Подтверждение пока недоступно. Устраните указанные проблемы."))
        refresh_confirm()

    def selected_span():
        c = current_view.textCursor()
        a,b = c.selectionStart(),c.selectionEnd()
        raw = current[page]
        shown = current_view.toPlainText()
        value = raw_selection(raw,shown,a,b)
        if not value.strip() or len(value)>300:
            raise ValueError("Выделите только нужный открытый текст (до 300 символов).")
        start = len(raw_selection(raw,shown,0,a)) if a else 0
        end = start+len(value)
        offset = sum(len(u)+1 for u in current[:page])
        kind = "manual:pdf-cell" if any(c in value for c in "\r\n\u2028\u2029") else "manual:selection"
        spans = _candidate_spans("\n".join(current),kind,value,
                                 legacy=vault.meta.get("adapter") not in CURRENT_ADAPTERS)
        if (offset+start,offset+end) not in spans:
            raise ValueError("Выделите целое значение, не часть слова или псевдонима.")
        return PageSelection(page,start,end),len(spans)

    def refresh_transfer():
        if not healthy or apply_mask is None:
            transfer.setEnabled(False)
            return
        try:
            _,count = selected_span()
            selection_note.setText(f"Будут скрыты все точные совпадения в документе: {count}. Решение сохранится сразу.")
            transfer.setEnabled(True)
        except (EngineIssue,ValueError,TypeError):
            transfer.setEnabled(False)
            selection_note.setText("Выделите целое открытое значение (до 300 символов), не псевдоним.")

    def mask_here():
        nonlocal result,old,current,vault,data,issues,healthy
        if not healthy or apply_mask is None:
            return
        try:
            selected,count = selected_span()
        except (EngineIssue,ValueError,TypeError):
            refresh_transfer()
            return
        transfer.setEnabled(False)
        try:
            # Callback checks and prepares the new snapshot BEFORE committing.
            fresh = apply_mask(selected)
        except (EngineIssue,ValueError) as exc:
            action_status.setText(str(exc))
            refresh_transfer()
            return
        except Exception:
            action_status.setText("Не удалось сохранить замену. Обновите просмотр и проверьте проект.")
            healthy = False
            refresh_transfer()
            refresh_confirm()
            return
        try:
            result,old,current,vault,data,issues = fresh
            show_review()
            action_status.setText(f"Обезличено совпадений: {count}. Результат сохранён; можно продолжить проверку страницы.")
            refresh_transfer()
        except Exception:
            # The write already succeeded. Never confirm a stale visual snapshot.
            healthy = False
            action_status.setText("Замена сохранена, но обновить окно не удалось. Закройте его и откройте проверку заново.")
            current_view.clear()
            current_view.setEnabled(False)
            refresh_transfer()
            refresh_confirm()

    whole.toggled.connect(refresh_confirm)
    current_view.selectionChanged.connect(refresh_transfer)
    transfer.clicked.connect(mask_here)
    show_review()
    refresh_transfer()
    outcome = dlg.exec()
    if (outcome != QDialog.DialogCode.Accepted or not healthy or not result.can_confirm
            or not whole.isChecked() or not all(box.isChecked() for _,box in boxes)):
        return None
    return tuple(span for span,box in boxes if box.isChecked())

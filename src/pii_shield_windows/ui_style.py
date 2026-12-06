"""Локальная компоновка, пиктограммы и подсказки. Без внешних ресурсов."""
from html import escape
import textwrap
from pathlib import Path
from PySide6.QtCore import Qt, QObject, QEvent, QSize, QRectF
from PySide6.QtGui import QIcon, QPainter, QPen, QColor, QPixmap, QFont
from PySide6.QtWidgets import QApplication, QPushButton, QStyle, QStyleOptionButton, QStylePainter, QToolTip, QWidget
from .dialog_sizing import available_area

NAVY = "#000080"
BLUE = "#B9DEFF"
PASTE_BORDER = "#599ECD"  # цвет существующей рамки drag-and-drop
FORMATS = {".txt", ".md", ".csv", ".docx", ".pdf", ".xlsx"}

# Собственные простые пиктограммы, не требуют шрифтов символов, файлов или сети.
# Один смысл — одна форма для всех секций.
GLYPHS = {
    "Создать":"plus", "+":"zoom-in", "−":"zoom-out", "-":"zoom-out",
    "Сохранить":"save", "Переименовать":"edit", "Редактировать текст":"edit",
    "Удалить":"trash", "Очистить":"clear", "Отмена":"undo", "Отмена решения":"undo",
    "Отменить последнее":"undo", "Добавить":"add-file", "Вставить":"paste",
    "Открыть":"search", "Открыть файл":"search", "Проверить ФИО":"person",
    "Проверить возврат":"check", "Проверить обратимость":"check",
    "Просмотр":"eye", "Просмотр в отдельном окне":"search", "Подробности":"search", "Показать оформление":"eye",
    "Копировать":"copy", "Объединить объекты":"merge", "Сброс":"x",
}


def icon_for(name):
    kind = GLYPHS.get(name,"file")
    px = QPixmap(32,32)
    px.fill(Qt.GlobalColor.transparent)
    p = QPainter(px)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setPen(QPen(QColor(NAVY),2.1,Qt.PenStyle.SolidLine,Qt.PenCapStyle.RoundCap,Qt.PenJoinStyle.RoundJoin))
    def line(x,y,a,b): p.drawLine(x,y,a,b)
    def rect(x,y,w,h): p.drawRoundedRect(QRectF(x,y,w,h),2,2)
    def circle(x,y,w,h): p.drawEllipse(QRectF(x,y,w,h))
    def plus(x,y): line(x-5,y,x+5,y); line(x,y-5,x,y+5)
    def check(x,y): line(x-5,y,x-1,y+4); line(x-1,y+4,x+7,y-5)
    def sheet(): rect(7,4,18,24); line(11,10,21,10); line(11,14,21,14)
    if kind == "plus": plus(16,16)
    elif kind in {"zoom-in","zoom-out","search"}:
        circle(4,4,18,18); line(20,20,28,28)
        if kind!="search": line(9,13,17,13)
        if kind=="zoom-in": line(13,9,13,17)
    elif kind=="save":
        rect(5,5,22,22); rect(10,5,11,8); rect(10,19,12,8)
    elif kind=="edit":
        rect(4,8,17,20); line(13,19,25,7); line(16,22,28,10); line(25,7,28,10); line(13,19,12,23); line(12,23,16,22)
    elif kind=="trash":
        line(6,8,26,8); rect(9,10,14,17); line(12,5,20,5); line(14,14,14,23); line(18,14,18,23)
    elif kind=="clear":
        rect(5,5,22,22); line(10,10,22,22); line(22,10,10,22)
    elif kind=="x":
        line(8,8,24,24); line(24,8,8,24)
    elif kind in {"undo","reset"}:
        p.drawArc(QRectF(6,8,21,18),-80*16,245*16)
        line(5,7,5,16); line(5,16,14,16)
    elif kind=="add-file":
        sheet(); plus(21,22)
    elif kind=="paste":
        rect(7,7,19,21); rect(11,4,11,6); line(11,15,22,15); line(11,20,22,20)
    elif kind=="open":
        line(4,25,4,8); line(4,8,13,8); line(13,8,16,12); line(16,12,27,12); line(27,12,23,25); line(23,25,4,25); line(4,25,9,15); line(9,15,28,15)
    elif kind=="person":
        circle(10,4,10,10); p.drawArc(QRectF(5,15,20,17),0,180*16); check(23,23)
    elif kind=="check":
        circle(4,4,24,24); check(15,16)
    elif kind=="eye":
        p.drawArc(QRectF(3,8,26,16),0,180*16); p.drawArc(QRectF(3,8,26,16),180*16,180*16); circle(12,12,8,8)
    elif kind=="copy":
        rect(5,4,16,20); rect(11,9,16,20)
    elif kind=="merge":
        line(5,6,12,6); line(5,26,12,26); line(12,6,20,16); line(12,26,20,16); line(20,16,28,16); line(24,12,28,16); line(28,16,24,20)
    else: sheet()
    p.end()
    return QIcon(px)


class IconButton(QPushButton):
    """Текст команды остаётся для accessibility, справки и старых тестов."""
    def enable_icon(self):
        self.setProperty("icon_only", True)
        self.setIcon(icon_for(self.text()))
        self.setAccessibleName(self.text())
        side = 14 if self.property("compact_icon") else 21
        self.setIconSize(QSize(side,side))
        self.updateGeometry()

    def setText(self, text):
        super().setText(text)
        if self.property("icon_only"):
            self.enable_icon()

    def sizeHint(self):
        if self.property("icon_only"):
            if self.property("compact_icon"):
                size = max(20,self.fontMetrics().height()+4)
            else:
                size = max(29,self.fontMetrics().height()+10)
            return QSize(size,size)
        return super().sizeHint()

    def minimumSizeHint(self):
        return self.sizeHint() if self.property("icon_only") else super().minimumSizeHint()

    def paintEvent(self, event):
        if not self.property("icon_only"):
            return super().paintEvent(event)
        opt = QStyleOptionButton()
        self.initStyleOption(opt)
        opt.text = ""
        painter = QStylePainter(self)
        painter.drawControl(QStyle.ControlElement.CE_PushButton,opt)


def tooltip(button, name, description):
    button.setToolTip(name + ": " + description.rstrip().rstrip("."))
    button.setAccessibleName(name)


def heading(label, base_points=None):
    label.setProperty("section_heading",True)
    font = QFont(QApplication.font())
    font.setPointSize((base_points if base_points is not None else max(8,font.pointSize()))+2)
    label.setFont(font)
    label.setStyleSheet("color: " + NAVY + ";")


def wrap_tooltip(text, width, font_metrics, max_lines=32):
    # Plain text, explicit line breaks, including long paths without spaces.
    lines = []
    for para in text.rstrip().rstrip(".").splitlines():
        current = ""
        for word in para.split(" "):
            proposal = (current+" "+word).strip()
            if font_metrics.horizontalAdvance(proposal) <= width:
                current = proposal
                continue
            if current: lines.append(current)
            current = ""
            for ch in word:
                if current and font_metrics.horizontalAdvance(current+ch)>width:
                    lines.append(current)
                    current = ""
                current += ch
        lines.append(current)
    if len(lines)>max_lines:
        lines = lines[:max_lines-1]+["…"]
    return "<qt>" + "<br>".join(escape(x) for x in lines) + "</qt>"


class TooltipSizing(QObject):
    def eventFilter(self,obj,event):
        if event.type()==QEvent.Type.ToolTip and isinstance(obj,QWidget):
            text = obj.toolTip()
            if text:
                area = available_area(obj)
                width = max(100,min(440,area.width()-36))
                metrics = obj.fontMetrics()
                lines = max(2,min(32,(area.height()-48)//max(1,metrics.lineSpacing())))
                QToolTip.showText(event.globalPos(),wrap_tooltip(text,width,metrics,lines),obj)
                return True
        return False


def install_tooltips():
    app = QApplication.instance()
    if not getattr(app,"_pii_tooltip_sizing",None):
        app._pii_tooltip_sizing = TooltipSizing(app)
        app.installEventFilter(app._pii_tooltip_sizing)


def paint_paste_focus(pane):
    """Рамка поверх штатной границы: не меняет stylesheet и геометрию."""
    if pane.property("paste_focus_active"):
        painter = QPainter(pane)
        painter.setPen(QPen(QColor(PASTE_BORDER), 3))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawRect(QRectF(pane.rect()).adjusted(1.5, 1.5, -1.5, -1.5))
        painter.end()


class PasteFocusHighlight(QObject):
    """Только фактический получатель Ctrl+V; поиск и команды не перехватываем."""
    def __init__(self, owner, source, answer, editor, rich):
        super().__init__(owner)
        self.source = source
        self.answer = answer
        self.editor = editor
        self.rich = rich
        self.targets = ((source, (source.objects,)),
                        (answer, tuple(x for x in (answer.objects, editor, rich) if x is not None)))
        self.passive = {}
        for pane, _ in self.targets:
            # Щелчки по пустой части рамки, заголовку или строке состояния
            # переводят фокус на рабочее содержимое. Кнопки, поиск,
            # splitter и другие интерактивные элементы не трогаем.
            for widget in (pane, getattr(pane, "heading_label", None),
                           getattr(pane, "origin_label", None), pane.status, pane.status.label):
                if widget is not None:
                    self.passive[widget] = pane
                    widget.installEventFilter(self)
        app = QApplication.instance()
        app.focusChanged.connect(self.focus_changed)
        self.focus_changed(None, app.focusWidget())

    def focus_changed(self, old, current):
        for pane, targets in self.targets:
            active = (current is not None and current.window() is pane.window()
                      and any(current is target or current is target.viewport()
                              for target in targets))
            if bool(pane.property("paste_focus_active")) != active:
                pane.setProperty("paste_focus_active", active)
                pane.update()

    def select_pane(self, pane, reason):
        target = pane.objects
        if pane is self.answer:
            if self.editor.isVisibleTo(pane):
                target = self.editor
            elif self.rich is not None and self.rich.isVisibleTo(pane):
                target = self.rich
        if target.isEnabled() and target.isVisibleTo(pane):
            target.setFocus(reason)

    def eventFilter(self, obj, event):
        if (event.type() == QEvent.Type.MouseButtonPress
                and event.button() == Qt.MouseButton.LeftButton and obj in self.passive):
            self.select_pane(self.passive[obj], Qt.FocusReason.MouseFocusReason)
        return False


class DropHighlight(QObject):
    """Вся панель реагирует на один поддерживаемый локальный файл."""
    def __init__(self,pane,consumer):
        super().__init__(pane)
        self.pane = pane
        self.consumer = consumer
        self.original = pane.styleSheet()
        pane.setObjectName("drop_area_"+str(id(pane)))
        for widget in [pane]+pane.findChildren(QWidget):
            # Включаем drop на всей области, но текстовые события остаются
            # у прежних обработчиков. Файлы не попадают в поле Markdown.
            widget.setAcceptDrops(True)
            widget.installEventFilter(self)

    def set_active(self,active):
        if self.pane.property("file_drag_active")==active:
            return
        self.pane.setProperty("file_drag_active",active)
        style = ("QGroupBox#" + self.pane.objectName() +
                 " {border: 2px solid " + PASTE_BORDER + "; background: #E8F4FF;}")
        self.pane.setStyleSheet(self.original + ("\n"+style if active else ""))

    def eventFilter(self,obj,event):
        kind=event.type()
        if kind==QEvent.Type.DragLeave:
            self.set_active(False)
            return False
        if kind not in {QEvent.Type.DragEnter,QEvent.Type.DragMove,QEvent.Type.Drop}:
            return False
        mime=event.mimeData()
        if not mime.hasUrls():
            self.set_active(False)
            return False
        urls=mime.urls()
        valid=(len(urls)==1 and urls[0].isLocalFile() and
               Path(urls[0].toLocalFile()).suffix.lower() in FORMATS and
               Path(urls[0].toLocalFile()).is_file())
        if kind==QEvent.Type.Drop:
            self.set_active(False)
            if valid:
                self.consumer(mime)
                event.acceptProposedAction()
            else: event.ignore()
        else:
            self.set_active(valid)
            if valid: event.acceptProposedAction()
            else: event.ignore()
        return True

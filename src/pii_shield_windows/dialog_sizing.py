"""Общие размеры диалогов в логических пикселях Qt, без привязки к DPI."""
from PySide6.QtCore import QObject, QEvent, QRect, Qt, QTimer
from PySide6.QtGui import QTextOption
from PySide6.QtWidgets import (
    QApplication, QComboBox, QDialog, QFileDialog, QInputDialog,
    QLabel, QMessageBox, QPlainTextEdit, QSizePolicy, QGridLayout,
)


def available_area(widget=None):
    """Рабочая область монитора родительского окна, без панели задач."""
    app = QApplication.instance()
    parent = widget.parentWidget() if widget is not None else None
    screen = parent.window().screen() if parent is not None else (
        widget.screen() if widget is not None else None)
    screen = screen or app.primaryScreen()
    rect = QRect(screen.availableGeometry())
    margin = min(20, max(0, min(rect.width(), rect.height()) // 30))
    return rect.adjusted(margin, margin, -margin, -margin)


def prompt_width(area):
    return min(640, area.width())


def _wrap_label(label, width):
    label.setWordWrap(True)
    label.setMinimumWidth(0)
    label.setMaximumWidth(width)
    label.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)


def _prepare_input(dialog, area):
    cap = prompt_width(area)
    if dialog.textEchoMode().name == "Password" and not dialog.property("password_font_set"):
        font = dialog.font()
        font.setPointSize(max(8,font.pointSize())+2)
        dialog.setFont(font)
        dialog.setProperty("password_font_set",True)
    width = max(120, cap - 52)
    # QInputDialog.getText/getItem создают обычный QLabel без переноса.
    # Его minimumSizeHint иначе равен длине всей строки.
    label = next((x for x in dialog.findChildren(QLabel)
                  if x.text() and not x.isHidden()), None)
    if label is not None:
        _wrap_label(label, width)
        label.setTextFormat(Qt.TextFormat.PlainText)
        if label.fontMetrics().horizontalAdvance(label.text()) > width or "\n" in label.text():
            label.setFixedWidth(width)
            height = label.heightForWidth(width)
            if height > area.height() * 0.48 and dialog.layout() is not None:
                # Полный текст остаётся доступен, даже если отчёт очень длинный.
                viewer = QPlainTextEdit(dialog)
                viewer.setObjectName("long_dialog_prompt")
                viewer.setReadOnly(True)
                viewer.setPlainText(label.text())
                viewer.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
                viewer.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
                viewer.setFixedHeight(max(80, int(area.height() * 0.48)))
                viewer.setMaximumWidth(width)
                dialog.layout().replaceWidget(label, viewer)
                label.hide()
            else:
                label.setMinimumHeight(max(0, height))
    for combo in dialog.findChildren(QComboBox):
        combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        combo.setMinimumContentsLength(12)
        combo.setMinimumWidth(0)
        combo.setMaximumWidth(width)
        combo.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        combo.view().setTextElideMode(Qt.TextElideMode.ElideRight)
        combo.view().setMaximumWidth(cap)
        for i in range(combo.count()):
            combo.setItemData(i, combo.itemText(i), Qt.ItemDataRole.ToolTipRole)


def _prepare_message(dialog, area):
    # Не интерпретируем пользовательские значения в предупреждении как HTML.
    dialog.setTextFormat(Qt.TextFormat.PlainText)
    width = max(120, prompt_width(area) - 100)
    for label in dialog.findChildren(QLabel):
        if label.text() and not label.property("_scroll_replaced"):
            _wrap_label(label, width)
            if label.fontMetrics().horizontalAdvance(label.text()) > width:
                label.setFixedWidth(width)
            height = label.heightForWidth(width)
            if height > area.height()*0.55 and dialog.layout() is not None:
                viewer = QPlainTextEdit(dialog)
                viewer.setObjectName("long_message_prompt")
                viewer.setReadOnly(True)
                viewer.setPlainText(label.text())
                viewer.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
                viewer.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
                viewer.setFixedHeight(max(80,int(area.height()*0.55)))
                viewer.setMaximumWidth(width)
                dialog.layout().replaceWidget(label,viewer)
                label.setProperty("_scroll_replaced",True)
                label.hide()


def fit_dialog(dialog):
    """Первая геометрия окна и центрирование; не мешаем ручному resize."""
    area = available_area(dialog)
    prompt = isinstance(dialog, (QInputDialog, QMessageBox))
    cap = prompt_width(area) if prompt else area.width()
    if isinstance(dialog, QInputDialog):
        _prepare_input(dialog, area)
    elif isinstance(dialog, QMessageBox):
        _prepare_message(dialog, area)
    if prompt:
        dialog.setMinimumSize(0, 0)
        dialog.setMaximumSize(cap, area.height())
        layout = dialog.layout()
        if layout is not None:
            layout.invalidate()
            layout.activate()
        hint = dialog.sizeHint()
        width = min(cap, max(min(380, cap), hint.width()))
        height = hint.height()
        if layout is not None and layout.hasHeightForWidth():
            height = max(height, layout.totalHeightForWidth(width))
        dialog.resize(width, min(area.height(), max(100, height)))
    else:
        # Большие просмотры сохраняют возможность разворачивания окна.
        dialog.resize(min(dialog.width(), area.width()), min(dialog.height(), area.height()))
    parent = dialog.parentWidget()
    center = parent.window().frameGeometry().center() if parent is not None else area.center()
    frame = dialog.frameGeometry()
    x = max(area.left(), min(center.x() - frame.width() // 2, area.right() - frame.width() + 1))
    y = max(area.top(), min(center.y() - frame.height() // 2, area.bottom() - frame.height() + 1))
    dialog.move(x, y)


class DialogSizing(QObject):
    def eventFilter(self, obj, event):
        if not isinstance(obj, QDialog) or isinstance(obj, QFileDialog):
            return False
        if event.type() == QEvent.Type.Polish:
            if isinstance(obj, QMessageBox):
                obj.setOption(QMessageBox.Option.DontUseNativeDialog, True)
            if isinstance(obj, QInputDialog):
                _prepare_input(obj, available_area(obj))
        elif event.type() == QEvent.Type.Show and not obj.property("_pii_sized"):
            obj.setProperty("_pii_sized", True)
            fit_dialog(obj)
            # После завершения внутренней раскладки Qt проверяем позицию ещё
            # раз. Контекст QObject отменяет callback при закрытии диалога.
            QTimer.singleShot(0, obj, lambda: fit_dialog(obj) if obj.isVisible() else None)
        return False


def install_dialog_sizing(app=None):
    app = app or QApplication.instance()
    if app is None:
        return
    if not getattr(app, "_pii_dialog_sizing", None):
        app._pii_dialog_sizing = DialogSizing(app)
        app.installEventFilter(app._pii_dialog_sizing)


class DialogButtons(QGridLayout):
    """Ряды кнопок предпросмотра вместо бесконечной горизонтальной строки."""
    def __init__(self, dialog):
        super().__init__()
        self.columns = 2 if available_area(dialog).width() < 1000 else 3
        self._count = 0

    def addWidget(self, widget):
        row, col = divmod(self._count, self.columns)
        self._count += 1
        super().addWidget(widget, row, col)
        self.setColumnStretch(col, 1)

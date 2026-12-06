"""Плавающие команды поверх поля ответа, без отдельной строки."""
from PySide6.QtCore import QEvent, QPoint, QTimer
from PySide6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QStyle


class FloatingAnswerPanel(QWidget):
    """Стек занимает всю панель; кнопки остаются неподвижны при прокрутке.

    В главном окне справа резервируется узкая полоса viewport.
    В расширенном окне используется наложение одной кнопки в углу,
    без резервирования ширины. Полоса прокрутки остаётся доступной.
    Панель целиком переносится в модальное окно без второго редактора.
    """
    def __init__(self, stack, parent=None):
        super().__init__(parent)
        self.stack = stack
        self.expanded = False
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0,0,0,0)
        layout.setSpacing(0)
        layout.addWidget(stack,1)
        self.toolbar = QWidget(self)
        self.toolbar.setObjectName("floating_answer_toolbar")
        self.tools = QHBoxLayout(self.toolbar)
        self.tools.setContentsMargins(0,0,0,0)
        self.tools.setSpacing(3)
        self._layout_timer = QTimer(self)
        self._layout_timer.setSingleShot(True)
        self._layout_timer.timeout.connect(self.reposition)
        stack.currentChanged.connect(self._queue_layout)
        for i in range(stack.count()):
            view = stack.widget(i)
            view.viewport().installEventFilter(self)
            view.verticalScrollBar().installEventFilter(self)
        self.toolbar.installEventFilter(self)

    def set_expanded(self, expanded):
        self.expanded = bool(expanded)
        self.reposition()
        self._queue_layout()

    def add_button(self, button):
        self.tools.addWidget(button)
        button.installEventFilter(self)
        self._queue_layout()

    def _queue_layout(self, *_):
        if not self._layout_timer.isActive():
            self._layout_timer.start(0)

    def eventFilter(self,obj,event):
        if event.type() in {QEvent.Type.Resize,QEvent.Type.Show,QEvent.Type.Hide,
                           QEvent.Type.LayoutRequest,QEvent.Type.FontChange,
                           QEvent.Type.StyleChange}:
            self._queue_layout()
        return super().eventFilter(obj,event)

    def resizeEvent(self,event):
        super().resizeEvent(event)
        self._queue_layout()

    def showEvent(self,event):
        super().showEvent(event)
        self._queue_layout()

    def reposition(self):
        view = self.stack.currentWidget()
        if view is None:
            return
        self.tools.activate()
        self.toolbar.adjustSize()
        gap = 4
        width = self.toolbar.width()
        # В большом окне кнопка накладывается на небольшой участок
        # верхнего угла, а не отнимает полосу по всей высоте.
        reserve = 0 if self.expanded else width + 2*gap
        # Не менять документ или его HTML: только экранная геометрия.
        for i in range(self.stack.count()):
            child = self.stack.widget(i)
            if child.viewportMargins().right() != reserve:
                child.setViewportMargins(0,0,reserve,0)
        viewport = view.viewport()
        origin = viewport.mapTo(self,QPoint(0,0))
        x = origin.x() + viewport.width() + gap
        if self.expanded:
            x = origin.x() + viewport.width() - width - gap
        y = origin.y() + gap
        self.toolbar.move(max(0,x),max(0,y))
        self.toolbar.raise_()

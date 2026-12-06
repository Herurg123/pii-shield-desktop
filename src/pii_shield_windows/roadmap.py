"""Шапка с геометрически квадратными номерами, без ресурсов и HTML."""
from PySide6.QtCore import QRect, QSize, Qt, QEvent
from PySide6.QtGui import QPainter, QColor, QFont
from PySide6.QtWidgets import QWidget, QLabel, QVBoxLayout, QSizePolicy

STEPS = ("Создайте проект", "Загрузите оригинал", "Проверьте обезличивание",
         "Загрузите ответ ИИ", "Сохраните результат")
FORMATS_TEXT = ("Поддерживаемые форматы: Файлы DOCX, PDF, XLSX, CSV, MD, TXT | "
                "PDF — текстовый слой | Текст и HTML из буфера обмена")
WARNING_TEXT = ("Тестовая версия: сложные документы и непроверенные результаты только для локальной проверки. "
                "Не передавайте реальные клиентские данные внешним нейросетям")

class RoadmapLine(QWidget):
    def __init__(self,parent=None):
        super().__init__(parent)
        self.steps=STEPS
        policy=QSizePolicy(QSizePolicy.Policy.Preferred,QSizePolicy.Policy.Preferred)
        policy.setHeightForWidth(True)
        self.setSizePolicy(policy)
        self.setAccessibleName(" → ".join(str(i)+". "+step for i,step in enumerate(STEPS,1)))

    def _positions(self,width):
        fm=self.fontMetrics()
        side=max(16,fm.height()+4)
        gap=max(4,side//4)
        arrow=fm.horizontalAdvance("→")+2*gap
        width=max(side+gap+1,width)
        x=y=0
        row_height=0
        result=[]
        for i,step in enumerate(self.steps,1):
            tail=arrow if i<len(self.steps) else 0
            text_width=min(fm.horizontalAdvance(step)+2,max(1,width-side-gap-tail))
            flags=int(Qt.TextFlag.TextWordWrap | Qt.AlignmentFlag.AlignLeft)
            h=fm.boundingRect(QRect(0,0,text_width,10000),flags,step).height()
            height=max(side,h)
            block=side+gap+text_width+tail
            if x and x+block>width:
                y+=row_height+gap
                x=0
                row_height=0
            badge=QRect(x,y+(height-side)//2,side,side)
            label=QRect(x+side+gap,y,text_width,height)
            after=QRect(label.right()+1,y,tail,height)
            result.append((i,badge,label,after))
            x+=block
            row_height=max(row_height,height)
        return result,y+row_height

    def heightForWidth(self,width):
        return self._positions(width)[1]

    def sizeHint(self):
        fm=self.fontMetrics()
        w=sum(fm.horizontalAdvance(s)+fm.height()+26 for s in STEPS)
        return QSize(w,self.heightForWidth(w))

    def minimumSizeHint(self):
        return QSize(100,self.fontMetrics().height()+4)

    def changeEvent(self,event):
        super().changeEvent(event)
        if event.type()==QEvent.Type.FontChange:
            self.updateGeometry()
            self.update()

    def paintEvent(self,event):
        painter=QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.TextAntialiasing)
        painter.setFont(self.font())
        for i,badge,label,after in self._positions(self.width())[0]:
            painter.fillRect(badge,QColor("#000080"))
            painter.setPen(QColor("#ffffff"))
            painter.drawText(badge,Qt.AlignmentFlag.AlignCenter,str(i))
            painter.setPen(QColor("#4e3200"))
            painter.drawText(label,int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft | Qt.TextFlag.TextWordWrap),self.steps[i-1])
            if i<len(self.steps):
                painter.drawText(after,Qt.AlignmentFlag.AlignCenter,"→")
        painter.end()

class RoadmapBanner(QWidget):
    def __init__(self,parent=None):
        super().__init__(parent)
        self.setObjectName("roadmap_banner")
        self.setStyleSheet("QWidget#roadmap_banner {background:#fff0c9;} QLabel {color:#4e3200;}")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground,True)
        layout=QVBoxLayout(self)
        layout.setContentsMargins(9,8,9,8)
        layout.setSpacing(3)
        self.roadmap=RoadmapLine(self)
        self.formats=QLabel(FORMATS_TEXT,self)
        self.warning=QLabel(WARNING_TEXT,self)
        for label in (self.formats,self.warning):
            label.setWordWrap(True)
            label.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.roadmap)
        layout.addWidget(self.formats)
        layout.addWidget(self.warning)
        self.set_zoom_font(self.font())

    def set_zoom_font(self,font):
        scaled=QFont(font)
        scaled.setBold(True)
        self.setFont(scaled)
        for widget in (self.roadmap,self.formats,self.warning):
            widget.setFont(scaled)
            widget.updateGeometry()
        self.layout().invalidate()
        self.updateGeometry()

"""Локальная справка пяти рабочих областей; без содержимого проектов."""
from PySide6.QtCore import Qt, QEvent, QSize
from PySide6.QtGui import QFont
from PySide6.QtWidgets import QDialog, QLabel, QHBoxLayout, QVBoxLayout, QPushButton, QPlainTextEdit, QSizePolicy, QWidget
from .ui_style import heading, tooltip, BLUE, IconButton

HELP = {
    1: ("Проекты хранятся локально и зашифрованно. Один проект — один исходный документ.",
        {"Создать":"Создаёт отдельный проект с собственными соответствиями.",
         "Переименовать":"Меняет название проекта, не псевдонимы.",
         "Сохранить":"Записывает текущее зашифрованное хранилище. Изменения также сохраняются автоматически.",
         "Удалить":"Удаляет проект и его соответствия после подтверждения.",
         "Отмена":"Отменяет последнее создание, переименование или удаление одного проекта в текущем сеансе. Другие проекты и последующие изменения сохраняются. При конфликте отмена блокируется.",
         "−":"Уменьшает масштаб интерфейса.", "+":"Увеличивает масштаб интерфейса."}),
    2: ("Здесь находится исходник. Добавление или вставка запускают локальное распознавание.",
        {"Добавить":"Выбирает локальный исходный документ.",
         "Вставить":"Принимает текст или форматированный HTML из буфера обмена.",
         "Очистить":"После подтверждения удаляет исходник, локальное хранилище и связанные результаты текущего проекта.",
         "Открыть":"Открывает сохранённый исходный файл в системном приложении.",
         "Проверить ФИО":"Проверяет именительные формы; подтверждённое исправление меняет только nominative после создания зашифрованного архива."}),
    3: ("Здесь показаны псевдонимы и предупреждения. Проверка обратимости не подтверждает полноту обезличивания или безопасность файла.",
        {"Проверить возврат":"Восстанавливает исходный текст из обезличенного и сравнивает его с оригиналом.",
         "Просмотр":"Открывает обезличенный текст, подозрения и журнал действующих ручных решений.",
         "Копировать":"Копирует тестовое представление в буфер, при возможности с оформлением. Предупреждения остаются в приложении, не в буфере; внешняя передача реальных данных не разрешена.",
         "Сохранить":"Сохраняет только содержимое; полный отчёт отображается до выдачи. Непроверенный результат предназначен только для локального использования.",
         "Объединить объекты":"Объединяет две автоматические сущности PERSON или ORG одного типа. Прежние теги остаются доступны для восстановления.",
         "Отмена решения":"Отменяет последнее ручное обезличивание или игнорирование, в том числе после перезапуска. Объединение можно отменить в текущем сеансе. При конфликте с ответом отмена блокируется."}),
    4: ("Здесь принимается ответ нейросети для текущего проекта. Файл и текст из буфера обрабатываются локально.",
        {"Добавить":"Загружает файл ответа и запускает восстановление. Замена прежнего ответа требует подтверждения.",
         "Вставить":"Принимает текст или HTML из буфера обмена; прежний ответ заменяется после подтверждения.",
         "Очистить":"Удаляет ответ и итоговый результат после подтверждения. Исходник и локальное хранилище остаются.",
         "Открыть":"Открывает исходный файл ответа, если он ещё доступен. Для изменённого ответа открывает исходный, а не изменённый текст.",
         "Просмотр в отдельном окне":"Показывает ответ с доступным оформлением.",
         "Редактировать текст":"Переключает на редактирование Markdown. Для DOCX сохраняются проверенные заголовки, таблицы, списки и выделения; сложная вёрстка Word не поддерживается. Не удаляйте служебные символы Markdown, если хотите сохранить оформление. Сам исходный файл не перезаписывается.",
         "Показать оформление":"Сохраняет правки в проекте и возвращает форматированный просмотр."}),
    5: ("Итог содержит реальные восстановленные данные. Механическая подстановка, форма ФИО и безопасность проверяются отдельно.",
        {"Просмотр":"Открывает восстановленный результат с оформлением и предупреждениями.",
         "Копировать":"После локального подтверждения копирует только содержимое результата с доступным оформлением. Служебные предупреждения остаются в приложении.",
         "Сохранить":"Сохраняет содержимое результата в DOCX, PDF, MD, TXT либо поддерживаемом родном формате. Отчёт и предупреждения остаются в приложении; старый распознанный отчёт отделяется только после явного подтверждения, исходный ответ не переписывается."}),
}

def description(section, key):
    return HELP[section][1].get(key, "Выполняет действие «" + key + "».")


class OriginLabel(QLabel):
    def __init__(self):
        super().__init__()
        self.full_text = ""
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.setMinimumWidth(0)
        self.setStyleSheet("color: palette(mid);")

    def sizeHint(self):
        hint = super().sizeHint()
        return QSize(self.fontMetrics().horizontalAdvance(self.full_text) + 2, hint.height())

    def minimumSizeHint(self):
        return QSize(0, super().minimumSizeHint().height())

    def set_origin(self, text, tooltip=""):
        self.full_text = text
        self.setToolTip(tooltip or text)
        self.setVisible(bool(text))
        self.updateGeometry()
        self._elide()

    def set_zoom_font(self,base):
        font = QFont(base)
        font.setPointSize(max(7,base.pointSize()-1))
        self.setFont(font)
        self._elide()

    def _elide(self):
        self.setText(self.fontMetrics().elidedText(self.full_text, Qt.TextElideMode.ElideRight, max(0,self.width())))

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._elide()


def show_text_dialog(parent, title, text, *, object_name="section_help_text"):
    dialog = QDialog(parent)
    dialog.setWindowTitle(title)
    dialog.resize(600,460)
    layout = QVBoxLayout(dialog)
    view = QPlainTextEdit(dialog)
    view.setObjectName(object_name)
    view.setReadOnly(True)
    view.setPlainText(text)
    layout.addWidget(view,1)
    close = QPushButton("Закрыть")
    close.clicked.connect(dialog.accept)
    layout.addWidget(close)
    dialog.exec()


class StatusLine(QWidget):
    """Однострочное резюме; полный текст остаётся доступен без сокращений."""
    def __init__(self, title, parent=None):
        super().__init__(parent)
        self.title = title
        self._text = ""
        self.setSizePolicy(QSizePolicy.Policy.Expanding,QSizePolicy.Policy.Fixed)
        row = QHBoxLayout(self)
        row.setContentsMargins(0,0,0,0)
        row.setSpacing(4)
        self.label = QLabel(self)
        self.label.setTextFormat(Qt.TextFormat.PlainText)
        self.label.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Fixed)
        self.label.setMinimumWidth(0)
        self.label.setWordWrap(False)
        row.addWidget(self.label,1)
        self.detail = IconButton("Подробности")
        self.detail.setProperty("compact_icon",True)
        self.detail.enable_icon()
        tooltip(self.detail,"Подробности","Показать полный текст состояния и предупреждений")
        self.detail.clicked.connect(lambda: show_text_dialog(self,"Состояние — "+self.title,self._text,object_name="section_status_text"))
        row.addWidget(self.detail)
        self.detail.hide()
        self.setText("Нет данных")

    def set_zoom_font(self,base):
        font = QFont(base)
        font.setPointSize(max(7,base.pointSize()-1))
        self.setFont(font)
        self.label.setFont(font)
        self.detail.setFont(font)
        self.detail.setFixedSize(self.detail.sizeHint())
        self._elide()
        self.updateGeometry()

    def text(self):
        return self._text

    def setText(self,text):
        self._text = text
        self.label.setAccessibleName(text)
        self._elide()

    def _elide(self):
        if not hasattr(self,"detail"):
            return
        fm = self.label.fontMetrics()
        summary = " ".join(self._text.split())
        overflow = fm.horizontalAdvance(summary)>self.width()
        self.detail.setVisible(overflow)
        width = max(0,self.width()-(self.detail.sizeHint().width()+self.layout().spacing() if overflow else 0))
        extra = max(0,fm.horizontalAdvance("...")-fm.horizontalAdvance("…"))
        self.label.setText(fm.elidedText(summary,Qt.TextElideMode.ElideRight,max(0,width-extra)).replace("…","...") if overflow else summary)

    def resizeEvent(self,event):
        super().resizeEvent(event)
        self._elide()

    def changeEvent(self,event):
        super().changeEvent(event)
        if event.type()==QEvent.Type.FontChange and hasattr(self,"label"):
            self.label.setFont(self.font())
            self._elide()


def configure_section(pane, section, extra=()):
    """Заголовок с кнопкой справки; существующие команды не заменяются."""
    name = pane.title()
    pane.setTitle("")
    pane.setAccessibleName(name)
    row = QHBoxLayout()
    title = OriginLabel()
    title.set_origin(name,name)
    title.setAccessibleName(name)
    heading(title)
    # Заголовок получает свободную ширину; полное имя остаётся в подсказке.
    title.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Preferred)
    row.setSpacing(3)
    row.addWidget(title,0 if section == 4 else 1)
    pane.heading_label = title
    pane.header_row = row
    pane.origin_label = OriginLabel()
    pane.origin_label.hide()
    if section == 4:
        title.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        origin_policy = pane.origin_label.sizePolicy()
        origin_policy.setRetainSizeWhenHidden(True)
        pane.origin_label.setSizePolicy(origin_policy)
        row.addWidget(pane.origin_label,1)
    help_button = QPushButton("?")
    help_button.setObjectName("section_help_" + str(section))
    help_button.setAccessibleName("Справка: " + name)
    help_button.setToolTip("Справка: описание всех кнопок этой секции")
    help_button.setStyleSheet("background: " + BLUE + "; color: #000080;")
    help_button.setFixedWidth(26)
    row.addWidget(help_button)
    pane.layout().insertLayout(0,row)
    pane.help_button = help_button
    for key, button in list(pane.buttons.items()) + list(extra):
        tooltip(button,button.text(),description(section,key))
    pane.search.setToolTip("Фильтр списка по введённому тексту")
    pane.reset_filter.setToolTip("Сброс: очистить фильтр и показать все строки")
    def show_help():
        intro, entries = HELP[section]
        lines = [intro, ""]
        for key, button in list(pane.buttons.items()) + list(extra):
            # Показываем фактическую подпись, а не внутренний ключ.
            lines += [button.text() + " — " + description(section,key), ""]
        if section == 4:
            lines += ["Показать оформление — " + entries["Показать оформление"], ""]
        lines += ["Поиск / Фильтр — показать строки, содержащие введённый текст.",
                  "Сброс — очистить фильтр.",
                  "Для изменения размеров областей перетащите разделитель мышью."]
        lines += ["Подробности — полный текст состояния, если строка внизу сокращена."]
        show_text_dialog(pane,"Справка — " + name,"\n".join(lines))
    help_button.clicked.connect(show_help)

"""Базовый форматированный буфер: локальный HTML ↔ Markdown.

Храним только текст Markdown в существующем зашифрованном проекте.
Не импортируем исходный HTML, ссылки, стили CSS или вложенные ресурсы.
Сложное оформление Office, картинки и произвольный HTML не поддерживаем.
"""
from html import escape
from html.parser import HTMLParser
import re
from uuid import uuid4
from markdownify import markdownify

from PySide6.QtCore import QMimeData
from PySide6.QtGui import QTextDocument
from pii_shield import Vault
from pii_shield.tags import STRICT_TAG_RE, TAG_RE, tag_key

from .engine import EngineIssue
from .review import checked_unverified_draft, DRAFT_WARNING
from .restoration_draft import checked_restored_text, RESTORED_WARNING
from .manual_review import effective_analysis
from .token_restore import restore_exact, WARNING_MARKER, NO_TOKENS_WARNING

_LIMIT = 350_000
_ALLOWED = {"p", "div", "br", "b", "strong", "i", "em", "s", "strike", "del",
            "h1", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li", "blockquote",
            "table", "thead", "tbody", "tfoot", "tr", "th", "td", "span",
            "pre", "code", "u", "hr", "a"}
_VOID = {"br", "hr"}
_SKIP = {"head", "style", "script", "title"}
_UNSUPPORTED = {"img", "object", "embed", "iframe", "svg", "video", "audio",
                "input", "form", "canvas", "picture"}


class _LocalDocument(QTextDocument):
    def loadResource(self, kind, url):
        # Даже при некорректном вводе не читать локальные/сетевые ресурсы.
        return None


class _Protect:
    """Сохраняем псевдонимы при Markdown↔HTML преобразованиях."""
    def __init__(self):
        self.prefix = "PIIPROTECTED" + uuid4().hex.upper()
        self.values = {}

    def add(self, value):
        marker = self.prefix + str(len(self.values)) + "END"
        self.values[marker] = value
        return marker

    def protect(self, text):
        return STRICT_TAG_RE.sub(lambda m: self.add(m.group()), text)

    def finish(self, text, html=False):
        for marker, value in self.values.items():
            if text.count(marker) != 1:
                raise EngineIssue("Преобразование оформления потеряло псевдоним.")
            text = text.replace(marker, escape(value) if html else value)
        return text


def _safe_styles(raw):
    """Только статические признаки жирности, курсива, отступов и выравнивания."""
    styles = {}
    for pair in raw.split(";"):
        key, sep, value = pair.partition(":")
        if not sep:
            continue
        key, value = key.strip().lower(), value.strip().lower()
        if key == "font-weight" and value in {"bold", "700", "800", "900", "600"}:
            styles[key] = "bold"
        elif key == "font-style" and value in {"italic", "oblique"}:
            styles[key] = "italic"
        elif key == "text-decoration" and value in {"line-through", "underline"}:
            styles[key] = value
        elif key == "text-align" and value in {"left", "right", "center", "justify"}:
            styles[key] = value
        elif key in {"margin-left", "text-indent"} and re.fullmatch(r"[0-9]{1,3}(?:px|pt)", value):
            styles[key] = value
    return ";".join(k + ":" + v for k,v in styles.items())


class MergedClipboardCells(EngineIssue):
    """Таблица не представима обычным Markdown без потери объединений."""


MERGED_TEXT_WARNING = WARNING_MARKER + "Вставлен только текст: объединения ячеек и оформление таблицы не перенесены."


class _SafeHTML(HTMLParser):
    def __init__(self, protect, *, preserve_spans=False):
        super().__init__(convert_charrefs=True)
        self.protect = protect
        self.preserve_spans = preserve_spans
        self.has_spans = False
        self.out = []
        self.skipped = []
        self.links = False
        self.stack = []

    def handle_starttag(self, tag, attrs):
        if self.skipped:
            if tag in _SKIP:
                self.skipped.append(tag)
            return
        if tag in _SKIP:
            self.skipped.append(tag)
            return
        if tag in _UNSUPPORTED:
            raise EngineIssue("Буфер содержит изображения или встроенные объекты. Вставьте текст без них.")
        if tag not in _ALLOWED:
            return
        if tag == "a":
            # Адрес ссылки может содержать реальные данные. Не переносим его.
            self.links = True
            tag = "span"
        values = dict(attrs)
        styles = dict(x.split(":", 1) for x in _safe_styles(values.get("style") or "").split(";") if x)
        # HTML→MD не должен полагаться на Qt: его writer теряет
        # некоторые inline-стили. Нормализуем CSS в семантические теги.
        wrappers = []
        if styles.get("font-weight") == "bold" and tag not in {"b", "strong"}:
            wrappers.append("strong")
        if styles.get("font-style") == "italic" and tag not in {"i", "em"}:
            wrappers.append("em")
        if styles.get("text-decoration") == "line-through" and tag not in {"s", "strike", "del"}:
            wrappers.append("s")
        safe_attrs = ""
        if tag in {"td", "th"}:
            for key in ("colspan", "rowspan"):
                span = values.get(key) or "1"
                if span != "1":
                    if not self.preserve_spans:
                        raise MergedClipboardCells("Объединённые ячейки не поддерживаются в Markdown. Используйте DOCX/XLSX.")
                    # Только ограниченные числовые атрибуты для проверки
                    # видимого текста; исходный HTML не сохраняется.
                    if not re.fullmatch(r"[1-9][0-9]?", span) or not 2 <= int(span) <= 40:
                        raise EngineIssue("Не подтверждены размеры объединённых ячеек.")
                    self.has_spans = True
                    safe_attrs += f' {key}="{span}"'
        self.out.append("<" + tag + safe_attrs + ">")
        self.out.extend("<" + name + ">" for name in wrappers)
        if tag not in _VOID:
            self.stack.append((tag, wrappers))
        else:
            self.out.extend("</" + name + ">" for name in reversed(wrappers))

    def handle_endtag(self, tag):
        if self.skipped:
            if self.skipped[-1] == tag:
                self.skipped.pop()
            return
        if tag == "a":
            tag = "span"
        if tag not in _ALLOWED or tag in _VOID:
            return
        # HTML из браузеров бывает с необязательными закрывающими
        # тегами. Не выпускаем незакрытые wrappers за пределы блока.
        if not any(name == tag for name, _ in self.stack):
            return
        while self.stack:
            name, wrappers = self.stack.pop()
            self.out.extend("</" + wrapper + ">" for wrapper in reversed(wrappers))
            self.out.append("</" + name + ">")
            if name == tag:
                break

    def handle_data(self, data):
        if not self.skipped:
            self.out.append(escape(self.protect.protect(data)))


def _normalize_word_html(raw):
    """Распознаём семантические стили Word, не переносим CSS и ресурсы."""
    from bs4 import BeautifulSoup
    soup = BeautifulSoup(raw, "html.parser")
    for node in list(soup.find_all("p")):
        classes = " ".join(node.get("class", [])).lower()
        match = re.search(r"\bmsoheading([1-6])\b", classes)
        if "msotitle" in classes:
            node.name = "h1"
        elif match:
            node.name = "h" + match.group(1)
        elif re.search(r"\bmso-list\s*:", node.get("style", ""), re.I):
            markers = [s for s in node.find_all("span") if
                       re.search(r"mso-list\s*:\s*ignore", s.get("style", ""), re.I)]
            if markers:
                marker = markers[0].get_text().strip()
                if re.fullmatch(r"[·•▪◦\uf0b7]", marker) or re.fullmatch(r"\d+[.)]", marker):
                    tag = "ol" if marker[0].isdigit() else "ul"
                    for s in markers:
                        s.decompose()
                    node.name = "li"
                    node.wrap(soup.new_tag(tag))
        if node.name == "p":
            content = node.get_text(strip=True)
            sizes = [float(x) for x in re.findall(r"font-size\s*:\s*(\d+(?:\.\d+)?)pt",
                     node.get("style", ""), re.I)]
            if not sizes and len(node.find_all("span")) == 1:
                child = node.find("span")
                if child.get_text(strip=True) == content:
                    sizes = [float(x) for x in re.findall(r"font-size\s*:\s*(\d+(?:\.\d+)?)pt",
                             child.get("style", ""), re.I)]
            if content and len(content) <= 150 and sizes and min(sizes) >= 24:
                node.name = "h1"
    return str(soup)


def _normalize_emphasis(md):
    # Восстанавливаем разделительный пробел на границе оформления:
    # CommonMark не закрывает жирный текст после точки перед буквой.
    return re.sub(r"(\*\*[^*\n]+[.!?:;])\*\*(?=[^\W_])", r"\1** ", md)


def from_mime(mime):
    """Возвращает (Markdown/текст, предупреждение о потерянных ссылках)."""
    if not mime.hasHtml():
        return (mime.text() if mime.hasText() else ""), False
    raw = mime.html()
    if len(raw) > 4_000_000:
        raise EngineIssue("HTML в буфере слишком большой.")
    protect = _Protect()
    parser = _SafeHTML(protect)
    parser.feed(_normalize_word_html(raw))
    parser.close()
    if parser.skipped:
        raise EngineIssue("Некорректная структура HTML.")
    doc = _LocalDocument()
    doc.setHtml("".join(parser.out))
    result = protect.finish(markdownify(
        "".join(parser.out), heading_style="ATX", bullets="-",
        table_infer_header=True, escape_asterisks=True, escape_underscores=True
    )).strip()
    result = _normalize_emphasis(result)
    if len(result) > _LIMIT:
        raise EngineIssue("Форматированный текст превышает 350 000 символов.")
    # Сравнение точных тегов гарантирует, что конверсия не изменила их.
    expected = sorted(STRICT_TAG_RE.findall(protect.finish(doc.toPlainText())))
    actual = sorted(STRICT_TAG_RE.findall(result))
    if expected != actual:
        raise EngineIssue("При преобразовании HTML изменились псевдонимы.")
    return result, parser.links


def merged_clipboard_markdown(mime, *, content_only=False):
    """Явная альтернативная вставка: только сверенный видимый текст.

    Строгий from_mime и проверка форматированного DOCX не ослабляются.
    HTML обрабатывается заново целиком с тем же запретом ресурсов.
    Без text/plain, при расхождении, неизвестной структуре или ссылках
    срабатывает отказ, а не автоматическое упрощение.
    """
    if not mime.hasHtml() or not mime.hasText():
        raise EngineIssue("В буфере нет двух представлений для проверки текста.")
    raw = mime.html()
    plain = mime.text()
    if len(raw) > 4_000_000 or not plain.strip() or len(plain) > _LIMIT:
        raise EngineIssue("Невозможно подтвердить размер текста буфера.")
    protect = _Protect()
    parser = _SafeHTML(protect, preserve_spans=True)
    parser.feed(_normalize_word_html(raw))
    parser.close()
    if parser.skipped or parser.links or not parser.has_spans:
        raise EngineIssue("Не удалось подтвердить структуру таблицы или ссылки.")
    safe = _LocalDocument()
    safe.setHtml("".join(parser.out))
    visible = protect.finish(safe.toPlainText())
    norm = lambda text: " ".join(text.split())
    if (norm(visible) != norm(plain)
            or sorted(STRICT_TAG_RE.findall(visible)) != sorted(STRICT_TAG_RE.findall(plain))
            or visible.count(WARNING_MARKER) != plain.count(WARNING_MARKER)):
        raise EngineIssue("HTML и обычный текст буфера не совпадают.")
    # Ограждение не даёт Markdown заново интерпретировать текст ячеек
    # как ссылки, заголовки или другую разметку.
    fence = chr(96) * max(3, 1 + max((len(x) for x in re.findall(r"\x60+", plain)), default=0))
    suffix = "" if content_only else "\n\n" + MERGED_TEXT_WARNING
    result = fence + "\n" + plain + "\n" + fence + suffix
    if len(result) > _LIMIT:
        raise EngineIssue("Текст превышает допустимый размер.")
    checked = _LocalDocument()
    checked.setHtml(_render(result))
    actual = checked.toPlainText()
    if (norm(actual) != norm(plain + suffix)
            or sorted(STRICT_TAG_RE.findall(actual)) != sorted(STRICT_TAG_RE.findall(plain))
            or actual.count(WARNING_MARKER) != plain.count(WARNING_MARKER) + (0 if content_only else 1)):
        raise EngineIssue("Не удалось подтвердить текст после вставки.")
    return result


def _render(md, replace=None, *, vault=None, warnings=False, no_tokens=False):
    """Рендерим только Markdown, не разрешаем встроенный HTML/картинки.

    Подстановки помещаем в HTML после рендера как экранированный текст,
    иначе символы из настоящих ФИО/названий могли бы стать разметкой.
    """
    protect = _Protect()
    if vault is not None:
        for_html, _, _, _ = restore_exact(md, vault, warnings=warnings, protect=protect.add)
        # Защищаем также предупреждения, уже присутствовавшие в ответе ИИ
        # (в том числе внутри курсива). Новые предупреждения restore_exact
        # уже находятся в placeholders. Проверка числа маркеров обязательна.
        for_html = re.sub(re.escape(WARNING_MARKER), lambda m: protect.add(m.group()), for_html)
        if no_tokens:
            for_html = protect.add(NO_TOKENS_WARNING.rstrip("\n")) + "\n\n" + for_html
    else:
        for_html = re.sub(re.escape(WARNING_MARKER), lambda m: protect.add(m.group()), md)
        for_html = STRICT_TAG_RE.sub(lambda m: protect.add(replace(m) if replace else m.group()), for_html)
    doc = _LocalDocument()
    doc.setMarkdown(_normalize_emphasis(for_html), QTextDocument.MarkdownFeature.MarkdownDialectGitHub |
                    QTextDocument.MarkdownFeature.MarkdownNoHTML)
    html = doc.toHtml()
    if re.search(r"<(?:img|object|iframe)\b", html, re.I):
        raise EngineIssue("Изображения в Markdown пока не поддерживаются.")
    # Сохраняем только видимый текст ссылок, исключая скрытый URL.
    html = re.sub(r'\s+href="[^"]*"', "", html, flags=re.I)
    return protect.finish(html, html=True)


def formatted_mask(project, engine, *, content_only=False):
    text, _ = checked_unverified_draft(project, engine, allow_clean=True)
    body = text if content_only else DRAFT_WARNING + text
    return body, _render(body)


def formatted_answer(project, engine, *, content_only=False):
    plain = checked_restored_text(project, engine, content_only=content_only)
    analysis, _ = effective_analysis(project)
    vault = Vault.from_dict(analysis["vault"])
    answer = project["answer"]["text"]

    def replace(match):
        parsed = TAG_RE.fullmatch(match.group())
        if not parsed:
            raise EngineIssue("Некорректный токен.")
        key = tag_key(parsed.group("label"), parsed.group("n"))
        if key not in vault.entities or vault.rendered(key) != match.group():
            raise EngineIssue("Чужой или изменённый токен.")
        ent = vault.entities[key]
        return ent.nominative or ent.canonical

    if engine.partial_restoration:
        report = engine.restore(project["id"], analysis, answer)
        html = _render(answer, vault=vault, warnings=not content_only,
                       no_tokens=not content_only and report["restored"].startswith(NO_TOKENS_WARNING))
        if content_only:
            if html.count(WARNING_MARKER) != plain.count(WARNING_MARKER):
                raise EngineIssue("Содержимое изменилось при форматировании. Сохраните TXT.")
            return plain, html
        header = _render(RESTORED_WARNING)
        body = re.search(r"<body[^>]*>(.*?)</body>", html, re.S | re.I)
        if body is None:
            raise EngineIssue("Не удалось сформировать форматированный результат. Сохраните TXT.")
        html = header.replace("</body>", body.group(1) + "</body>", 1)
        if html.count(WARNING_MARKER) != plain.count(WARNING_MARKER):
            raise EngineIssue("Предупреждения изменились при форматировании. Сохраните TXT.")
        return plain, html
    return plain, _render(answer if content_only else RESTORED_WARNING + answer, replace)


def mime_for(plain, html):
    mime = QMimeData()
    mime.setText(plain)
    mime.setHtml(html)
    return mime

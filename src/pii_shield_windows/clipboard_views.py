"""Единый локальный буфер: безопасный HTML и читаемый обычный текст."""
from collections import Counter
from html import escape
import re
from pii_shield.tags import STRICT_TAG_RE
from .engine import EngineIssue
from .delivery import prepare_masked, local_restored_text, restoration_warnings, LOCAL_MASK, warning_suffix, with_rich_warnings
from .format_views import restored_html
from .manual_review import effective_analysis
from .formatted_export import _masked_units
from .docx_preview import masked_docx_html
from .rich_clipboard import _LocalDocument, _render, formatted_answer
from .restoration_draft import RESTORED_WARNING
from .pdf_formatted import _clean_html
from .token_restore import WARNING_MARKER

COPY_FALLBACK = WARNING_MARKER + "Не удалось подтвердить форматирование буфера. Скопирован проверенный текст без оформления."

def _tokens(text):
    return Counter(m.group() for m in STRICT_TAG_RE.finditer(text))

def _norm(text):
    return " ".join(text.split())

def _plain_html(text):
    return '<html><body><pre style="white-space:pre-wrap">' + escape(text) + "</pre></body></html>"

def _visible(html):
    doc = _LocalDocument()
    doc.setHtml(html)
    return doc.toPlainText()

def _checked_pair(raw, html):
    # HTML создан локальным рендером. Дополнительно исключаем ресурсы.
    if re.search(r"<(?:img|object|iframe|embed|script|svg|video|audio|link)\b|\s(?:href|src)\s*=", html, re.I):
        raise EngineIssue("Непроверенные ресурсы в буфере.")
    plain = _visible(html)
    if _tokens(raw) != _tokens(plain) or _tokens(raw) != _tokens(html):
        raise EngineIssue("Псевдонимы изменились при форматировании.")
    if raw.count(WARNING_MARKER) != plain.count(WARNING_MARKER) or raw.count(WARNING_MARKER) != html.count(WARNING_MARKER):
        raise EngineIssue("Предупреждения изменились при форматировании.")
    if raw.strip() and not plain.strip():
        raise EngineIssue("Потерян видимый текст.")
    return plain, html

def _fallback(raw):
    result = raw + warning_suffix((COPY_FALLBACK,))
    return result, _plain_html(result)

def _docx_checked(html, expected):
    _, before, _ = _clean_html(html)
    if _norm(before) != _norm(expected):
        raise EngineIssue("Видимый текст DOCX не соответствует проверенному результату.")

def restored_clipboard(project, engine):
    raw = local_restored_text(project, engine)
    fmt = project["answer"]["format"]
    if fmt not in {".docx", ".paste", ".md", ".pdf"}:
        return raw, _plain_html(raw)
    try:
        if fmt == ".pdf":
            from .pdf_layout import checked_pdf_html, PDF_LAYOUT_WARNING
            html = checked_pdf_html(project, engine, restored=True)
            header = "".join("<p>" + escape(x) + "</p>" for x in RESTORED_WARNING.splitlines() if x.strip())
            html = html.replace("<body>", "<body>" + header, 1)
            _, html = with_rich_warnings(RESTORED_WARNING + project["restoration"]["restored"],
                                         html, restoration_warnings(project) + (PDF_LAYOUT_WARNING,))
            raw += warning_suffix((PDF_LAYOUT_WARNING,))
            if _norm(_visible(html)) != _norm(raw):
                raise EngineIssue("PDF: текст буфера не совпал.")
        elif fmt == ".docx":
            html = restored_html(project, engine)
            _docx_checked(html, project["restoration"]["restored"])
            header = "".join("<p>" + escape(x) + "</p>" for x in RESTORED_WARNING.splitlines() if x.strip())
            html = html.replace("<body>", "<body>" + header, 1)
            _, html = with_rich_warnings(RESTORED_WARNING + project["restoration"]["restored"], html, restoration_warnings(project))
        else:
            body, html = formatted_answer(project, engine)
            _, html = with_rich_warnings(body, html, restoration_warnings(project))
        return _checked_pair(raw, html)
    except (EngineIssue, RuntimeError, ValueError, TypeError, OSError):
        return _fallback(raw)

def masked_clipboard(project, engine, delivery, *, local):
    if prepare_masked(project, engine) != delivery:
        raise EngineIssue("Проект или текст изменился.")
    local = local or not delivery.eligible
    raw = LOCAL_MASK + "\n\n" + delivery.text + warning_suffix(delivery.warnings) if local else delivery.payload
    fmt = delivery.source_format
    if fmt not in {".docx", ".md", ".paste", ".pdf"}:
        return raw, _plain_html(raw)
    try:
        if fmt == ".pdf":
            from .pdf_layout import checked_pdf_html, PDF_LAYOUT_WARNING
            html = checked_pdf_html(project, engine, restored=False)
            if not local:
                raise EngineIssue("PDF допускается только в локальном режиме.")
            html = html.replace("<body>", "<body><p>" + escape(LOCAL_MASK) + "</p>", 1)
            _, html = with_rich_warnings(LOCAL_MASK + "\n\n" + delivery.text, html,
                                         delivery.warnings + (PDF_LAYOUT_WARNING,))
            raw += warning_suffix((PDF_LAYOUT_WARNING,))
            if _norm(_visible(html)) != _norm(raw):
                raise EngineIssue("PDF: текст буфера не совпал.")
        elif fmt == ".docx":
            effective, _ = effective_analysis(project)
            html=masked_docx_html(project["source"],project,effective)
            _docx_checked(html, delivery.text)
            if local:
                html = html.replace("<body>", "<body><p>" + escape(LOCAL_MASK) + "</p>", 1)
                _, html = with_rich_warnings(LOCAL_MASK + "\n\n" + delivery.text, html, delivery.warnings)
        else:
            # Отчёт добавляется как буквальный текст, не Markdown.
            html = _render(delivery.text)
            if local:
                html = re.sub(r"<body\b[^>]*>", lambda m:m.group()+"<p>"+escape(LOCAL_MASK)+"</p>",html,count=1,flags=re.I)
                _, html = with_rich_warnings(LOCAL_MASK + "\n\n" + delivery.text, html, delivery.warnings)
            # Для простого текста без разметки сохраняем исходные пробелы.
            if _norm(_visible(html)) == _norm(raw) and not re.search(r"<(?:h[1-6]|table|ul|ol|strong|em)\b|font-weight:\s*(?:bold|[6-9]00)|font-style:\s*italic",html,re.I):
                return raw, _plain_html(raw)
        return _checked_pair(raw, html)
    except (EngineIssue, RuntimeError, ValueError, TypeError, OSError):
        return _fallback(raw)

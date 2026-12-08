"""Единый локальный буфер: безопасный HTML и читаемый обычный текст."""
from collections import Counter
from html import escape
import re
from pii_shield.tags import STRICT_TAG_RE
from .engine import EngineIssue
from .delivery import prepare_masked, restoration_warnings, LOCAL_MASK, restoration_delivery_project
from .format_views import restored_html
from .manual_review import effective_analysis
from .formatted_export import _masked_units
from .docx_preview import masked_docx_html
from .rich_clipboard import _LocalDocument, _render, formatted_answer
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

def _docx_checked(html, expected):
    _, before, _ = _clean_html(html)
    if _norm(before) != _norm(expected):
        raise EngineIssue("Видимый текст DOCX не соответствует проверенному результату.")

def restored_clipboard(project, engine, *, warnings_out=None, confirm_legacy=None):
    with restoration_delivery_project(project, engine, confirm_legacy) as (work, extra, verify):
        messages = []
        result = _restored_clipboard(work, engine, warnings_out=messages)
        verify()
        if warnings_out is not None:
            warnings_out.extend(dict.fromkeys(tuple(messages) + extra))
        return result


def _restored_clipboard(project, engine, *, warnings_out=None):
    from .restoration_draft import checked_restored_text
    raw = checked_restored_text(project, engine, content_only=True)
    messages = restoration_warnings(project)
    fmt = project["answer"]["format"]
    if fmt not in {".docx", ".paste", ".md", ".pdf"}:
        result = raw, _plain_html(raw)
    else:
        try:
            if fmt == ".pdf":
                from .pdf_layout import checked_pdf_html, PDF_LAYOUT_WARNING
                html = checked_pdf_html(project, engine, restored=True)
                if _norm(_visible(html)) != _norm(raw):
                    raise EngineIssue("PDF: текст буфера не совпал.")
                messages += (PDF_LAYOUT_WARNING,)
            elif fmt == ".docx":
                html = restored_html(project, engine, content_only=True)
                _docx_checked(html, raw)
            else:
                body, html = formatted_answer(project, engine, content_only=True)
                if body != raw:
                    raise EngineIssue("Текст изменился при подготовке буфера.")
            result = _checked_pair(raw, html)
        except (EngineIssue, RuntimeError, ValueError, TypeError, OSError):
            result = raw, _plain_html(raw)
            messages += (COPY_FALLBACK,)
    if warnings_out is not None:
        warnings_out.extend(dict.fromkeys(messages))
    return result


def masked_clipboard(project, engine, delivery, *, local, warnings_out=None):
    if prepare_masked(project, engine) != delivery:
        raise EngineIssue("Проект или текст изменился.")
    local = local or not delivery.eligible
    raw = delivery.text
    messages = (LOCAL_MASK,) + delivery.warnings if local else delivery.warnings
    fmt = delivery.source_format
    if fmt not in {".docx", ".md", ".paste", ".pdf"}:
        result = raw, _plain_html(raw)
    else:
        try:
            if fmt == ".pdf":
                from .pdf_layout import checked_pdf_html, PDF_LAYOUT_WARNING
                if not local:
                    raise EngineIssue("PDF допускается только в локальном режиме.")
                html = checked_pdf_html(project, engine, restored=False)
                if _norm(_visible(html)) != _norm(raw):
                    raise EngineIssue("PDF: текст буфера не совпал.")
                messages += (PDF_LAYOUT_WARNING,)
                result = _checked_pair(raw, html)
            elif fmt == ".docx":
                effective, _ = effective_analysis(project)
                html = masked_docx_html(project["source"], project, effective)
                _docx_checked(html, raw)
                result = _checked_pair(raw, html)
            else:
                html = _render(raw)
                if _norm(_visible(html)) == _norm(raw) and not re.search(r"<(?:h[1-6]|table|ul|ol|strong|em)\b|font-weight:\s*(?:bold|[6-9]00)|font-style:\s*italic", html, re.I):
                    result = raw, _plain_html(raw)
                else:
                    result = _checked_pair(raw, html)
        except (EngineIssue, RuntimeError, ValueError, TypeError, OSError):
            result = raw, _plain_html(raw)
            messages += (COPY_FALLBACK,)
    if warnings_out is not None:
        warnings_out.extend(dict.fromkeys(messages))
    return result

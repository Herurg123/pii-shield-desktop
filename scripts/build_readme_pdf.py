"""Конвертация README.md текущего checkout в PDF; только на этапе сборки."""
from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

import fitz
from markdown_it import MarkdownIt
from bs4 import BeautifulSoup

ROOT = Path(__file__).resolve().parents[1]
LINKS = frozenset({
    "https://forms.yandex.ru/u/6b27582f902902cb4eab7445",
    "https://rybalka.one/",
    "https://github.com/Herurg123/pii-shield-desktop",
    "https://github.com/Herurg123/pii-shield-core",
    "https://github.com/Herurg123/pii-shield-releases/releases",
    "https://github.com/kpshinnik/docs_masked",
})
# Два точных набора: README комплекта и README исходников Desktop.
DESKTOP_LINKS = LINKS | frozenset({
    "https://forms.yandex.ru/u/6b27582f902902cb4eab7445",
    "https://github.com/Herurg123/pii-shield-releases",
    "https://github.com/Herurg123/pii-shield-releases/actions/runs/47678800011",
    "https://github.com/Herurg123/pii-shield-desktop/tree/archive/first-release-2026-12-07",
})
NAV_START = "<!-- PII-SHIELD-NAVIGATION -->"
NAV_END = "<!-- /PII-SHIELD-NAVIGATION -->"
NAV_SHA256 = "d486b2f629a90baf034d9b6570fcf1754cf477165220ea2dae2c6a3f48eba710"
# При изменении таблицы в GitHub отдельно сверить видимый текст, адреса и хеш.
# В PDF переносим только проверенную навигацию в безопасный Markdown.
NAV_MARKDOWN = """

- **[Core](https://github.com/Herurg123/pii-shield-core)** — исходники движка. Для разработчиков.
- **[Desktop](https://github.com/Herurg123/pii-shield-desktop)** — исходники интерфейса. Для разработчиков.

Сборка из проверенных исходников.

- **[Releases](https://github.com/Herurg123/pii-shield-releases)** — официальные готовые сборки. Windows; Linux и macOS — в перспективе.
- **[Скачать приложение](https://github.com/Herurg123/pii-shield-releases/releases)**

"""
CSS = """
body { font-family: sans-serif; font-size: 10.5pt; color: #233143; line-height: 1.18; }
h1 { font-size: 22pt; color: #183655; margin: 0 0 8pt; }
h2 { font-size: 14pt; color: #183655; margin: 10pt 0 4pt; }
h3 { font-size: 12pt; color: #183655; }
p { margin: 0 0 5pt; }
a { color: #195785; text-decoration: underline; }
li { margin-bottom: 2pt; }
code { font-family: monospace; font-size: 10pt; }
"""


def source_html(raw):
    text = raw.decode("utf-8")
    expected = LINKS
    if NAV_START in text or NAV_END in text:
        if text.count(NAV_START) != 1 or text.count(NAV_END) != 1:
            raise ValueError("Invalid README navigation markers")
        start = text.index(NAV_START)
        end = text.index(NAV_END) + len(NAV_END)
        if end <= start or hashlib.sha256(text[start:end].encode("utf-8")).hexdigest() != NAV_SHA256:
            raise ValueError("README navigation must match the approved block")
        text = text[:start] + NAV_MARKDOWN + text[end:]
        expected = DESKTOP_LINKS
    # Markdown без произвольного HTML, изображений и внешних ресурсов.
    html = MarkdownIt("commonmark", {"html": False}).enable("table").disable("image").render(text)
    soup = BeautifulSoup(html, "html.parser")
    links = {a.get("href") for a in soup.find_all("a")}
    if links != expected:
        raise ValueError("README links must match the approved public destinations")
    return html


def normalized(text):
    return re.sub(r"\s+", "", text).replace("\u00ad", "")


def verify_pdf(pdf, raw, version):
    html = source_html(raw)
    soup = BeautifulSoup(html, "html.parser")
    if version not in soup.find("h1").get_text():
        raise ValueError("README title must match current app version")
    with fitz.open(stream=pdf, filetype="pdf") as doc:
        if doc.is_encrypted or not doc.page_count:
            raise ValueError("README PDF unreadable")
        if doc.metadata.get("subject") != "README.md sha256=" + hashlib.sha256(raw).hexdigest():
            raise ValueError("README source checksum mismatch")
        text = " ".join(page.get_text() for page in doc)
        if version not in text or "Обезличиватель" not in text or "\ufffd" in text:
            raise ValueError("README version or Russian text missing")
        for block in soup.find_all(["h1", "h2", "h3", "p", "li", "td", "th", "pre"]):
            if normalized(block.get_text()) not in normalized(text):
                raise ValueError("README PDF text differs from Markdown")
        links = [link for page in doc for link in page.get_links()]
        expected_links = {a.get("href") for a in soup.find_all("a")}
        if any(link["kind"] != fitz.LINK_URI for link in links) or {link.get("uri") for link in links} != expected_links:
            raise ValueError("Incorrect README PDF link annotations")
        if any(not page.get_text().strip() for page in doc):
            raise ValueError("Empty README PDF page")
    print("README PDF verified: exact source digest, version, Russian text and public links")


def build(source, target, version):
    raw = Path(source).read_bytes()
    html = source_html(raw)
    page = fitz.paper_rect("a4")
    content = fitz.Rect(46, 44, page.width - 46, page.height - 44)

    def rectfn(number, filled):
        if number >= 100:
            raise ValueError("README PDF pagination limit")
        return page, content, None

    story = fitz.Story(html=html, user_css=CSS)
    with story.write_with_links(rectfn) as doc:
        doc.set_metadata({"title": f"Обезличиватель (PII Shield) {version}",
                          "author": "Рыбалка Виталий",
                          "subject": "README.md sha256=" + hashlib.sha256(raw).hexdigest()})
        pdf = doc.tobytes(garbage=4, deflate=True)
    verify_pdf(pdf, raw, version)
    Path(target).write_bytes(pdf)


if __name__ == "__main__":
    source, target, version = sys.argv[1:]
    build(source, target, version)

# -*- coding: utf-8 -*-
"""Синтетические регрессии безопасного локального HTML и CLI."""
import builtins
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from lxml import html as lxhtml
from pii_shield import cli, htmlout


def assert_passive(page):
    root = lxhtml.fromstring(page)
    csp = root.xpath('//meta[@http-equiv="Content-Security-Policy"]/@content')
    assert len(csp) == 1 and "default-src 'none'" in csp[0]
    assert "base-uri 'none'" in csp[0] and "form-action 'none'" in csp[0]
    assert len(root.xpath('//article[@class="body"]')) == 1
    assert len(root.xpath('//style')) == 1
    assert not root.xpath('//script|//iframe|//frame|//object|//embed|//svg|//math|//form|//input|//base|//link|//img|//a|//video|//audio|//source')
    assert not root.xpath('//meta[translate(@http-equiv,"REFSH","refsh")="refresh"]')
    for element in root.xpath('//article//*'):
        assert element.tag in htmlout._PASSIVE_TAGS
        assert set(element.attrib) <= ({'start'} if element.tag == 'ol' else set())
    for element in root.iter():
        if isinstance(element.tag, str):
            assert not any(a.lower().startswith('on') or a.lower() in {'href','src','srcset','action','formaction','ping','poster','style','background','data','srcdoc'} for a in element.attrib)
    assert 'url(' not in root.xpath('//style')[0].text.lower()
    return root.xpath('//article')[0]


def test_real_markdown_formatting():
    import markdown_it
    assert markdown_it.MarkdownIt is not None
    page = htmlout.render_html('# Заголовок\n\n**Жирный** и *курсив*.\n\n5. Первый\n6. Второй\n\n| A | B |\n| --- | --- |\n| 1 | 2 |\n\n```text\n<code> & текст\n```')
    body = assert_passive(page)
    assert body.xpath('./h1')[0].text == 'Заголовок'
    assert body.xpath('.//strong')[0].text == 'Жирный'
    assert body.xpath('.//em')[0].text == 'курсив'
    assert body.xpath('.//ol/@start') == ['5']
    assert body.xpath('.//table//td')[0].text == '1'
    assert '<code> & текст' in body.xpath('.//pre/code')[0].text


@pytest.mark.parametrize('content', [
    '<script>synthetic()</script><p onclick="synthetic()">marker</p>',
    '<iframe src="https://example.invalid/frame"></iframe><object data="https://example.invalid/x">marker</object>',
    '<svg><a href="https://example.invalid/x">marker</a></svg><math><mtext>x</mtext></math>',
    '<style>@import "https://example.invalid/x";</style><meta http-equiv="refresh" content="0;url=https://example.invalid/">marker',
    '<form action="https://example.invalid/"><input name="marker"></form><base href="https://example.invalid/">',
    '![marker](https://example.invalid/image.png) [marker](https://example.invalid/remote) <https://example.invalid/auto>',
    '[marker](javascript:synthetic()) [file](file:///synthetic.txt) [relative](//example.invalid/x)',
    '![marker](data:image/png;base64,AAAA) [marker](https://example.invalid/ "x")',
    '</article></main><img src=x onerror=synthetic()>marker',
    '&lt;script&gt;marker&lt;/script&gt; <p style="background:url(https://example.invalid/x)">marker</p>',
])
def test_untrusted_markdown_is_passive(content):
    page = htmlout.render_html(content, title='</title><script>marker</script>',
                               subtitle='</p><img src=x onerror=synthetic()>')
    body = assert_passive(page)
    assert 'marker' in body.text_content()


def test_fallback_without_renderer(monkeypatch):
    original = builtins.__import__
    def without_renderer(name, *args, **kwargs):
        if name == 'markdown_it':
            raise ImportError('synthetic missing renderer')
        return original(name, *args, **kwargs)
    monkeypatch.setattr(builtins, '__import__', without_renderer)
    text = '**Текст**\n\n<script>marker</script> ![marker](https://example.invalid/)'
    body = assert_passive(htmlout.render_html(text))
    assert '**Текст**' in body.text_content()
    assert '<script>marker</script>' in body.text_content()
    assert len(body.xpath('./p')) == 2


def test_renderer_output_also_filtered(monkeypatch):
    import markdown_it
    class UntrustedRenderer:
        def __init__(self, *args, **kwargs):
            assert args == ('commonmark', {'html': False})
        def enable(self, name):
            assert name == 'table'
            return self
        def render(self, text):
            return ('<p onclick="synthetic()">marker <strong>жирный</strong>'
                    '<a href="https://example.invalid/">ссылка</a>'
                    '<img src="https://example.invalid/image" alt="макет">'
                    '<svg><script>marker</script></svg>'
                    '<ol start="5"><li>пункт</li></ol><ol start="bad"><li>ещё</li></ol>')
    monkeypatch.setattr(markdown_it, 'MarkdownIt', UntrustedRenderer)
    body = assert_passive(htmlout.render_html('synthetic'))
    assert body.xpath('.//strong')[0].text == 'жирный'
    assert '[Изображение: макет]' in body.text_content()
    assert 'ссылка' in body.text_content()
    assert body.xpath('.//ol/@start') == ['5']


def test_renderer_failure_not_silently_accepted(monkeypatch):
    import markdown_it
    def fail(*args, **kwargs):
        raise RuntimeError('synthetic renderer failure')
    monkeypatch.setattr(markdown_it, 'MarkdownIt', fail)
    with pytest.raises(RuntimeError, match='synthetic renderer failure'):
        htmlout.render_html('текст')


def forbid_shell(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError('командная оболочка запрещена')
    monkeypatch.setattr(os, 'system', forbidden)


@pytest.mark.parametrize('platform,command', [('linux', 'xdg-open'), ('darwin', 'open')])
def test_open_uses_one_path_argument(tmp_path, monkeypatch, platform, command):
    forbid_shell(monkeypatch)
    path = tmp_path / ('макет & 100%.html' if os.name == 'nt' else 'макет " & 100%.html')
    path.write_text('synthetic', encoding='utf-8')
    calls = []
    monkeypatch.setattr(sys, 'platform', platform)
    monkeypatch.setattr(subprocess, 'Popen', lambda args, **kw: calls.append((args, kw)))
    cli._open_local_html(path)
    assert calls == [([command, str(path.resolve())], {'shell': False, 'close_fds': True})]


def test_open_windows_startfile(tmp_path, monkeypatch):
    forbid_shell(monkeypatch)
    path = tmp_path / 'макет & 100%.html'
    path.write_text('synthetic', encoding='utf-8')
    calls = []
    monkeypatch.setattr(sys, 'platform', 'win32')
    monkeypatch.setattr(os, 'startfile', lambda *args: calls.append(args), raising=False)
    cli._open_local_html(path)
    assert calls == [(str(path.resolve()), 'open')]


@pytest.mark.parametrize('mode', ['wrong_extension', 'missing', 'directory', 'unc', 'resolved_other_extension', 'unsupported'])
def test_open_refuses_invalid_path(tmp_path, monkeypatch, mode):
    forbid_shell(monkeypatch)
    def forbidden(*args, **kwargs):
        raise AssertionError('системное открытие запрещено')
    monkeypatch.setattr(subprocess, 'Popen', forbidden)
    monkeypatch.setattr(os, 'startfile', forbidden, raising=False)
    path = tmp_path / 'макет.html'
    if mode == 'wrong_extension':
        path = tmp_path / 'макет.exe'
        path.write_text('synthetic')
    elif mode == 'directory':
        path.mkdir()
    elif mode == 'unc':
        path = Path(r'\\example.invalid\synthetic\file.html')
    elif mode == 'resolved_other_extension':
        target = tmp_path / 'макет.exe'
        target.write_text('synthetic')
        monkeypatch.setattr(Path, 'resolve', lambda self, **kwargs: target)
    elif mode == 'unsupported':
        path.write_text('synthetic')
        monkeypatch.setattr(sys, 'platform', 'synthetic-os')
    with pytest.raises(ValueError):
        cli._open_local_html(path)


def test_open_failure_reported(tmp_path, monkeypatch):
    path = tmp_path / 'макет.html'
    path.write_text('synthetic')
    def fail(*args, **kwargs):
        raise OSError('synthetic launcher error')
    monkeypatch.setattr(sys, 'platform', 'linux')
    monkeypatch.setattr(subprocess, 'Popen', fail)
    with pytest.raises(ValueError, match='файл сохранён'):
        cli._open_local_html(path)
    assert path.read_text() == 'synthetic'


@pytest.mark.parametrize('open_requested', [False, True])
def test_report_calls_safe_opener_only_on_request(tmp_path, monkeypatch, open_requested):
    from pii_shield import review
    forbid_shell(monkeypatch)
    monkeypatch.setattr(cli, '_config', lambda args: None)
    monkeypatch.setattr(cli, '_say', lambda *args: None)
    monkeypatch.setattr(review, 'build_review_html', lambda *args: '<p>synthetic</p>')
    calls = []
    monkeypatch.setattr(cli, '_open_local_html', calls.append)
    out = tmp_path / 'макет & 100%.html'
    assert cli.cmd_report(SimpleNamespace(file=str(tmp_path/'source.txt'), out=str(out), open=open_requested)) == 0
    assert out.read_text(encoding='utf-8') == '<p>synthetic</p>'
    assert calls == ([out] if open_requested else [])


@pytest.mark.parametrize('open_requested', [False, True])
def test_ask_calls_safe_opener_only_on_request(tmp_path, monkeypatch, open_requested):
    forbid_shell(monkeypatch)
    monkeypatch.setattr(cli, '_config', lambda args: None)
    monkeypatch.setattr(cli, '_passphrase', lambda args: None)
    monkeypatch.setattr(cli, '_say', lambda *args: None)
    response = SimpleNamespace(provider='synthetic', model='synthetic', usage={})
    result = SimpleNamespace(answer='![marker](https://example.invalid/image)', response=response,
                             report=SimpleNamespace(spans=[]), unknown_tags=[])
    monkeypatch.setattr(cli, 'ask_document', lambda *args, **kwargs: result)
    calls = []
    monkeypatch.setattr(cli, '_open_local_html', calls.append)
    out = tmp_path / 'макет & 100%.md'
    args = SimpleNamespace(file=str(tmp_path/'source.txt'), dry_run=False, prompt='synthetic',
                           provider='synthetic', model=None, keep=False, vault=None, max_tokens=10,
                           effort='low', force=False, out=str(out), html=True, open=open_requested)
    assert cli.cmd_ask(args) == 0
    hpath = out.with_suffix('.html')
    assert 'marker' in assert_passive(hpath.read_text(encoding='utf-8')).text_content()
    assert calls == ([hpath] if open_requested else [])

# -*- coding: utf-8 -*-
"""Stage 26: изолированные локальные сценарии без сети, только синтетика.

Python audit hook в свежем процессе устанавливается до импорта движка.
Дополнительный Linux-режим проверяет системные вызовы через libseccomp.
Это тестовый барьер, не production-песочница и не доказательство всех путей.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parent
EMAIL = 'stage26-synthetic@example.invalid'
URL = 'https://stage26-resource.example.invalid/synthetic'
PASSWORD = 'STAGE26-SYNTHETIC-ONLY'
TEXT = 'Служебное письмо. Контакт: ' + EMAIL + '.'
FORMATS = ('txt', 'md', 'csv', 'tsv', 'json', 'html', 'xlsx', 'docx',
           'pdf-text', 'pdf-redact', 'unknown-text')
CASES = FORMATS + ('review-txt', 'review-docx', 'review-pdf', 'review-html',
                   'cli', 'mcp-text', 'mcp-document', 'mcp-stdio',
                   'wrong-password', 'foreign-token', 'tampered-export',
                   'broken-docx', 'broken-pdf', 'broken-xlsx', 'blocked-ask',
                   'blocked-instruction', 'missing-password', 'text-api')


def run_worker(case, root):
    # Не наследуем ключи API, прокси и пользовательские настройки.
    keys = ('SYSTEMROOT', 'WINDIR', 'SYSTEMDRIVE', 'COMSPEC', 'LANG', 'LC_ALL')
    env = {k: v for k, v in os.environ.items() if k.upper() in keys}
    env.update(HOME=str(root), USERPROFILE=str(root), TEMP=str(root),
               TMP=str(root), TMPDIR=str(root),
               DOCS_MASKED_HOME=str(root / 'mcp-home'),
               DOCS_MASKED_VAULT_PASSPHRASE=PASSWORD,
               PII_SHIELD_LOG=str(root / 'egress.jsonl'), STAGE26_PASS=PASSWORD)
    kernel = os.environ.get('STAGE26_LINUX_KERNEL_GUARD') == '1'
    command = [sys.executable, '-I', '-X', 'utf8', str(Path(__file__).resolve()),
               '--worker', case, str(root), 'kernel' if kernel else 'python']
    return subprocess.run(command, cwd=root, env=env, capture_output=True,
                          encoding='utf-8', timeout=90, check=False)


def result_of(proc):
    # Отсутствие отчёта, исключение и тайм-аут не считаются успехом.
    lines = [line for line in proc.stdout.splitlines() if line.startswith('STAGE26:')]
    assert len(lines) == 1, (proc.returncode, proc.stderr[-2500:])
    return json.loads(lines[0].removeprefix('STAGE26:'))


@pytest.mark.parametrize('case', CASES)
def test_local_scenario(case, tmp_path):
    proc = run_worker(case, tmp_path)
    report = result_of(proc)
    assert proc.returncode == 0, (case, report, proc.stderr[-2500:])
    assert report['case'] == case and report['completed'] is True
    assert report['events'] == []
    assert report['kernel'] == (os.environ.get('STAGE26_LINUX_KERNEL_GUARD') == '1')


@pytest.mark.parametrize('case,event', [
    ('control-dns', 'socket.getaddrinfo'),
    ('control-socket', 'socket.__new__'),
    ('control-http', 'urllib.Request'),
    ('control-process', 'subprocess.Popen'),
    ('control-shell', 'os.system'),
    ('control-sdk', 'import:provider'),
])
def test_guard_detects_even_caught_attempt(case, event, tmp_path):
    proc = run_worker(case, tmp_path)
    report = result_of(proc)
    assert proc.returncode == 9, (report, proc.stderr[-1500:])
    assert report['completed'] is True  # контроль намеренно перехватил исключение
    assert report['events'] == [event]


def test_guard_is_installed_before_engine_import(tmp_path):
    proc = run_worker('control-preimport', tmp_path)
    report = result_of(proc)
    assert proc.returncode == 0 and report['completed'] is True
    assert report['events'] == []


def install_kernel_guard():
    """Необязательная Linux-проверка: TRAP завершает процесс при syscall.

    Не требуем эту библиотеку для Windows CI. Не используется в production.
    """
    import ctypes
    if not sys.platform.startswith('linux'):
        raise RuntimeError('Linux kernel guard requested on non-Linux')
    lib = ctypes.CDLL('libseccomp.so.2', use_errno=True)
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_rule_add.restype = ctypes.c_int
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_load.restype = ctypes.c_int
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    ctx = lib.seccomp_init(0x7fff0000)
    if not ctx:
        raise RuntimeError('seccomp_init failed')
    try:
        for syscall in ('socket', 'socketpair', 'socketcall', 'connect', 'bind', 'listen',
                        'accept', 'accept4', 'sendto', 'sendmsg', 'sendmmsg',
                        'recvfrom', 'recvmsg', 'recvmmsg', 'shutdown',
                        'io_uring_setup', 'execve', 'execveat'):
            nr = lib.seccomp_syscall_resolve_name(syscall.encode('ascii'))
            if nr < 0:
                if syscall in ('socket', 'connect', 'sendto', 'execve'):
                    raise RuntimeError('required syscall unresolved: ' + syscall)
                continue
            if lib.seccomp_rule_add(ctx, 0x00030000, nr, 0) != 0:
                raise RuntimeError('seccomp_rule_add failed: ' + syscall)
        if lib.seccomp_load(ctx) != 0:
            raise RuntimeError('seccomp_load failed')
    finally:
        lib.seccomp_release(ctx)


def install_python_guard(events):
    class Blocked(RuntimeError):
        pass

    def hook(event, args):
        category = None
        if (event.startswith('socket.') or event.startswith('http.client.')
                or event in {'urllib.Request', 'subprocess.Popen', 'os.system', 'os.exec',
                             'os.posix_spawn', 'os.fork', 'os.forkpty', 'os.startfile',
                             'os.startfile/2', 'webbrowser.open'}):
            category = event
        elif event == 'import' and args[0].split('.')[0] in {'anthropic', 'openai'}:
            category = 'import:provider'
        elif event == 'stage26.guard-check':
            raise Blocked('installed')
        if category:
            events.append(category)  # без адресов, данных и аргументов
            raise Blocked('Stage26: forbidden operation')

    sys.addaudithook(hook)
    try:
        sys.audit('stage26.guard-check')
    except Blocked:
        return Blocked
    raise RuntimeError('audit hook not installed')


def fixture(root, kind):
    suffix = {'pdf-text': 'pdf', 'pdf-redact': 'pdf', 'unknown-text': 'unknown'}.get(kind, kind)
    p = root / ('source.' + suffix)
    if kind in ('txt', 'md', 'unknown-text'):
        p.write_text(TEXT, encoding='utf-8')
    elif kind in ('csv', 'tsv'):
        sep = ',' if kind == 'csv' else '\t'
        p.write_text('Реквизит' + sep + 'Контакт\nТест' + sep + EMAIL + '\n', encoding='utf-8')
    elif kind == 'json':
        p.write_text(json.dumps({'contact': EMAIL, 'remote': URL}), encoding='utf-8')
    elif kind == 'html':
        p.write_text(f'<html><head><link rel="stylesheet" href="{URL}"></head>'
                     f'<body><p>{EMAIL}</p><img src="{URL}">'
                     f'<script src="{URL}"></script><a href="{URL}">Ссылка</a></body></html>',
                     encoding='utf-8')
    elif kind == 'xlsx':
        import openpyxl
        w = openpyxl.Workbook()
        w.active.append(['Контакт', 'Ссылка'])
        w.active.append([EMAIL, 'Тест'])
        w.active['B2'].hyperlink = URL
        w.save(p)
        w.close()
    elif kind == 'docx':
        from docx import Document
        from docx.oxml import OxmlElement
        from docx.oxml.ns import qn
        from docx.opc.constants import RELATIONSHIP_TYPE
        d = Document()
        paragraph = d.add_paragraph(TEXT)
        rid = paragraph.part.relate_to(URL, RELATIONSHIP_TYPE.HYPERLINK, is_external=True)
        link = OxmlElement('w:hyperlink')
        link.set(qn('r:id'), rid)
        run = OxmlElement('w:r')
        node = OxmlElement('w:t')
        node.text = 'Ссылка'
        run.append(node)
        link.append(run)
        paragraph._p.append(link)
        d.core_properties.author = EMAIL
        d.save(p)
    elif kind.startswith('pdf-'):
        import fitz
        with fitz.open() as d:
            page = d.new_page()
            page.insert_text((72, 72), EMAIL, fontsize=11)
            page.insert_link({'kind': fitz.LINK_URI, 'from': fitz.Rect(72, 90, 260, 110), 'uri': URL})
            d.set_metadata({'author': EMAIL})
            d.embfile_add('synthetic.txt', EMAIL.encode('ascii'))
            d.save(p)
    else:
        raise ValueError(kind)
    return p


def document_units(p):
    from pii_shield.documents import open_document
    d = open_document(p)
    try:
        return d.read_units()
    finally:
        for attr in ('_doc', '_wb'):
            resource = getattr(d, attr, None)
            if hasattr(resource, 'close'):
                resource.close()


def document_case(root, case):
    from pii_shield import Vault, mask_document, unmask_document, unmask_text, verify
    from pii_shield.tags import TAG_RE
    p = fixture(root, case)
    before = p.read_bytes()
    expected = document_units(p)
    report = mask_document(p, passphrase=PASSWORD, pdf_redact=(case == 'pdf-redact'))
    assert report.clean == (case == 'txt')
    if case != 'txt':
        assert any(f.kind.startswith('audit:') for f in report.residual)
    assert EMAIL not in report.masked_text and report.spans
    assert not verify(report.masked_text)
    assert json.loads(report.vault_path.read_text(encoding='utf-8'))['encrypted'] is True
    assert EMAIL.encode() not in report.vault_path.read_bytes()
    loaded = Vault.load(report.vault_path, PASSWORD)
    scope = loaded.meta['tag_scope_v1']
    assert len(scope) == 24 and '~p' + scope in report.masked_text
    token = next(m.group(0).strip() for m in TAG_RE.finditer(report.masked_text) if m.group('label') == 'EMAIL')
    assert unmask_text(token, loaded, mode='canonical') == (EMAIL, [])
    if case == 'pdf-redact':
        # Полное обратное восстановление исходного PDF не заявляется.
        from pii_shield.pdf_links import capture_pdf_links, restore_pdf_links_only
        assert capture_pdf_links(report.masked_path)['links'] == []
        dest = root / 'links-restored.pdf'
        restore_pdf_links_only(report.masked_path, dest, loaded.meta['pdf_links_v1'])
        assert capture_pdf_links(dest) == capture_pdf_links(p)
    else:
        out, unknown = unmask_document(report.masked_path, report.vault_path, passphrase=PASSWORD)
        assert not unknown
        if case == 'pdf-text':
            assert out.read_text(encoding='utf-8') == expected[0]
        else:
            assert document_units(out) == expected
    assert p.read_bytes() == before


def cli_case(root):
    from pii_shield.cli import main
    src = fixture(root, 'txt')
    masked, vault, restored, report = (root / x for x in ('masked.txt', 'vault.json', 'restored.txt', 'review.html'))
    assert main(['formats']) == 0
    assert main(['selftest']) == 0
    assert main(['scan', str(src)]) == 0
    assert main(['verify', str(src)]) == 1
    assert main(['mask', str(src), '-o', str(masked), '--vault', str(vault), '--pass-env', 'STAGE26_PASS']) == 0
    assert main(['verify', str(masked)]) == 0
    assert main(['unmask', str(masked), '--vault', str(vault), '-o', str(restored), '--pass-env', 'STAGE26_PASS']) == 0
    assert restored.read_text(encoding='utf-8') == TEXT
    assert main(['report', str(src), '-o', str(report)]) == 0
    assert 'guard ok' in report.read_text(encoding='utf-8')
    # Каждый dry-run использует отдельный Vault. Повторное использование
    # существующего пути запрещено: прежняя маска должна остаться обратимой.
    before = (masked.read_bytes(), vault.read_bytes())
    for provider in ('openai', 'anthropic', 'deepseek', 'ollama'):
        analysis_vault = root / (provider + '.analysis.vault.json')
        args = ['ask', str(src), '-p', 'Составь резюме.', '--dry-run', '--force',
                '--provider', provider, '--pass-env', 'STAGE26_PASS',
                '--vault', str(analysis_vault)]
        assert main(args) == 0
        saved = analysis_vault.read_bytes()
        assert json.loads(saved)['encrypted'] is True
        assert main(args) != 0
        assert analysis_vault.read_bytes() == saved
    assert (masked.read_bytes(), vault.read_bytes()) == before
    assert main(['unmask', str(masked), '--vault', str(vault), '-o', str(restored),
                 '--pass-env', 'STAGE26_PASS']) == 0
    assert restored.read_text(encoding='utf-8') == TEXT
    assert not (root / 'egress.jsonl').exists()


def mcp_case(root, case):
    import io
    from unittest.mock import patch
    import mcp_server
    assert mcp_server.VAULT_DIR == root / 'mcp-home' / 'vaults'
    def rpc(name, args):
        answer = mcp_server.handle({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                                    'params': {'name': name, 'arguments': args}})
        assert not answer['result']['isError']
        return json.loads(answer['result']['content'][0]['text'])
    if case == 'mcp-text':
        masked = rpc('mask_text', {'text': TEXT})
        assert masked['safe_to_send'] and EMAIL not in masked['masked_text']
        assert rpc('verify_text', {'text': masked['masked_text']})['safe_to_send']
        assert rpc('unmask_text', {'text': masked['masked_text'], 'vault_id': masked['vault_id'],
                                   'mode': 'sequential'})['text'] == TEXT
        assert json.loads((mcp_server.VAULT_DIR / (masked['vault_id'] + '.json')).read_text())['encrypted']
    elif case == 'mcp-document':
        src = fixture(root, 'docx')
        assert not rpc('scan_document', {'path': str(src)})['safe_to_send']
        masked = rpc('mask_document', {'path': str(src), 'include_text': True})
        assert not masked['safe_to_send'] and EMAIL not in masked['masked_text']
        restored = rpc('unmask_document', {'path': masked['masked_path'], 'vault_path': masked['vault_path']})
        assert not restored['unknown_tags']
        assert document_units(Path(restored['restored_path'])) == document_units(src)
    else:
        lines = '\n'.join(json.dumps({'jsonrpc': '2.0', 'id': i, 'method': method})
                          for i, method in enumerate(('initialize', 'tools/list', 'ping')))
        out = io.StringIO()
        with patch.object(sys, 'stdin', io.StringIO(lines)), patch.object(sys, 'stdout', out):
            assert mcp_server.main() == 0
        responses = [json.loads(line) for line in out.getvalue().splitlines()]
        assert len(responses) == 3 and len(responses[1]['result']['tools']) == 6


def local_case(root, case):
    from pii_shield import Vault, mask_document, mask_text, unmask_document, unmask_text, verify
    from pii_shield import llm, pipeline
    from pii_shield.masker import LeakGuardError
    from pii_shield.security_audit import audit_file
    assert llm.AUDIT_LOG == root / 'egress.jsonl'
    if case in FORMATS:
        document_case(root, case)
    elif case.startswith('review-'):
        from pii_shield.review import build_review_html
        kind = case[7:]
        src = fixture(root, 'pdf-text' if kind == 'pdf' else kind)
        page = build_review_html(src)
        assert ('class="guard ok"' in page) == (kind == 'txt')
        if kind != 'txt':
            assert 'class="guard bad"' in page and 'audit:' in page
        from bs4 import BeautifulSoup
        tree = BeautifulSoup(page, 'html.parser')
        assert not tree.find_all(['script', 'img', 'iframe', 'link', 'object', 'form'])
        policy = tree.find('meta', attrs={'http-equiv': 'Content-Security-Policy'})
        assert policy and "default-src 'none'" in policy['content']
        if kind == 'txt':
            from pii_shield import MaskConfig
            angle = BeautifulSoup(build_review_html(src, MaskConfig(style='angle')), 'html.parser')
            assert angle.select_one('.pair .tag').get_text() == '<EMAIL_1>'
    elif case == 'cli':
        cli_case(root)
    elif case.startswith('mcp-'):
        mcp_case(root, case)
    elif case.startswith('broken-'):
        p = root / ('broken.' + case[7:])
        p.write_bytes(b'Not a document. Synthetic fixture.')
        assert audit_file(p)
        with pytest.raises(Exception):
            mask_document(p, passphrase=PASSWORD)
        assert set(root.iterdir()) == {p}
    elif case == 'blocked-ask':
        src = fixture(root, 'pdf-text')
        with pytest.raises(LeakGuardError):
            pipeline.ask_document(src, 'Составь резюме.', provider='openai',
                                  allow_unverified=True, passphrase=PASSWORD)
    elif case == 'blocked-instruction':
        src = fixture(root, 'txt')
        with pytest.raises(LeakGuardError):
            pipeline.ask_document(src, EMAIL, provider='openai', allow_unverified=True, passphrase=PASSWORD)
    elif case == 'missing-password':
        src = fixture(root, 'txt')
        with pytest.raises(ValueError):
            mask_document(src)
        assert set(root.iterdir()) == {src}
    elif case == 'text-api':
        result = mask_text(TEXT)
        assert not verify(result.text)
        assert unmask_text(result.text, result.vault, 'sequential') == (TEXT, [])
        p = root / 'text-vault.json'
        result.vault.save(p, PASSWORD)
        assert Vault.load(p, PASSWORD).to_dict() == result.vault.to_dict()
    else:
        src = fixture(root, 'txt')
        report = mask_document(src, passphrase=PASSWORD)
        dest = root / 'destination.txt'
        dest.write_text('UNCHANGED', encoding='utf-8')
        masked = report.masked_path
        password, mode = PASSWORD, 'sequential'
        if case == 'wrong-password':
            password = 'WRONG-SYNTHETIC-PASSWORD'
        elif case == 'foreign-token':
            masked = root / 'answer.txt'
            scope = report.vault.meta['tag_scope_v1']
            wrong = ('f' if scope[0] != 'f' else '0') + scope[1:]
            masked.write_text(report.masked_text.replace(scope, wrong), encoding='utf-8')
            mode = 'canonical'
        elif case == 'tampered-export':
            masked.write_text(report.masked_text + ' Изменено.', encoding='utf-8')
        else:
            raise ValueError(case)
        with pytest.raises(ValueError):
            unmask_document(masked, report.vault_path, out=dest, passphrase=password, mode=mode)
        assert dest.read_text(encoding='utf-8') == 'UNCHANGED'
    assert not (root / 'egress.jsonl').exists()


def control_case(case, Blocked):
    import socket
    import urllib.request
    if case == 'control-preimport':
        assert 'pii_shield' not in sys.modules
        assert 'openai' not in sys.modules and 'anthropic' not in sys.modules
        return
    calls = {
        'control-dns': lambda: socket.getaddrinfo('stage26-control.example.invalid', 443),
        'control-socket': lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM),
        'control-http': lambda: urllib.request.urlopen(URL, timeout=1),
        'control-process': lambda: subprocess.Popen([sys.executable, '-c', 'pass']),
        'control-shell': lambda: os.system('echo synthetic-control'),
        'control-sdk': lambda: __import__('openai'),
    }
    try:
        calls[case]()
    except Blocked:
        pass
    else:
        raise AssertionError('positive control was not intercepted')


def worker(case, root, kernel):
    events = []
    completed = False
    if kernel:
        install_kernel_guard()
    Blocked = install_python_guard(events)
    try:
        if case == 'kernel-control':
            import ctypes
            ctypes.CDLL(None).socket(2, 1, 0)
            raise AssertionError('native socket was not trapped')
        if case.startswith('control-'):
            control_case(case, Blocked)
        else:
            sys.path.insert(0, str(ROOT))
            local_case(root, case)
        completed = True
    finally:
        print('STAGE26:' + json.dumps({'case': case, 'completed': completed,
                                      'events': events, 'kernel': kernel}), flush=True)
    return 9 if events else 0


if __name__ == '__main__':
    if len(sys.argv) != 5 or sys.argv[1] != '--worker':
        raise SystemExit('Run pytest test_stage26_offline.py')
    raise SystemExit(worker(sys.argv[2], Path(sys.argv[3]), sys.argv[4] == 'kernel'))

# -*- coding: utf-8 -*-
"""Synthetic desired-contract tests. Stage 30A: explicit DOCX breaks.

Регрессии на синтетических данных. Домен example.invalid зарезервирован.
Первые 12 проверок воспроизводят пять дефектов Stage 28 до исправления.
"""
import pytest
from docx import Document
from docx.enum.text import WD_BREAK
from pii_shield import mask_document, unmask_document, verify
from pii_shield.documents import open_document
from pii_shield.tags import STRICT_TAG_RE

EMAIL = 'stage30@example.invalid'
PASSWORD = 'SYNTHETIC-STAGE30A-ONLY'
CASES = [
    pytest.param('Текст', '', 'before', id='cyrillic-before'),
    pytest.param('', 'Текст', 'after', id='cyrillic-after'),
    pytest.param('PUBLIC', '', 'before', id='latin-before'),
    pytest.param('', 'PUBLIC', 'after', id='latin-after'),
    pytest.param('Текст ', '', 'before', id='space-before'),
    pytest.param('', ' Текст', 'after', id='space-after'),
]


def fixture(path, before, after, where, break_kind=WD_BREAK.PAGE):
    d = Document()
    p = d.add_paragraph()
    if before:
        p.add_run(before).bold = True
    if where == 'before':
        p.add_run().add_break(break_kind)
    p.add_run(EMAIL).italic = True
    if where == 'after':
        p.add_run().add_break(break_kind)
    if after:
        p.add_run(after).underline = True
    d.save(path)


def signature(path):
    p = Document(path).paragraphs[0]
    return [(r.text, r.bold, r.italic, r.underline,
             len(r._r.xpath('./w:br[@w:type="page"]')),
             len(r._r.xpath('./w:br[@w:type="column"]'))) for r in p.runs]


@pytest.mark.parametrize('before,after,where', CASES)
def test_exact_email_at_explicit_page_break(tmp_path, before, after, where):
    source = tmp_path / 'synthetic.docx'
    fixture(source, before, after, where)
    original = source.read_bytes()
    original_runs = signature(source)
    assert open_document(source).read_units()[0] == before + EMAIL + after
    report = mask_document(source, passphrase=PASSWORD)
    assert not report.clean  # structural gate must remain mandatory
    assert source.read_bytes() == original
    matches = [s for s in report.spans if s.label == 'EMAIL']
    assert [(s.start, s.end, s.value) for s in matches] == [
        (len(before), len(before) + len(EMAIL), EMAIL)]
    p = Document(report.masked_path).paragraphs[0]
    masked_runs = signature(report.masked_path)
    assert EMAIL not in p.text
    assert len(STRICT_TAG_RE.findall(p.text)) == 1
    assert STRICT_TAG_RE.sub('', p.text) == before + after
    assert sum(x[4] for x in masked_runs) == 1
    # Unchanged neighbouring runs and the break keep their properties.
    for i, original_run in enumerate(original_runs):
        if original_run[0] != EMAIL:
            assert masked_runs[i] == original_run
    restored, unknown = unmask_document(report.masked_path, report.vault_path,
                                         passphrase=PASSWORD)
    assert not unknown and signature(restored) == original_runs


@pytest.mark.parametrize('before,after,where', CASES[:4])
def test_structural_gate_and_residual_check_preserved(tmp_path, before, after, where):
    source = tmp_path / 'synthetic.docx'
    fixture(source, before, after, where)
    original = source.read_bytes()
    report = mask_document(source, passphrase=PASSWORD)
    assert not report.clean and source.read_bytes() == original
    visible = Document(report.masked_path).paragraphs[0].text
    if EMAIL in visible:
        assert verify(visible), 'remaining email must not escape review'
        assert any('email' in f.kind.lower() for f in report.residual)


def test_separate_column_break_has_same_boundary_contract(tmp_path):
    source = tmp_path / 'synthetic.docx'
    fixture(source, 'Текст', '', 'before', WD_BREAK.COLUMN)
    assert open_document(source).read_units()[0] == 'Текст' + EMAIL
    report = mask_document(source, passphrase=PASSWORD)
    assert not report.clean
    assert [s.value for s in report.spans if s.label == 'EMAIL'] == [EMAIL]
    assert sum(x[5] for x in signature(report.masked_path)) == 1


def test_no_invented_boundary_between_normal_runs(tmp_path):
    source = tmp_path / 'synthetic.docx'
    d = Document()
    p = d.add_paragraph()
    p.add_run('stage30@')
    p.add_run('example.invalid')
    d.save(source)
    report = mask_document(source, passphrase=PASSWORD)
    assert [s.value for s in report.spans if s.label == 'EMAIL'] == [EMAIL]
    assert not report.clean
    assert EMAIL not in report.masked_text


@pytest.mark.parametrize('kind', [WD_BREAK.PAGE, WD_BREAK.COLUMN])
@pytest.mark.parametrize('split', [8, 15, 20])
def test_crossing_email_not_silently_approved(tmp_path, kind, split):
    source = tmp_path / 'crossing.docx'
    d = Document()
    p = d.add_paragraph()
    p.add_run(EMAIL[:split]).bold = True
    p.add_run().add_break(kind)
    p.add_run(EMAIL[split:]).italic = True
    d.save(source)
    before = signature(source)
    report = mask_document(source, passphrase=PASSWORD)
    assert not report.clean
    assert any(f.kind == 'paranoid:docx-email-boundary' for f in report.residual)
    restored, unknown = unmask_document(report.masked_path, report.vault_path, passphrase=PASSWORD)
    assert not unknown and signature(restored) == before


def test_rendered_break_not_a_semantic_boundary(tmp_path):
    from docx.oxml import OxmlElement
    source = tmp_path / 'rendered.docx'
    d = Document()
    p = d.add_paragraph()
    p.add_run(EMAIL[:8])
    p.add_run()._r.append(OxmlElement('w:lastRenderedPageBreak'))
    p.add_run(EMAIL[8:])
    d.save(source)
    adapter = open_document(source)
    assert adapter.read_boundaries()[0] == ()
    report = mask_document(source, passphrase=PASSWORD)
    assert [s.value for s in report.spans if s.label == 'EMAIL'] == [EMAIL]
    assert not report.clean


def test_mixed_break_run_still_blocked(tmp_path):
    source = tmp_path / 'mixed.docx'
    d = Document()
    r = d.add_paragraph().add_run('Текст')
    r.add_break(WD_BREAK.PAGE)
    r.add_text(EMAIL)
    d.save(source)
    before = source.read_bytes()
    with pytest.raises(ValueError, match='нетекстовый элемент'):
        mask_document(source, passphrase=PASSWORD)
    assert source.read_bytes() == before
    assert not (tmp_path / 'mixed.masked.docx').exists()


def test_two_emails_separated_by_break(tmp_path):
    other = 'second@example.invalid'
    source = tmp_path / 'two.docx'
    d = Document()
    p = d.add_paragraph()
    p.add_run(EMAIL)
    p.add_run().add_break(WD_BREAK.PAGE)
    p.add_run(other)
    d.save(source)
    report = mask_document(source, passphrase=PASSWORD)
    assert [s.value for s in report.spans if s.label == 'EMAIL'] == [EMAIL, other]
    assert not report.clean


def test_coordinates_and_boundary_validation():
    from pii_shield.masker import mask_units
    text = 'PUBLIC' + EMAIL
    edits, findings = [], []
    masked, vault, spans = mask_units([text], boundaries=[(6,)],
                                       unit_edits=edits, boundary_findings=findings)
    assert [(s.start, s.end, s.value) for s in spans if s.label == 'EMAIL'] == [(6, len(text), EMAIL)]
    assert edits[0][0][:2] == (6, len(text))
    assert findings and masked[0].startswith('PUBLIC')
    for invalid in [[], [(0,)], [(len(text),)], [(6, 6)], [(7, 6)], [(True,)]]:
        with pytest.raises(ValueError):
            mask_units([text], boundaries=invalid)


def test_verify_keeps_flat_and_adds_boundary_evidence():
    text = 'PUBLIC' + EMAIL
    findings = verify(text, boundaries=(6,))
    assert {(f.kind, f.value, f.position) for f in verify(text)} <= {
        (f.kind, f.value, f.position) for f in findings}
    assert any(f.kind == 'EMAIL' and f.value == EMAIL and f.position == 6 for f in findings)
    assert any(f.kind == 'EMAIL' and f.value == text for f in findings)


def test_cli_scan_and_review_use_exact_boundaries(tmp_path, monkeypatch):
    from pii_shield import cli
    from pii_shield.review import build_review_html
    source = tmp_path / 'scan.docx'
    fixture(source, 'PUBLIC', '', 'before')
    captured = []
    monkeypatch.setattr(cli, '_print_spans', lambda spans, show: captured.extend(spans))
    assert cli.main(['scan', str(source)]) == 2
    assert [s.value for s in captured if s.label == 'EMAIL'] == [EMAIL]
    page = build_review_html(source)
    assert EMAIL in page and 'PUBLIC' + EMAIL not in page


def test_split_email_keeps_protective_fallback(tmp_path):
    source = tmp_path / 'split.docx'
    d = Document()
    p = d.add_paragraph()
    p.add_run('stage30@').bold = True
    p.add_run().add_break(WD_BREAK.PAGE)
    p.add_run('example.invalid').italic = True
    d.save(source)
    original = signature(source)
    report = mask_document(source, passphrase=PASSWORD)
    assert [s.value for s in report.spans if s.label == 'EMAIL'] == [EMAIL]
    assert EMAIL not in report.masked_text and not report.clean
    restored, unknown = unmask_document(report.masked_path, report.vault_path, passphrase=PASSWORD)
    assert not unknown and signature(restored) == original


def test_multiple_explicit_breaks(tmp_path):
    source = tmp_path / 'multiple.docx'
    d = Document()
    p = d.add_paragraph()
    p.add_run('PUBLIC')
    p.add_run().add_break(WD_BREAK.PAGE)
    p.add_run(EMAIL)
    p.add_run().add_break(WD_BREAK.COLUMN)
    p.add_run('second@example.invalid')
    p.add_run().add_break(WD_BREAK.PAGE)
    p.add_run('Текст')
    d.save(source)
    doc = open_document(source)
    assert doc.read_boundaries()[0] == (6, 6 + len(EMAIL), 6 + len(EMAIL) + len('second@example.invalid'))
    report = mask_document(source, passphrase=PASSWORD)
    assert [s.value for s in report.spans if s.label == 'EMAIL'] == [EMAIL, 'second@example.invalid']
    assert STRICT_TAG_RE.sub('', report.masked_units[0]) == 'PUBLICТекст'
    restored, unknown = unmask_document(report.masked_path, report.vault_path, passphrase=PASSWORD)
    assert not unknown and signature(restored) == signature(source)


def test_touched_mixed_run_fails_closed(tmp_path):
    source = tmp_path / 'mixed.docx'
    d = Document()
    r = d.add_paragraph().add_run('Текст')
    r.add_break(WD_BREAK.PAGE)
    r.add_text(EMAIL)
    d.save(source)
    before = source.read_bytes()
    target = tmp_path / 'existing.docx'
    target.write_bytes(before)
    assert open_document(source).read_boundaries()[0] == (5,)
    with pytest.raises(ValueError):
        mask_document(source, out=target, passphrase=PASSWORD)
    assert target.read_bytes() == before and source.read_bytes() == before
    assert not source.with_suffix('.docx.vault.json').exists()


def test_cli_and_review_agree(tmp_path, capsys):
    from pii_shield.cli import main
    from pii_shield.review import build_review_html
    source = tmp_path / 'review.docx'
    fixture(source, 'Текст', '', 'before')
    assert main(['scan', str(source), '--show']) == 2
    assert EMAIL in capsys.readouterr().out
    assert main(['verify', str(source)]) == 1
    captured = capsys.readouterr()
    assert EMAIL in captured.out + captured.err
    page = build_review_html(source)
    assert '1 замен' in page and 'проверка не пройдена' in page


@pytest.mark.parametrize('bad', [(0,), (100,), (5, 5), (6, 5), (True,)])
def test_invalid_boundaries_rejected(bad):
    from pii_shield.masker import find_spans_with_context
    with pytest.raises(ValueError):
        find_spans_with_context('Текст'+EMAIL, 'Email', boundaries=bad)


def test_mcp_scan_uses_boundary_evidence(tmp_path):
    import mcp_server
    source = tmp_path / 'mcp.docx'
    fixture(source, 'PUBLIC', '', 'before')
    original = source.read_bytes()
    result = mcp_server.t_scan_document({'path': str(source)})
    assert result['by_type'] == {'EMAIL': 1}
    assert not result['safe_to_send']
    assert any(f['kind'] == 'paranoid:docx-email-boundary' for f in result['residual'])
    assert EMAIL not in str(result)
    assert source.read_bytes() == original

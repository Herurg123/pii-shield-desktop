# -*- coding: utf-8 -*-
"""Synthetic Stage 28: precise DOCX replacement ranges and run layout."""
from pathlib import Path
from zipfile import ZipFile

import pytest
from docx import Document
from docx.enum.text import WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.opc.constants import RELATIONSHIP_TYPE as RT
from docx.shared import RGBColor, Pt

from pii_shield import MaskConfig, Vault, mask_document, unmask_document
from pii_shield.documents import open_document
from pii_shield.tags import STRICT_TAG_RE

PASSWORD = 'SYNTHETIC-STAGE28-ONLY'
EMAIL = 'example@example.invalid'


def styled(p, parts):
    for i, text in enumerate(parts):
        run = p.add_run(text)
        run.bold = i % 2 == 1
        run.italic = i % 3 == 2
        run.underline = i % 4 == 3
        run.font.color.rgb = RGBColor(i % 256, 64, 128)
        run.font.size = Pt(10 + i % 5)


def runs(p):
    return [r for x in p.iter_inner_content() for r in
            ([x] if hasattr(x, '_r') else x.runs)]


def signature(p):
    return [(r.text, r.bold, r.italic, r.underline,
             str(r.font.color.rgb), r.font.size) for r in runs(p)]


def snapshot(path):
    return [signature(p) for p in open_document(path)._paras]


def create(path, parts):
    doc = Document()
    styled(doc.add_paragraph(), parts)
    doc.save(path)


def roundtrip(src, *, cfg=None):
    original = src.read_bytes()
    report = mask_document(src, cfg=cfg, passphrase=PASSWORD)
    assert not report.clean  # structural gate retained
    assert EMAIL not in report.masked_text
    restored, unknown = unmask_document(report.masked_path, report.vault_path,
                                         passphrase=PASSWORD)
    assert not unknown and src.read_bytes() == original
    assert open_document(src).read_units() == open_document(restored).read_units()
    return report, restored


@pytest.mark.parametrize('parts', [
    ['Текст ', EMAIL, ' e-mail'],
    ['Перед ', 'example', '@example.invalid', ' после'],
    ['Перед ', 'exa', '', 'mple@', 'example.invalid', ' после'],
    ['Почта: ', EMAIL, '; затем ', EMAIL, '; конец'],
    ['Начало ', 'Ласточка Алексей Николаевич', ' / ', EMAIL, ' конец.'],
    [' ', EMAIL, ' '],
    [EMAIL, ' e-mail'],
    ['Текст ', EMAIL],
    ['Текст\t', EMAIL, '\nПодпись'],
    ['«', EMAIL, '» конец'],
    ['', EMAIL, ''],
], ids=['boundary', 'split', 'empty-run', 'repeated', 'two-entities',
        'spaces', 'start', 'end', 'tabs-breaks', 'quotes', 'empty-edges'])
def test_exact_run_roundtrip(tmp_path, parts):
    src = tmp_path / 'synthetic.docx'
    create(src, parts)
    before = snapshot(src)
    report, restored = roundtrip(src)
    assert snapshot(restored) == before
    with ZipFile(report.masked_path) as z:
        assert EMAIL.encode() not in z.read('word/document.xml')


@pytest.mark.parametrize('style', ['hash', 'bracket', 'angle'])
def test_tag_atomic_and_other_runs_unchanged(tmp_path, style):
    src = tmp_path / 'synthetic.docx'
    create(src, ['Текст ', EMAIL, ' e-mail'])
    report, restored = roundtrip(src, cfg=MaskConfig(style=style))
    p = Document(report.masked_path).paragraphs[0]
    assert [r.text for r in p.runs][::2] == ['Текст ', ' e-mail']
    assert STRICT_TAG_RE.fullmatch(p.runs[1].text)
    assert snapshot(restored) == snapshot(src)


def test_table_header_footer(tmp_path):
    src = tmp_path / 'synthetic.docx'
    doc = Document()
    styled(doc.sections[0].header.paragraphs[0], ['Текст ', EMAIL, ' e-mail'])
    styled(doc.sections[0].footer.paragraphs[0], ['Перед ', 'example', '@example.invalid', ' после'])
    table = doc.add_table(rows=2, cols=2)
    table.cell(0, 0).text = 'Показатель'
    table.cell(0, 1).text = 'Почта'
    table.cell(1, 0).text = 'Пример'
    styled(table.cell(1, 1).paragraphs[0], ['Текст ', EMAIL, ' e-mail'])
    doc.save(src)
    _, restored = roundtrip(src)
    assert snapshot(restored) == snapshot(src)


def test_hyperlink_visible_text(tmp_path):
    src = tmp_path / 'synthetic.docx'
    doc = Document()
    p = doc.add_paragraph('Текст ')
    rid = p.part.relate_to('https://stage28.example.invalid/', RT.HYPERLINK, is_external=True)
    link = OxmlElement('w:hyperlink')
    link.set(qn('r:id'), rid)
    for t in ['example', '@example.invalid']:
        r = OxmlElement('w:r')
        rpr = OxmlElement('w:rPr')
        rpr.append(OxmlElement('w:i'))
        r.append(rpr)
        text = OxmlElement('w:t')
        text.text = t
        r.append(text)
        link.append(r)
    p._p.append(link)
    p.add_run(' e-mail')
    doc.save(src)
    report, restored = roundtrip(src)
    assert snapshot(restored) == snapshot(src)
    assert Document(restored).paragraphs[0].hyperlinks[0].address == 'https://stage28.example.invalid/'
    assert Document(report.masked_path).paragraphs[0].hyperlinks[0].address.startswith('https://pii-redacted.invalid/')
    assert EMAIL not in Document(report.masked_path).paragraphs[0].text


def test_canonical_keeps_answer_styles(tmp_path):
    src = tmp_path / 'synthetic.docx'
    create(src, [EMAIL])
    report = mask_document(src, passphrase=PASSWORD)
    tag = report.masked_text.strip()
    answer = tmp_path / 'answer.docx'
    create(answer, ['Текст ', tag, ' e-mail'])
    restored, unknown = unmask_document(answer, report.vault_path,
                                         mode='canonical', passphrase=PASSWORD)
    assert not unknown
    assert [r.text for r in Document(restored).paragraphs[0].runs] == ['Текст ', EMAIL, ' e-mail']


def test_canonical_old_vault(tmp_path):
    # No new formatting metadata in a Vault created before Stage 28.
    v = Vault()
    tag = v.assign('EMAIL', EMAIL)
    path = tmp_path / 'old.json'
    v.save(path, PASSWORD)
    answer = tmp_path / 'answer.docx'
    create(answer, ['Текст ', tag, ' e-mail'])
    restored, unknown = unmask_document(answer, path, mode='canonical', passphrase=PASSWORD)
    assert not unknown
    assert [r.text for r in Document(restored).paragraphs[0].runs] == ['Текст ', EMAIL, ' e-mail']


def test_foreign_token_preserves_destination(tmp_path):
    src = tmp_path / 'synthetic.docx'
    create(src, [EMAIL])
    report = mask_document(src, passphrase=PASSWORD)
    answer = tmp_path / 'answer.docx'
    tag = report.masked_text.strip()
    scope = report.vault.meta['tag_scope_v1']
    other = ('0' if scope[0] != '0' else '1') + scope[1:]
    create(answer, [tag.replace(scope, other)])
    dest = tmp_path / 'existing.docx'
    create(dest, ['Прежний документ'])
    before = dest.read_bytes()
    with pytest.raises(ValueError):
        unmask_document(answer, report.vault_path, out=dest, mode='canonical', passphrase=PASSWORD)
    assert dest.read_bytes() == before


def test_page_break_in_touched_run_blocks_publication(tmp_path):
    src = tmp_path / 'synthetic.docx'
    doc = Document()
    run = doc.add_paragraph().add_run(EMAIL)
    run.add_break(WD_BREAK.PAGE)
    doc.save(src)
    dest = tmp_path / 'existing.docx'
    create(dest, ['Прежний документ'])
    before = dest.read_bytes()
    with pytest.raises(ValueError):
        mask_document(src, out=dest, passphrase=PASSWORD)
    assert dest.read_bytes() == before
    assert not src.with_suffix('.docx.vault.json').exists()


def test_original_stage25_fixture(tmp_path):
    import shutil
    source = Path(__file__).parent / 'samples' / 'zapiska.docx'
    src = tmp_path / 'stage25-fixture.docx'
    shutil.copyfile(source, src)
    _, restored = roundtrip(src)
    assert snapshot(restored) == snapshot(src)


def test_linked_section_headers(tmp_path):
    from docx.enum.section import WD_SECTION
    src = tmp_path / 'synthetic.docx'
    d = Document()
    styled(d.sections[0].header.paragraphs[0], ['Текст ', EMAIL, ' e-mail'])
    d.add_paragraph('Первая часть')
    d.add_section(WD_SECTION.NEW_PAGE)
    d.add_paragraph('Вторая часть')
    assert d.sections[1].header.is_linked_to_previous
    d.save(src)
    _, restored = roundtrip(src)
    assert snapshot(restored) == snapshot(src)


def test_legacy_sequential_bound_export(tmp_path):
    import hashlib
    v = Vault()
    v.meta['tag_scope_v1'] = '1234567890abcdef12345678'
    tag = v.assign('EMAIL', EMAIL)
    path = tmp_path / 'old.json'
    src = tmp_path / 'old.masked.docx'
    create(src, ['Текст ', tag, ' e-mail'])
    v.meta['export_sha256_v1'] = hashlib.sha256(src.read_bytes()).hexdigest()
    v.save(path, PASSWORD)
    restored, unknown = unmask_document(src, path, passphrase=PASSWORD)
    assert not unknown
    assert [r.text for r in Document(restored).paragraphs[0].runs] == ['Текст ', EMAIL, ' e-mail']


def test_canonical_split_token(tmp_path):
    src = tmp_path / 'synthetic.docx'
    create(src, [EMAIL])
    report = mask_document(src, passphrase=PASSWORD)
    tag = report.masked_text.strip()
    answer = tmp_path / 'answer.docx'
    create(answer, ['Текст ', tag[:10], tag[10:], ' e-mail'])
    restored, unknown = unmask_document(answer, report.vault_path,
                                         mode='canonical', passphrase=PASSWORD)
    assert not unknown
    assert [r.text for r in Document(restored).paragraphs[0].runs] == ['Текст ', EMAIL, '', ' e-mail']


@pytest.mark.parametrize('damage', ['missing-row', 'wrong-length', 'same-sum', 'wrong-hash', 'no-export-hash', 'wrong-schema'])
def test_damaged_layout_blocks_publication(tmp_path, damage):
    src = tmp_path / 'synthetic.docx'
    create(src, ['Текст ', EMAIL, ' e-mail'])
    report = mask_document(src, passphrase=PASSWORD)
    v = Vault.load(report.vault_path, PASSWORD)
    layout = v.meta['docx_run_layout_v1']
    row = layout['rows'][0]
    if damage == 'missing-row':
        layout['rows'].clear()
    elif damage == 'wrong-length':
        row['original_lengths'][0] += 1
    elif damage == 'same-sum':
        row['original_lengths'][0] += 1
        row['original_lengths'][1] -= 1
    elif damage == 'wrong-hash':
        row['original_sha256'] = '0' * 64
    elif damage == 'no-export-hash':
        del v.meta['export_sha256_v1']
    elif damage == 'wrong-schema':
        layout['schema'] = 999
    v.save(report.vault_path, PASSWORD)
    dest = tmp_path / 'existing.docx'
    create(dest, ['Прежний документ'])
    before = dest.read_bytes()
    with pytest.raises(ValueError):
        unmask_document(report.masked_path, report.vault_path, out=dest, passphrase=PASSWORD)
    assert dest.read_bytes() == before


def test_layout_only_in_encrypted_vault(tmp_path):
    import json
    src = tmp_path / 'synthetic.docx'
    create(src, ['Текст ', EMAIL, ' e-mail'])
    report = mask_document(src, passphrase=PASSWORD)
    text = report.vault_path.read_text(encoding='utf-8')
    assert json.loads(text)['encrypted'] is True
    assert 'docx_run_layout_v1' not in text and EMAIL not in text
    assert 'docx_run_layout_v1' in Vault.load(report.vault_path, PASSWORD).meta
    with ZipFile(report.masked_path) as z:
        assert all(b'docx_run_layout_v1' not in z.read(x) for x in z.namelist())


def test_edited_export_layout_blocks_publication(tmp_path):
    src = tmp_path / 'synthetic.docx'
    create(src, ['Текст ', EMAIL, ' e-mail'])
    report = mask_document(src, passphrase=PASSWORD)
    d = Document(report.masked_path)
    p = d.paragraphs[0]
    p.runs[0].text += p.runs[1].text
    p.runs[1].text = ''
    d.save(report.masked_path)
    dest = tmp_path / 'existing.docx'
    create(dest, ['Прежний документ'])
    before = dest.read_bytes()
    with pytest.raises(ValueError):
        unmask_document(report.masked_path, report.vault_path, out=dest, passphrase=PASSWORD)
    assert dest.read_bytes() == before


def test_untouched_page_break_preserved(tmp_path):
    src = tmp_path / 'synthetic.docx'
    d = Document()
    p = d.add_paragraph()
    p.add_run('Текст ').add_break(WD_BREAK.PAGE)
    p.add_run(EMAIL)
    d.save(src)
    report, restored = roundtrip(src)
    for path in (report.masked_path, restored):
        assert Document(path).paragraphs[0].runs[0]._r.xpath('./w:br[@w:type="page"]')


def test_bad_edit_ranges_do_not_publish(tmp_path):
    src = tmp_path / 'synthetic.docx'
    create(src, ['Текст ', EMAIL, ' e-mail'])
    doc = open_document(src)
    dest = tmp_path / 'existing.docx'
    create(dest, ['Прежний документ'])
    before = dest.read_bytes()
    with pytest.raises(ValueError):
        doc.write_units(['Новый текст'] + doc.read_units()[1:], dest,
                        edits=[[(10000, 10001, 'x')]] + [[] for _ in doc.read_units()[1:]])
    assert dest.read_bytes() == before


def test_randomized_run_projection():
    # Independent character-by-character oracle: assign unchanged characters
    # to the original run; replacement inherits the first replaced character.
    import random
    from pii_shield.documents import _run_plan
    rng = random.Random(28001)
    for _ in range(100):
        parts = [''.join(rng.choices('abcdef 123', k=rng.randrange(0, 9))) for _ in range(8)]
        old = ''.join(parts)
        if len(old) < 4:
            continue
        p = Document().add_paragraph()
        styled(p, parts)
        owners = [i for i, part in enumerate(parts) for _ in part]
        a, b, c, e = sorted(rng.sample(range(len(old) + 1), 4))
        edits = [(a, b, 'REPLACEMENT'), (c, e, 'X')]
        expected = ['' for _ in parts]
        replacements = {start: (end, repl) for start, end, repl in edits}
        pos = 0
        while pos < len(old):
            if pos in replacements:
                end, repl = replacements[pos]
                expected[owners[pos]] += repl
                pos = end
            else:
                expected[owners[pos]] += old[pos]
                pos += 1
        new = old[:a] + 'REPLACEMENT' + old[b:c] + 'X' + old[e:]
        assert ''.join(expected) == new
        _, original, actual = _run_plan(p, old, new, edits)
        assert original == parts and actual == expected

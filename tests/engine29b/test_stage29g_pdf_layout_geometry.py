# -*- coding: utf-8 -*-
"""Stage 29G: физические границы PDF, только синтетические данные."""
from inspect import signature
from types import SimpleNamespace

import pytest
from pii_shield.documents import PdfAdapter


def test_api_legacy():
    calls = []

    class Page:
        def find_tables(self, *, strategy=None):
            calls.append(strategy)
            return 'legacy'

    assert PdfAdapter._find_address_tables(Page()) == 'legacy'
    assert calls == [None]


def test_api_explicit_keyword():
    calls = []

    class Page:
        def find_tables(self, *, use_layout=True):
            calls.append(use_layout)
            return 'lines'

    assert PdfAdapter._find_address_tables(Page()) == 'lines'
    assert calls == [False]


@pytest.mark.parametrize('modern', [False, True])
def test_api_delegate(monkeypatch, modern):
    from pymupdf import table
    calls = []

    def old(page):
        calls.append({})
        return 'old'

    def new(page, *, use_layout=True):
        calls.append({'use_layout': use_layout})
        return 'new'

    class Page:
        def find_tables(self, **kwargs):
            return table.find_tables(self, **kwargs)

    monkeypatch.setattr(table, 'find_tables', new if modern else old)
    assert PdfAdapter._find_address_tables(Page()) == ('new' if modern else 'old')
    assert calls == ([{'use_layout': False}] if modern else [{}])


def test_api_ambiguous_delegate_does_not_run(monkeypatch):
    from pymupdf import table
    calls = []

    def unknown(page, **kwargs):
        calls.append(kwargs)
        return None

    class Page:
        def find_tables(self, **kwargs):
            return table.find_tables(self, **kwargs)

    monkeypatch.setattr(table, 'find_tables', unknown)
    with pytest.raises(ValueError, match='Неподтверждённая сигнатура'):
        PdfAdapter._find_address_tables(Page())
    assert not calls


@pytest.mark.parametrize('delegated', [False, True])
def test_api_positional_only_does_not_run(monkeypatch, delegated):
    from pymupdf import table
    calls = []

    def positional(page, use_layout=True, /):
        calls.append(use_layout)
        return None

    class Page:
        def find_tables(self, **kwargs):
            return table.find_tables(self, **kwargs)

    monkeypatch.setattr(table, 'find_tables', positional)
    if not delegated:
        monkeypatch.setattr(Page, 'find_tables', positional)
    with pytest.raises(ValueError, match='Неподдерживаемая сигнатура'):
        PdfAdapter._find_address_tables(Page())
    assert not calls


@pytest.mark.parametrize('delegated', [False, True])
def test_api_typeerror_is_not_retried(monkeypatch, delegated):
    from pymupdf import table
    calls = []

    def bad(page, *, use_layout=True):
        calls.append(use_layout)
        raise TypeError('synthetic internal geometry failure')

    class Page:
        def find_tables(self, **kwargs):
            return table.find_tables(self, **kwargs)

    monkeypatch.setattr(table, 'find_tables', bad)
    if not delegated:
        monkeypatch.setattr(Page, 'find_tables', bad)
    with pytest.raises(TypeError, match='synthetic internal geometry failure'):
        PdfAdapter._find_address_tables(Page())
    assert calls == [False]


def test_api_native_physical_grid():
    import fitz
    import pymupdf
    sentinel = object()
    global_before = getattr(pymupdf, '_layout_enabled', sentinel)
    with fitz.open() as doc:
        page = doc.new_page(width=800, height=500)
        page.draw_rect(fitz.Rect(30, 30, 770, 250))
        page.draw_line((170, 30), (170, 250))
        page.draw_line((30, 155), (770, 155))
        for xy, txt in [((40, 50), 'Header'), ((180, 50), 'Value'),
                        ((40, 175), 'Next'), ((180, 175), 'Other')]:
            page.insert_text(xy, txt)
        before = page.get_text('text')
        tables = PdfAdapter._find_address_tables(page).tables
        assert len(tables) == 1
        assert {tuple(cell) for cell in tables[0].cells} == {
            (30, 30, 170, 155), (170, 30, 770, 155),
            (30, 155, 170, 250), (170, 155, 770, 250),
        }
        assert page.get_text('text') == before
    assert getattr(pymupdf, '_layout_enabled', sentinel) == global_before


def _simulate_layout_grid(page):
    # Геометрия синтетической таблицы из Windows R2: ложная сетка 4x3.
    xs = (40, 169, 171, 492.3500671386719)
    ys = (42.3828125, 56.55859375, 156, 182.45703125, 194.875)
    rows = [SimpleNamespace(cells=[(a, y0, b, y1) for a, b in zip(xs, xs[1:])])
            for y0, y1 in zip(ys, ys[1:])]
    return SimpleNamespace(tables=[SimpleNamespace(rows=rows)])


@pytest.mark.parametrize('interleaved', [False, True])
def test_adapter_uses_physical_grid_not_inferred_layout(tmp_path, monkeypatch, interleaved):
    import fitz
    from pymupdf import table
    from pii_shield import mask_units, unmask_text, verify_units
    from test_stage29b_long_addresses import HEADER, PREFIX, STREET, TAIL, make_table_pdf

    original = table.find_tables
    calls = []

    def delegate(page, *, use_layout=True):
        calls.append(use_layout)
        if use_layout:
            return _simulate_layout_grid(page)
        if 'use_layout' in signature(original).parameters:
            return original(page, use_layout=False)
        return original(page)

    def public(self, **kwargs):
        return table.find_tables(self, **kwargs)

    monkeypatch.setattr(table, 'find_tables', delegate)
    monkeypatch.setattr(fitz.Page, 'find_tables', public)
    path = tmp_path / 'synthetic.pdf'
    lines = (PREFIX.rstrip(), STREET + ', ' + TAIL)
    make_table_pdf(path, lines, interleaved=interleaved)
    raw = path.read_bytes()
    adapter = PdfAdapter(path)
    try:
        units = adapter.read_units()
        regions = adapter.read_address_regions()
        assert calls == [False]
        rs = regions[0]
        assert rs[0].start == 0 and rs[-1].end == len(units[0])
        assert all(a.end == b.start for a, b in zip(rs, rs[1:]))
        warnings, residual = [], []
        masked, vault, spans = mask_units(units, address_regions=regions,
                                          boundary_findings=warnings, masked_findings=residual)
        if interleaved:
            assert any(r.context == HEADER and not r.reliable and
                       r.geometry_reason == 'pdf_interleaved_cell' for r in rs)
            assert masked == units and not [s for s in spans if s.label == 'ADDRESS']
            assert any(f.kind == 'paranoid:address-geometry' and not f.replaceable
                       for f in verify_units(units, address_regions=regions))
        else:
            assert len(rs) == 4 and all(r.reliable for r in rs)
            assert rs[1].context == HEADER
            addr = '\n'.join(lines)
            assert units[0][rs[1].start:rs[1].end] == addr + '\n'
            assert masked == [units[0].replace(addr, '#ADDRESS_1#')]
            assert not warnings and not residual
            assert unmask_text(masked[0], vault, 'sequential') == (units[0], [])
        assert adapter.read_units() == units
        assert path.read_bytes() == raw
    finally:
        adapter._doc.close()


@pytest.mark.parametrize('mode', ['internal_error', 'ambiguous_api', 'none_result'])
def test_adapter_uncertain_table_geometry_fails_closed(tmp_path, monkeypatch, mode):
    import fitz
    from pymupdf import table
    from pii_shield import verify_units
    from test_stage29b_long_addresses import PREFIX, STREET, TAIL, make_table_pdf
    calls = []

    def bad(page, *, use_layout=True):
        calls.append(use_layout)
        if mode == 'none_result':
            return None
        raise TypeError('synthetic internal geometry failure')

    def unknown(page, **kwargs):
        calls.append(kwargs)
        return None

    def public(self, **kwargs):
        return table.find_tables(self, **kwargs)

    monkeypatch.setattr(table, 'find_tables', unknown if mode == 'ambiguous_api' else bad)
    monkeypatch.setattr(fitz.Page, 'find_tables', public)
    path = tmp_path / 'synthetic.pdf'
    make_table_pdf(path, (PREFIX.rstrip(), STREET + ', ' + TAIL))
    raw = path.read_bytes()
    adapter = PdfAdapter(path)
    try:
        units = adapter.read_units()
        regions = adapter.read_address_regions()
        assert calls == ([] if mode == 'ambiguous_api' else [False])
        assert len(regions[0]) == 1
        r = regions[0][0]
        assert (r.start, r.end, r.reliable, r.geometry_reason) == (
            0, len(units[0]), False, 'pdf_table_geometry_error')
        assert any(f.kind == 'paranoid:address-geometry' and not f.replaceable
                   for f in verify_units(units, address_regions=regions))
        assert path.read_bytes() == raw
    finally:
        adapter._doc.close()

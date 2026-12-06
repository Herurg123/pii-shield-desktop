# -*- coding: utf-8 -*-
"""Синтетические регрессии Stage 29: адреса в текстовом слое PDF.

Контрольная версия до исправления: 8 passed, 6 failed в исходных 14 тестах.
Все адреса сконструированы для теста; 000000 — искусственный индекс.
"""
from pathlib import Path

import pytest
from pii_shield import Vault, mask_text, mask_units, unmask_text, verify
from pii_shield.documents import open_document

HEADER = 'Юридический адрес'
PREFIX = '000000, г. Тестоград, ул. Синтетическая'
TAIL = 'д. 987, офис 654'
NEIGHBOR = 'Назначение: обработка материалов'
CASES = [
    pytest.param((PREFIX + ', ' + TAIL,), id='one-line'),
    pytest.param((PREFIX + ',', TAIL), id='wrap-before-house'),
    pytest.param(('000000, г. Тестоград, ул.', 'Синтетическая, ' + TAIL), id='wrap-after-marker'),
    pytest.param((PREFIX, 'Тестовая, ' + TAIL), id='wrap-street-name'),
    pytest.param((PREFIX + ',', '987, офис 654'), id='no-house-marker'),
    pytest.param(('000000, Тестоград, Синтетическая,', '987, офис 654'), id='unmarked-city-street'),
]


def make_pdf(path: Path, lines: tuple[str, ...]) -> None:
    import fitz
    with fitz.open() as document:
        page = document.new_page()
        page.draw_rect(fitz.Rect(40, 40, 555, 145))
        page.draw_line((165, 40), (165, 145))
        writer = fitz.TextWriter(page.rect)
        font = fitz.Font('cjk')
        writer.append((48, 62), HEADER, font=font, fontsize=10)
        for i, line in enumerate(lines):
            writer.append((180, 62 + i * 18), line, font=font, fontsize=10)
        writer.append((48, 170), NEIGHBOR, font=font, fontsize=10)
        writer.write_text(page)
        document.save(path)


def assert_masked(source, masked, vault, spans, address):
    # Проверяем не просто наличие ADDRESS или отсутствие находок verify(),
    # а полный исходный диапазон, точное восстановление и отсутствие утечки.
    tags = [s for s in spans if s.label == 'ADDRESS']
    assert len(tags) == 1
    assert tags[0].value == address
    assert 'Тестоград' not in masked
    assert 'Синтетическая' not in masked
    assert '987' not in masked and '654' not in masked
    assert HEADER in masked and NEIGHBOR in masked
    assert not verify(masked)
    restored, unknown = unmask_text(masked, vault, mode='sequential')
    assert restored == source and not unknown


@pytest.mark.parametrize('lines', CASES)
def test_plain_text_address(lines):
    address = '\n'.join(lines)
    source = HEADER + '\n' + address + '\n' + NEIGHBOR + '\n'
    result = mask_text(source)
    assert_masked(source, result.text, result.vault, result.spans, address)


@pytest.mark.parametrize('lines', CASES)
def test_pdf_address(lines, tmp_path):
    path = tmp_path / 'synthetic_address.pdf'
    make_pdf(path, lines)
    original = path.read_bytes()
    doc = open_document(path)
    try:
        units = doc.read_units()
    finally:
        doc._doc.close()
    address = '\n'.join(lines)
    expected = HEADER + '\n' + address + '\n' + NEIGHBOR + '\n'
    # Если это падает, ошибка находится в извлечении или порядке чтения.
    assert units == [expected]
    vault = Vault()
    vault.meta['tag_scope_v1'] = '1234567890abcdef12345678'
    masked, vault, spans = mask_units(units, vault=vault, contexts=[''])
    assert_masked(expected, masked[0], vault, spans, address)
    assert '~p1234567890abcdef12345678' in masked[0]
    assert path.read_bytes() == original


def test_header_and_nonsensitive_text_unchanged():
    source = HEADER + '\nНе указан\n' + NEIGHBOR
    assert mask_text(source).text == source


def test_foreign_scope_rejected():
    source = HEADER + ': ' + PREFIX + ', ' + TAIL
    vault = Vault()
    vault.meta['tag_scope_v1'] = '1234567890abcdef12345678'
    result = mask_text(source, vault=vault)
    changed = result.text.replace('1234567890abcdef12345678', 'abcdef1234567890abcdef12')
    assert changed != result.text
    restored, unknown = unmask_text(changed, vault, mode='canonical')
    assert unknown and 'Тестоград' not in restored


@pytest.mark.parametrize('separator', ['\n', '\r\n', ': '])
def test_original_offsets_and_canonical(separator):
    address = PREFIX + '\r\nТестовая, ' + TAIL
    source = HEADER + separator + address + '\r\n' + NEIGHBOR
    result = mask_text(source)
    assert_masked(source, result.text, result.vault, result.spans, address)
    assert result.vault.canonical_of('ADDRESS', 1) == address
    assert unmask_text('#ADDRESS_1#', result.vault, 'canonical') == (address, [])


@pytest.mark.parametrize('style', ['hash', 'bracket', 'angle'])
def test_context_cell_and_repeated_address(style):
    from pii_shield import MaskConfig
    address = '000000, Тестоград, Синтетическая,\n987, офис 654'
    vault = Vault(style=style)
    vault.meta['tag_scope_v1'] = '1234567890abcdef12345678'
    units = [address, 'Обработка материалов', address]
    masked, vault, spans = mask_units(units, vault, MaskConfig(style=style),
                                     [HEADER, '', HEADER])
    assert masked[0] == masked[2] == vault.rendered('ADDRESS_1')
    assert masked[1] == units[1]
    assert len(vault.entities) == 1 and len(spans) == 2
    state = {}
    assert [unmask_text(u, vault, 'sequential', state)[0] for u in masked] == units
    assert not verify(HEADER + ': ' + masked[0])


@pytest.mark.parametrize('source', [
    HEADER + '\n#ADDRESS_1#интетическая\nТестовая, ' + TAIL,
    HEADER + ': неизвестная строка адреса',
    HEADER + ': ' + 'X' * 300,
    HEADER + '\n#ADDRESS_1#\nнеизвестно\nнеизвестно\nнеизвестно\nпродолжение',
    '#ADDRESS_1#интетическая',
    '#ADDRESS_1#, офис 654',
    '#ADDRESS_1#\nд. 987',
    '#ADDRESS_1#\nТестовая, д. 987',
    '#ADDRESS_1#\n987, офис 654',
])
def test_ambiguous_residual_blocks_clean(source):
    assert any(f.kind.startswith('paranoid:address-') for f in verify(source))


@pytest.mark.parametrize('source', [
    HEADER + ': Не указан',
    HEADER + ': #ADDRESS_1#.',
    HEADER + '\nНет данных\n' + NEIGHBOR,
    HEADER + ': #ADDRESS_1#; Сумма: 100 рублей',
    HEADER + ': #ADDRESS_1#, ИНН: #INN_1#',
    'Мы согласовали юридический адрес организации.',
    'Назначение: обработка материалов\nСумма: 100 рублей',
])
def test_non_address_or_completed_fields(source):
    assert mask_text(source).text == source
    assert not verify(source)


def test_unlabelled_wrapped_name_with_structural_anchors():
    address = PREFIX + '\nТестовая, ' + TAIL
    result = mask_text(address)
    assert result.text == '#ADDRESS_1#'
    assert result.spans[0].value == address
    assert unmask_text(result.text, result.vault, 'sequential') == (address, [])


def test_short_address_keeps_whole_street():
    result = mask_text(PREFIX)
    assert result.text == '#ADDRESS_1#'
    assert result.spans[0].value == PREFIX


def test_neighbour_fields_not_consumed():
    address = PREFIX + ', ' + TAIL
    source = HEADER + ': ' + address + '; ' + NEIGHBOR + '\nСумма: 100 рублей'
    result = mask_text(source)
    assert result.text == HEADER + ': #ADDRESS_1#; ' + NEIGHBOR + '\nСумма: 100 рублей'
    assert result.spans[0].value == address
    assert not verify(result.text)
    assert unmask_text(result.text, result.vault, 'sequential') == (source, [])


def test_short_address_without_space_after_marker():
    address = PREFIX.replace('ул. ', 'ул.')
    result = mask_text(address)
    assert result.text == '#ADDRESS_1#' and result.spans[0].value == address

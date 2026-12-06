"""Synthetic regressions: tolerant token spellings cannot clear address evidence."""
from unittest.mock import patch

import pytest
from pii_shield import AddressRegion, LeakGuardError, Vault, ask_document, llm, mask_text, unmask_text, verify, verify_units
from pii_shield.tags import STRICT_TAG_RE

STREET = 'ул. Условная Тестовая'
POSTAL = '000000, г. Тестоград, ' + STREET
SCOPE = '1234567890abcdef12345678'


def address_findings(text):
    return [f for f in verify(text) if f.kind.startswith('paranoid:address-')]


def assert_review(text, needle='Условная Тестовая'):
    findings = address_findings(text)
    assert findings, repr(text)
    assert any(f.end is not None and needle in f.value for f in findings), findings
    for f in findings:
        if f.end is not None:
            assert 0 <= f.position < f.end <= len(text)
            assert text[f.position:f.end] == f.value
            assert not any(f.position < m.end() and m.start() < f.end for m in STRICT_TAG_RE.finditer(text))
    return findings


@pytest.mark.parametrize('marker', ['IP_1', 'IP-1', 'IP 1', '# IP_1 #', '**IP_1**', 'INN_1', 'ADDRESS-1'])
@pytest.mark.parametrize('template', [
    STREET + ' {marker}\n#ADDRESS_1#',
    POSTAL + ' {marker}',
    STREET + ' {marker}',
    STREET + ' {marker} #ADDRESS_1#',
    '#ADDRESS_1#\n' + STREET + ' {marker}',
    'Адрес: ' + STREET + ' {marker}',
])
def test_uncertain_tag_does_not_hide_address(marker, template):
    source = template.format(marker=marker)
    result = mask_text(source)
    assert 'Условная Тестовая' in result.text
    findings = assert_review(result.text)
    assert all(not f.replaceable for f in findings if marker in f.value)
    with pytest.raises(LeakGuardError):
        llm.assert_egress_clean(result.text)


@pytest.mark.parametrize('token', ['#IP_1#', '[[IP_1]]', '<IP_1>', '#IP_1#~p' + SCOPE])
@pytest.mark.parametrize('template', [
    POSTAL + ' {token}',
    POSTAL + ' {token}\n#ADDRESS_1#',
    STREET + ' {token} #ADDRESS_1#',
    '{token} ' + STREET + ' #ADDRESS_1#',
    '000000, {token} ' + STREET,
])
def test_other_strict_token_does_not_clear_address(token, template):
    source = template.format(token=token)
    result = mask_text(source)
    assert token in result.text
    assert_review(result.text)
    with pytest.raises(LeakGuardError):
        llm.assert_egress_clean(result.text)


@pytest.mark.parametrize('suffix', ['\n#ADDRESS_1#', '\r\n#ADDRESS_1#', ' #ADDRESS_1#'])
def test_precise_residue_without_crossing_neighbor(suffix):
    source = STREET + ' IP_1; Назначение: обычный текст' + suffix
    findings = assert_review(source)
    assert all('Назначение' not in f.value and 'обычный текст' not in f.value for f in findings)


@pytest.mark.parametrize('reliable', [True, False])
def test_unit_warning_with_region(reliable):
    source = POSTAL + ' IP_1'
    findings = verify_units([source], address_regions=[(AddressRegion(0, len(source), reliable=reliable),)])
    assert findings and all(f.unit_index == 0 for f in findings)
    if reliable:
        assert any(f.kind == 'paranoid:address-field' and f.value == source and not f.replaceable for f in findings)
    else:
        assert any(f.kind == 'paranoid:address-geometry' and not f.replaceable for f in findings)


@pytest.mark.parametrize('source', [STREET + ' IP_1', POSTAL + ' IP_1'])
def test_pipeline_and_provider_reject_unmasked_address(source, tmp_path):
    src = tmp_path / 'synthetic.txt'
    src.write_text(source, encoding='utf-8')
    with patch.object(llm, 'send', side_effect=AssertionError('unexpected dispatch')) as send:
        with pytest.raises(LeakGuardError):
            ask_document(src, 'Summarize', passphrase='synthetic-only-passphrase')
        assert not send.called
    with patch.object(llm, '_dispatch_provider', side_effect=AssertionError('unexpected dispatch')) as dispatch, patch.object(llm, '_audit'):
        with pytest.raises(LeakGuardError):
            llm.call_provider('openai', 'Summarize', source)
        with pytest.raises(LeakGuardError):
            llm.send(source, 'Summarize', provider='openai')
        assert not dispatch.called
    assert src.read_text(encoding='utf-8') == source


@pytest.mark.parametrize('style', ['hash', 'bracket', 'angle'])
@pytest.mark.parametrize('scoped', [False, True])
def test_complete_address_and_token_restore(style, scoped):
    source = 'Адрес: ' + POSTAL + ', д. 987\nНазначение: условный текст'
    vault = Vault(style=style)
    if scoped:
        vault.meta['tag_scope_v1'] = SCOPE
    result = mask_text(source, vault=vault)
    assert 'Условная Тестовая' not in result.text
    assert not verify(result.text)
    assert unmask_text(result.text, vault, 'sequential') == (source, [])


@pytest.mark.parametrize('source', [
    'Описание IP_1', 'с учетом условных работ IP_1', 'С Условной задачей IP_1',
    'Адрес: #ADDRESS_1#\nОписание IP_1', '#ADDRESS_1# #IP_1#',
    '000000, номер изделия IP_1',
])
def test_negative_prose(source):
    assert not address_findings(source)


@pytest.mark.parametrize('marker', ['IP_1', 'IP-1', 'IP 1', '# IP_1 #'])
def test_tolerant_restoration_is_unchanged(marker):
    report = mask_text('192.0.2.123')
    assert unmask_text(marker, report.vault, 'canonical') == ('192.0.2.123', [])


@pytest.mark.parametrize('marker', ['IP_1', 'IP-1', '# IP_1 #'])
@pytest.mark.parametrize('template', ['{marker} ' + STREET, '{marker} ' + STREET + ' {marker}', '000000\n, г. Тестоград, ' + STREET + ' {marker}'])
def test_loose_marker_before_or_around_residue(marker, template):
    text = template.format(marker=marker)
    findings = assert_review(text)
    assert all(not f.replaceable for f in findings if f.end is not None)
    with pytest.raises(LeakGuardError):
        llm.assert_egress_clean(text)


@pytest.mark.parametrize('text', ['#ADDRESS_1#IP_1', 'Адрес: #ADDRESS_1#IP_1', '#ADDRESS_1#~p' + SCOPE + 'IP_1'])
def test_attached_loose_tag_never_authorizes_partial_replacement(text):
    findings = address_findings(text)
    assert findings and not any(f.replaceable for f in findings)


@pytest.mark.parametrize('separator', ['\t', '; ', ' Назначение: '])
def test_review_does_not_consume_adjacent_field(separator):
    text = STREET + ' IP_1' + separator + 'обычный текст\n#ADDRESS_1#'
    findings = assert_review(text)
    assert all('обычный текст' not in f.value for f in findings)


def test_name_cell_tolerant_marker_cannot_be_a_full_name():
    # The unrelated person-cell guard is conservative: full-cell fallback
    # requires two/three Cyrillic words and cannot accept a numeric tag.
    from pii_shield.names_ru import person_from_cell
    from pii_shield.masker import find_spans_with_context
    assert person_from_cell('Условнов Иван IP_1', 'ФИО') is None
    assert find_spans_with_context('Условнов Иван', 'ФИО')


@pytest.mark.parametrize('marker', ['IP_1', '#IP_1#', '#IP_1#~p' + SCOPE])
@pytest.mark.parametrize('inside_street', [False, True])
def test_region_partition_cannot_clear_tag_address_evidence(marker, inside_street):
    text = STREET + ' ' + marker + '\n#ADDRESS_1#'
    cut = text.index('Тестовая') if inside_street else text.index(marker)
    regions = (AddressRegion(0,cut),AddressRegion(cut,len(text)))
    findings = verify_units([text],address_regions=[regions])
    geometry = [f for f in findings if f.kind == 'paranoid:address-geometry']
    assert geometry
    assert any('cross_region_tag_address_residual' in f.geometry_reasons for f in geometry)
    for f in geometry:
        assert not f.replaceable and f.end is None
        assert any(text[a:b] == STREET for a,b in f.diagnostic_ranges)
        assert all(not any(a < m.end() and m.start() < b for m in STRICT_TAG_RE.finditer(text)) for a,b in f.diagnostic_ranges)
    from pii_shield import mask_units
    boundary=[];residual=[]
    masked,vault,spans=mask_units([text],address_regions=[regions],boundary_findings=boundary,masked_findings=residual)
    assert masked==[text] and not spans and not vault.entities
    assert any(f.kind=='paranoid:address-geometry' for f in boundary+residual)


def test_complete_local_address_not_geometry_conflict_due_to_independent_token():
    address=POSTAL+', д. 987'; text=address+' #IP_1#'
    cut=len(address)+1
    findings=verify_units([text],address_regions=[(AddressRegion(0,cut),AddressRegion(cut,len(text)))])
    assert any(f.kind=='ADDRESS' and f.value==address for f in findings)
    assert not any(f.kind=='paranoid:address-geometry' for f in findings)


def test_region_partition_of_ordinary_text_is_not_address_geometry():
    text='Описание IP_1';cut=text.index('IP_1')
    assert not verify_units([text],address_regions=[(AddressRegion(0,cut),AddressRegion(cut,len(text)))])


def test_cross_region_residual_review_requires_removal_of_confirmed_evidence():
    from pii_shield import recheck_address_geometry
    source = STREET + ' IP_1'
    regions = (AddressRegion(0,len(STREET)+1),AddressRegion(len(STREET)+1,len(source)))
    vault = Vault()
    kwargs=dict(address_regions=[regions],unit_index=0,source_sha256='a'*64)
    before = recheck_address_geometry([source],[source],vault,**kwargs)
    assert before.state == 'remaining_address_evidence' and not before.can_confirm
    assert before.open_source_ranges == ((0,len(STREET)),)
    masked = vault.assign('CUSTOM',STREET) + ' IP_1'
    after = recheck_address_geometry([source],[masked],vault,**kwargs)
    assert after.state == 'requires_review' and after.can_confirm and not after.open_source_ranges
    confirmed = recheck_address_geometry([source],[masked],vault,**kwargs,
                                         confirmed_review_id=after.review_id,reviewed_whole_unit=True)
    assert confirmed.state == 'confirmed' and not confirmed.remaining
    assert unmask_text(masked,vault,'sequential',exact=True) == (source,[])


def test_cross_region_evidence_never_allows_cross_region_edit():
    from pii_shield import recheck_address_geometry
    source=STREET+' IP_1';cut=source.index('Тестовая')
    regions=(AddressRegion(0,cut),AddressRegion(cut,len(source)))
    vault=Vault();masked=vault.assign('CUSTOM',STREET)+' IP_1'
    result=recheck_address_geometry([source],[masked],vault,address_regions=[regions],unit_index=0,source_sha256='a'*64)
    assert result.state=='blocked_projection' and not result.can_confirm

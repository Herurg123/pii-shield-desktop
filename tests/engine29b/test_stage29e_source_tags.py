"""Синтетические проверки: парсер восстановления не является фильтром ПД."""
from unittest.mock import patch

import pytest
from pii_shield import MaskConfig, Vault, LeakGuardError, ask_document, llm, mask_text, unmask_text, verify
from pii_shield.tags import STRICT_TAG_RE

# RFC 5737 и арифметические нули, не реальные реквизиты.
IP = '192.0.2.123'
CASES = [
    ('IP', IP), ('INN', '0' * 10), ('OGRN', '0' * 13),
    ('ACCOUNT', '0' * 20), ('CARD', '0' * 16),
    ('PHONE', '0' * 10), ('SNILS', '000-000-000 00'),
]

@pytest.mark.parametrize('label,value', CASES)
@pytest.mark.parametrize('sep', [' ', '-', ': ', '_', ''])
def test_source_label_cannot_hide_data(label, value, sep):
    original = label + sep + value
    # Независимо от точности классификации, открытые данные запрещено
    # считать чистыми. Для нераспознанного формата допустимо предупреждение.
    findings = verify(original)
    assert findings, (label, sep)
    with pytest.raises(LeakGuardError):
        llm.assert_egress_clean(original)
    report = mask_text(original)
    if report.text == original:
        assert verify(report.text)
    else:
        assert value not in report.text
        assert len(report.spans) == 1
        span = report.spans[0]
        assert (span.start, span.end, span.value) == (len(label+sep), len(original), value)
        assert not verify(report.text)
        assert unmask_text(report.text, report.vault, mode='sequential') == (original, [])

@pytest.mark.parametrize('sep', [' ', '-', '\t', ': ', '_', ''])
def test_ip_full_span(sep):
    text = 'IP' + sep + IP
    result = mask_text(text)
    assert len(result.spans) == 1
    span = result.spans[0]
    assert (span.label, span.start, span.end, span.value) == ('IP', len('IP'+sep), len(text), IP)
    assert not verify(result.text)
    assert unmask_text(result.text, result.vault, mode='sequential') == (text, [])

@pytest.mark.parametrize('style', ['hash', 'bracket', 'angle'])
@pytest.mark.parametrize('scoped', [False, True])
def test_canonical_tag_shield_preserved(style, scoped):
    vault = Vault(style=style)
    if scoped:
        vault.meta['tag_scope_v1'] = '1234567890abcdef12345678'
    # Длинный цифровой идентификатор CUSTOM — законная форма старого GUI.
    n = '9' * 32
    from pii_shield.tags import make_tag
    token = make_tag('CUSTOM', int(n), style)
    if scoped:
        token += '~p' + vault.meta['tag_scope_v1']
    assert STRICT_TAG_RE.fullmatch(token)
    assert mask_text(token).text == token
    assert not verify(token)
    text = token + '\nIP ' + IP
    report = mask_text(text)
    assert report.text.startswith(token + '\nIP ')
    assert IP not in report.text
    assert len(report.spans) == 1 and report.spans[0].value == IP
    assert not verify(report.text)

@pytest.mark.parametrize('variant', ['IP_1', 'IP-1', 'IP 1', '# IP_1 #', '**#IP_1#**', '`#ip_1#`'])
def test_tolerant_restoration_unchanged(variant):
    result = mask_text(IP)
    assert unmask_text(variant, result.vault, mode='canonical') == (IP, [])

@pytest.mark.parametrize('sep', [' ', '-'])
def test_pipeline_never_dispatches_open_ip(tmp_path, sep):
    src = tmp_path / 'synthetic.txt'
    original = 'IP' + sep + IP
    src.write_text(original, encoding='utf-8')
    def respond(masked, instruction, **kwargs):
        assert IP not in masked
        return llm.LLMResponse(masked, 'mock', 'mock')
    with patch.object(llm, 'send', side_effect=respond) as send:
        response = ask_document(src, 'Summarize', passphrase='synthetic-only-passphrase')
    assert send.call_count == 1
    assert response.answer == original and response.unknown_tags == []
    assert src.read_text(encoding='utf-8') == original

@pytest.mark.parametrize('label,value', [('IP', IP), ('INN', '0'*10)])
def test_egress_ignores_local_exclusions(label, value):
    cfg = MaskConfig(allowlist=[value]).disable(label)
    with pytest.raises(LeakGuardError):
        llm.assert_egress_clean(label + ' ' + value, cfg=cfg)

@pytest.mark.parametrize('sep', [' ', '-', ': ', '_', ''])
def test_latin_snils_label_full_span(sep):
    value = '000-000-000 00'
    text = 'sNiLs' + sep + value
    report = mask_text(text)
    assert len(report.spans) == 1
    span = report.spans[0]
    assert (span.label, span.start, span.end, span.value) == ('SNILS', len('sNiLs'+sep), len(text), value)
    assert not verify(report.text)
    assert unmask_text(report.text, report.vault, mode='sequential') == (text, [])

@pytest.mark.parametrize('text,label', [('SHIP192.0.2.123','IP'), ('NOTIP_192.0.2.123','IP'), ('NOTSNILS_000-000-000 00','SNILS')])
def test_attached_label_requires_word_boundary(text, label):
    assert not any(span.label == label for span in mask_text(text).spans)


def test_snils_context_window_does_not_invent_word_boundary():
    # При срезе ровно 42 символов предшествующая буква терялась бы.
    text = 'NOTSNILS' + ' '*37 + '000-000-000 00'
    assert not any(span.label == 'SNILS' for span in mask_text(text).spans)


def test_ip_label_separated_by_newline():
    original = 'IP\n' + IP
    result = mask_text(original)
    assert [(s.label,s.start,s.end,s.value) for s in result.spans] == [('IP',3,len(original),IP)]
    assert verify(original, paranoid=False)
    assert unmask_text(result.text, result.vault, mode='sequential') == (original, [])

@pytest.mark.parametrize('text', ['IP '+IP, 'INN '+'0'*10])
def test_provider_boundary_rejects_raw_labelled_value(text):
    with patch.object(llm, '_dispatch_provider', side_effect=AssertionError('unexpected dispatch')) as dispatch, patch.object(llm, '_audit'):
        with pytest.raises(LeakGuardError):
            llm.call_provider('openai', 'Summarize', text)
        with pytest.raises(LeakGuardError):
            llm.send(text, 'Summarize', provider='openai')
    assert not dispatch.called

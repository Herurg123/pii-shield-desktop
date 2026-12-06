"""Stage 30B: красная диагностика детектора и ключей ORG; только синтетика.
Запуск в корне проверенного репозитория: python -m pytest -q diagnostics/test_stage30b_org_variants.py
Не включать в обязательный набор до исправления.
"""
import pytest

DETECTION_CASES = [
    ('uppercase_angle', 'Поставщик: ООО «Тестовый Вектор».', ['ООО «Тестовый Вектор»']),
    ('uppercase_straight', 'Поставщик: ООО "Тестовый Вектор".', ['ООО "Тестовый Вектор"']),
    ('lowercase_angle', 'Поставщик: ооо «Тестовый Вектор».', ['ооо «Тестовый Вектор»']),
    ('mixed_case', 'Поставщик: ОоО «Тестовый Вектор».', ['ОоО «Тестовый Вектор»']),
    ('curly_quotes', 'Поставщик: ООО “Тестовый Вектор”.', ['ООО “Тестовый Вектор”']),
    ('full_angle', 'Поставщик: Общество с ограниченной ответственностью «Тестовый Вектор».', ['Общество с ограниченной ответственностью «Тестовый Вектор»']),
    ('full_straight', 'Поставщик: Общество с ограниченной ответственностью "Тестовый Вектор".', ['Общество с ограниченной ответственностью "Тестовый Вектор"']),
    ('full_curly', 'Поставщик: Общество с ограниченной ответственностью “Тестовый Вектор”.', ['Общество с ограниченной ответственностью “Тестовый Вектор”']),
    ('full_paо', 'Публичное акционерное общество «Тестовый Вектор».', ['Публичное акционерное общество «Тестовый Вектор»']),
    ('two_distinct', 'ООО «Тестовый Вектор» и АО «Тестовый Вектор».', ['ООО «Тестовый Вектор»', 'АО «Тестовый Вектор»']),
    ('ordinary_prose', 'Общество обсуждает вопрос «Новый порядок».', []),
    ('word_boundary', 'необщество с ограниченной ответственностью «Тестовый Вектор».', []),
]
IDENTITY_CASES = [
    ('normalized_case', 'ООО «Тестовый Вектор»', 'ооо "тестовый  вектор"', True),
    ('normalized_curly', 'ООО «Тестовый Вектор»', 'ООО “Тестовый Вектор”', True),
    ('normalized_full', 'ООО «Тестовый Вектор»', 'Общество с ограниченной ответственностью «Тестовый Вектор»', True),
    ('different_forms', 'ООО «Тестовый Вектор»', 'АО «Тестовый Вектор»', False),
    ('different_names', 'ООО «Тестовый Вектор»', 'ООО «Тестовый Вектор Плюс»', False),
    ('single_quotes_identity', 'ООО «Тестовый Вектор»', "ООО 'Тестовый Вектор'", True),
]

@pytest.mark.parametrize('name,text,expected', DETECTION_CASES, ids=[x[0] for x in DETECTION_CASES])
def test_exact_org_spans(name, text, expected):
    from pii_shield.detectors import d_org, resolve_overlaps
    spans = resolve_overlaps(list(d_org(text)))
    assert [s.value for s in spans] == expected
    assert all(text[s.start:s.end] == s.value for s in spans)

@pytest.mark.parametrize('name,a,b,same', IDENTITY_CASES, ids=[x[0] for x in IDENTITY_CASES])
def test_org_identity(name, a, b, same):
    from pii_shield.vault import Vault
    v = Vault()
    assert (v.assign('ORG', a) == v.assign('ORG', b)) is same

# Интеграционные регрессии. Имена, документы и пароль только синтетические.
from copy import deepcopy
from docx import Document
from pii_shield import (Vault, MaskConfig, mask_text, mask_units, unmask_text,
                        mask_document, unmask_document, verify, assert_clean, LeakGuardError)
from pii_shield.detectors import d_org, resolve_overlaps
from pii_shield.tags import STRICT_TAG_RE

ORG = 'Синтекс-Альфа'
PASSWORD = 'SYNTHETIC-STAGE30B-ONLY'


@pytest.mark.parametrize('form,quote', [
    ('ооо', ('«', '»')), ('ОоО', ('“', '”')), ('ООО.', ('„', '“')),
    ('ооо', ("'", "'")), ('ООО', ('‘', '’')), ('ООО', ('"', '"')),
    ('Общество с ограниченной ответственностью', ('"', '"')),
    ('Обществу с ограниченной ответственностью', ('«', '»')),
    ('Открытое акционерное общество', ('“', '”')),
    ('Закрытое акционерное общество', ('„', '“')),
    ('Непубличное акционерное общество', ('«', '»')),
    ('Автономная некоммерческая организация', ('"', '"')),
    ('Федеральное государственное бюджетное учреждение', ('«', '»')),
    ('федеральное государственное автономное образовательное учреждение высшего образования', ('«', '»')),
    ('llc', ('“', '”')),
], ids=['lower', 'mixed-curly', 'dot-low-high', 'single', 'typographic-single', 'ascii',
        'full-llc', 'inflected-llc', 'oao', 'zao', 'nao', 'ano', 'fgbu', 'institution', 'latin'])
def test_exact_full_engine_spans(form, quote):
    org = f'{form}\u00a0{quote[0]}{ORG}{quote[1]}'
    text = 'Поставщик: ' + org + '; далее текст.'
    result = mask_text(text)
    assert [(s.start, s.end, s.value) for s in result.spans if s.label == 'ORG'] == [
        (len('Поставщик: '), len('Поставщик: ') + len(org), org)]
    assert result.text == 'Поставщик: #ORG_1#; далее текст.'
    assert not verify(result.text)
    assert unmask_text(result.text, result.vault, 'sequential') == (text, [])


@pytest.mark.parametrize('a,b,same', [
    ('ОАО', 'Открытое акционерное общество', True),
    ('ЗАО', 'Закрытое акционерное общество', True),
    ('НАО', 'Непубличное акционерное общество', True),
    ('ПАО', 'Публичному акционерному обществу', True),
    ('АНО', 'Автономная некоммерческая организация', True),
    ('ФГБУ', 'Федеральное государственное бюджетное учреждение', True),
    ('МКУ', 'Муниципальное казенное учреждение', True),
    ('АО', 'ПАО', False), ('АО', 'НАО', False), ('ОАО', 'ЗАО', False),
    ('ФГБУ', 'ГБУ', False), ('АНО', 'НКО', False),
    ('LLC', 'ООО', False),
])
def test_legal_form_equivalence(a, b, same):
    text = f'{a} «{ORG}»; {b} “{ORG.lower()}”.'
    result = mask_text(text)
    tags = STRICT_TAG_RE.findall(result.text)
    assert len(tags) == 2 and (tags[0] == tags[1]) is same
    assert not verify(result.text)
    assert unmask_text(result.text, result.vault, 'sequential') == (text, [])


@pytest.mark.parametrize('a,b', [
    ('Синтекс-Алфа', 'Синтекс-Альфа'), ('Синтекс-Альфа', 'Синтекс Альфа'),
    ('Синтекс Ёлка', 'Синтекс Елка'), ('Синтекс-Альфа', 'Синтекс-Альфа Плюс'),
    ('Синтекс-Альфа', 'Синтекс-Альфa'),  # последняя буква латинская
])
def test_different_name_not_fuzzily_merged(a, b):
    v = Vault()
    assert v.assign('ORG', f'ООО «{a}»') != v.assign('ORG', f'ООО "{b}"')


def test_outer_quotes_preserve_inner_quotes_and_coordinates():
    org = 'ООО «Синтекс "Альфа"»'
    text = f'До {org} после.'
    r = mask_text(text)
    assert r.text == 'До #ORG_1# после.'
    assert not verify(r.text)
    assert unmask_text(r.text, r.vault, 'sequential') == (text, [])


@pytest.mark.parametrize('text', [
    'Общество обсуждает вопрос «Новый порядок».',
    'необщество с ограниченной ответственностью «Синтекс-Альфа».',
    'Государственная программа «Синтетический пример».',
    'ООО «Синтекс-Альфа"', 'ооо “Синтекс-Альфа', 'ООО «»',
    'ООО «' + 'С' * 81 + '»',
], ids=['ordinary-prose', 'embedded-form', 'unsupported-long', 'mixed-quote',
        'unclosed-quote', 'empty-name', 'too-long'])
def test_uncertain_org_is_not_silently_clean(text):
    r = mask_text(text)
    assert not [s for s in r.spans if s.label == 'ORG']
    assert any(f.kind == 'ORG_AMBIGUOUS' for f in verify(r.text))
    assert any(f.kind == 'ORG_AMBIGUOUS' for f in verify(r.text, paranoid=False))
    with pytest.raises(LeakGuardError):
        assert_clean(r.text)


def test_distinct_organizations_and_useful_text_not_swallowed():
    source = f'Общество обсуждает поставку. ООО «{ORG}»; АО «{ORG}».'
    r = mask_text(source)
    assert r.text == 'Общество обсуждает поставку. #ORG_1#; #ORG_2#.'
    assert not verify(r.text)
    assert unmask_text(r.text, r.vault, 'sequential') == (source, [])


def test_old_vault_collision_preserves_old_tags_and_refuses_new_ambiguity(tmp_path):
    # Формат старого Vault, в котором одинарные кавычки получали отдельный тег.
    raw = {'schema': 2, 'style': 'hash', 'meta': {'tag_scope_v1': 'a' * 24},
           'entities': {}, 'occurrences': []}
    old = [f'ООО «{ORG}»', f"ООО '{ORG}'"]
    for i, surface in enumerate(old, 1):
        tag = f'ORG_{i}'
        raw['entities'][tag] = {'tag': tag, 'label': 'ORG', 'canonical': surface,
                                'variants': [surface], 'count': 1, 'nominative': ''}
        raw['occurrences'].append({'tag': tag, 'original': surface})
    v = Vault.from_dict(deepcopy(raw))
    assert v.to_dict() == raw
    path = tmp_path / 'old.vault.json'
    v.save(path, PASSWORD)
    v = Vault.load(path, PASSWORD)
    assert v.to_dict() == raw
    tags = [v.rendered(f'ORG_{i}') for i in (1, 2)]
    assert unmask_text('; '.join(tags), v, 'sequential') == ('; '.join(old), [])
    assert unmask_text('; '.join(tags[::-1]), v, 'canonical') == ('; '.join(old[::-1]), [])
    before = deepcopy(v.to_dict())
    with pytest.raises(ValueError, match='Неоднозначное соответствие организации'):
        v.assign('ORG', f'ООО “{ORG}”')
    assert v.to_dict() == before
    assert [v.assign('ORG', text) for text in old] == tags
    assert len(v.entities) == 2


def test_new_variant_encrypted_roundtrip_and_canonical(tmp_path):
    units = [f'ооо «{ORG}»', f'ООО "{ORG.lower()}"',
             f'Общество с ограниченной ответственностью “{ORG}”']
    masked, vault, spans = mask_units(units)
    assert masked == ['#ORG_1#'] * 3 and len(spans) == 3
    path = tmp_path / 'synthetic.vault.json'
    vault.save(path, PASSWORD)
    loaded = Vault.load(path, PASSWORD)
    assert loaded.to_dict() == vault.to_dict()
    state = {}
    assert [unmask_text(x, loaded, 'sequential', state=state) for x in masked] == [(x, []) for x in units]
    assert unmask_text('#ORG_1#', loaded, 'canonical') == (units[-1], [])
    assert loaded.assign('ORG', f"ООО '{ORG}'") == '#ORG_1#'


def test_docx_run_styles_and_scoped_restore(tmp_path):
    src = tmp_path / 'synthetic.docx'
    doc = Document()
    p = doc.add_paragraph('Поставщик: ')
    p.add_run('ооо “').bold = True
    p.add_run(ORG).italic = True
    p.add_run('”').underline = True
    p.add_run('; далее текст.')
    doc.add_paragraph(f'Общество с ограниченной ответственностью «{ORG}»')
    doc.save(src)
    def sig(path):
        return [[(r.text, r.bold, r.italic, r.underline) for r in p.runs]
                for p in Document(path).paragraphs]
    original = src.read_bytes()
    before = sig(src)
    report = mask_document(src, passphrase=PASSWORD)
    assert not report.clean  # строгий структурный шлюз Stage 28/30A не ослаблен
    assert src.read_bytes() == original
    assert ORG not in report.masked_text
    assert len([s for s in report.spans if s.label == 'ORG']) == 2
    assert len([e for e in report.vault.entities.values() if e.label == 'ORG']) == 1
    p0 = Document(report.masked_path).paragraphs[0]
    assert p0.runs[0].text == 'Поставщик: ' and p0.runs[-1].text == '; далее текст.'
    assert len(set(m.group(0) for m in STRICT_TAG_RE.finditer(report.masked_text))) == 1
    restored, unknown = unmask_document(report.masked_path, report.vault_path, passphrase=PASSWORD)
    assert not unknown and sig(restored) == before


def test_egress_blocks_uncertain_org_even_with_disable_and_allowlist(tmp_path, monkeypatch):
    from pii_shield import llm
    from unittest.mock import Mock
    text = 'Государственная программа «Синтетический пример».'
    provider = Mock(side_effect=AssertionError('unexpected provider'))
    monkeypatch.setattr(llm, '_openai_compatible', provider)
    monkeypatch.setattr(llm, 'AUDIT_LOG', tmp_path / 'synthetic.jsonl')
    cfg = MaskConfig(allowlist=[text]).disable('ORG')
    with pytest.raises(LeakGuardError):
        llm.send(text, 'Составь краткое резюме.', cfg=cfg, provider='openai', allow_unverified=True)
    provider.assert_not_called()


@pytest.mark.parametrize('bad,next_org', [
    ('ООО "Синтекс-Альфа»; текст; ', 'АО "Синтекс-Бета"'),
    ('ООО "Синтекс-Альфа; текст; ', 'АО "Синтекс-Бета"'),
    ('ООО «Синтекс-Альфа"; текст; ', 'АО «Синтекс-Бета»'),
    ('ООО «Синтекс-Альфа; текст; ', 'АО «Синтекс-Бета»'),
    ('ООО “Синтекс-Альфа; текст; ', 'АО “Синтекс-Бета”'),
    ('ООО «Синтекс-Альфа»сцепка; ', 'АО «Синтекс-Бета»'),
], ids=['mixed-ascii', 'missing-ascii', 'mixed-angle', 'missing-angle', 'missing-curly', 'adjacent-tail'])
def test_malformed_first_org_does_not_swallow_next_org(bad, next_org):
    text = bad + next_org + '.'
    result = mask_text(text)
    assert [s.value for s in result.spans if s.label == 'ORG'] == [next_org]
    assert result.text == bad + '#ORG_1#.'
    assert any(f.kind == 'ORG_AMBIGUOUS' for f in verify(result.text))
    assert unmask_text(result.text, result.vault, 'sequential') == (text, [])


@pytest.mark.parametrize('org', ['ООО «Синтекс «Альфа» Плюс»',
                                 "ООО «Синтекс O'Альфа»", 'ООО «Синтекс “Альфа”»'])
def test_balanced_inner_quotes_and_apostrophe(org):
    result = mask_text(org)
    assert result.text == '#ORG_1#'
    assert not verify(result.text)
    assert unmask_text(result.text, result.vault, 'sequential') == (org, [])


def test_whitespace_only_org_name_is_uncertain():
    text = 'ООО «   »'
    result = mask_text(text)
    assert result.text == text
    assert any(f.kind == 'ORG_AMBIGUOUS' for f in verify(result.text))

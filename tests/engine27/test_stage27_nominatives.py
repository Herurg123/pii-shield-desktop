# -*- coding: utf-8 -*-
"""Синтетические регрессии выбора формы PERSON. Без сети и клиентских данных."""
import copy
import pytest
from pii_shield import Vault, mask_text, mask_units, unmask_text, mask_document, unmask_document
from pii_shield.names_ru import review_nominative

# Искусственно составленные ФИО, не данные исходного пользовательского документа.
@pytest.mark.parametrize('surname,oblique,first,patronymic', [
    ('Ласточка', 'Ласточке Алексею Николаевичу', 'Алексей', 'Николаевич'),
    ('Ласточка', 'Ласточки Алексея Николаевича', 'Алексей', 'Николаевич'),
    ('Ласточка', 'Ласточку Алексея Николаевича', 'Алексей', 'Николаевич'),
    ('Ласточка', 'Ласточкой Алексеем Николаевичем', 'Алексей', 'Николаевич'),
    ('Синица', 'Синице Марии Сергеевне', 'Мария', 'Сергеевна'),
    ('Синица', 'Синицей Марией Сергеевной', 'Мария', 'Сергеевна'),
    ('Зоря', 'Зоре Алексею Николаевичу', 'Алексей', 'Николаевич'),
    ('Коваль', 'Ковалю Алексею Николаевичу', 'Алексей', 'Николаевич'),
    ('Клен', 'Клену Алексею Николаевичу', 'Алексей', 'Николаевич'),
    ('Ласточка', 'Ласточке Виталию Николаевичу', 'Виталий', 'Николаевич'),
])
@pytest.mark.parametrize('reverse', [False, True])
def test_attested_surname_in_units(surname, oblique, first, patronymic, reverse):
    units = [surname, first, oblique]
    if reverse:
        units.reverse()
    masked, vault, _ = mask_units(units)
    assert masked == ['#PERSON_1#'] * 3
    ent = vault.entities['PERSON_1']
    assert ent.nominative == f'{surname} {first} {patronymic}'
    assert ent.canonical == oblique  # Исходное написание, не синтезированная строка.
    assert vault.meta.get('person_normalization_warnings_v1', {}) == {}
    assert unmask_text('Ответственный: #PERSON_1#.', vault, 'canonical') == (f'Ответственный: {ent.nominative}.', [])
    state = {}
    assert [unmask_text(x, vault, 'sequential', state)[0] for x in masked] == units

@pytest.mark.parametrize('surface,nom', [
    ('Бойко Алексею Николаевичу','Бойко Алексей Николаевич'),
    ('Белых Алексею Николаевичу','Белых Алексей Николаевич'),
    ('Коваль Марии Сергеевне','Коваль Мария Сергеевна'),
    ('Кленов Алексею Николаевичу','Кленов Алексей Николаевич'),
    ('Кленову Алексею Николаевичу','Кленов Алексей Николаевич'),
    ('Кленовой Марии Сергеевне','Кленова Мария Сергеевна'),
    ('Ласточка Алексей Николаевич','Ласточка Алексей Николаевич'),
])
def test_existing_nominatives(surface, nom):
    r = mask_text(surface)
    assert r.vault.canonical_of('PERSON',1) == nom
    assert unmask_text(r.text, r.vault, 'sequential') == (surface, [])

@pytest.mark.parametrize('surface,nom', [
    ('Ласточке Алексею Николаевичу','Ласточке Алексей Николаевич'),
    ('Ковалю Алексею Николаевичу','Ковалю Алексей Николаевич'),
    ('Синице Марии Сергеевне','Синице Мария Сергеевна'),
    ('Синицей Марией Сергеевной','Синицей Мария Сергеевна'),
    ('Ласточкой Марией Сергеевной','Ласточкой Мария Сергеевна'),
    ('Ласточки Алексея Николаевича','Ласточки Алексей Николаевич'),
])
def test_no_invented_surname(surface, nom):
    r = mask_text(surface)
    assert r.vault.canonical_of('PERSON',1) == nom
    assert r.vault.meta['person_normalization_warnings_v1'] == {'PERSON_1':'unconfirmed_surname'}
    assert unmask_text(r.text, r.vault, 'sequential') == (surface, [])


def test_single_text_order_and_repeat():
    original = 'Ласточка. Алексей. Ласточке Алексею Николаевичу. Алексея.'
    r = mask_text(original)
    assert r.text == '#PERSON_1#. #PERSON_1#. #PERSON_1#. #PERSON_1#.'
    assert r.vault.entities['PERSON_1'].nominative == 'Ласточка Алексей Николаевич'
    assert unmask_text(r.text, r.vault, 'sequential') == (original, [])


def test_conflicting_full_identity_is_not_repaired():
    variants = ['Ласточка', 'Ласточке Алексею Николаевичу', 'Ласточке Алексею Петровичу']
    current = 'Ласточке Алексей Николаевич'
    assert review_nominative(variants,current) == ('conflicting_evidence',current)


def test_inconsistent_case_is_not_repaired():
    variants = ['Ласточка','Ласточке Алексей Николаевичу']
    current = 'Ласточке Алексей Николаевич'
    assert review_nominative(variants,current) == ('inconsistent_case',current)


def test_no_evidence_from_other_person():
    units = ['Ласточка Мария Сергеевна','Ласточке Алексею Николаевичу']
    masked,vault,_ = mask_units(units)
    assert masked[0] != masked[1]
    assert vault.entities['PERSON_2'].nominative == 'Ласточке Алексей Николаевич'
    assert vault.meta['person_normalization_warnings_v1']['PERSON_2'] == 'unconfirmed_surname'


def test_conflicting_surname_forms_not_guessed():
    variants = ['Ласточка','Ласточки','Ласточке Алексею Николаевичу','Ласточко Алексей Николаевич']
    current = 'Ласточке Алексей Николаевич'
    status,proposal = review_nominative(variants,current)
    assert status != 'correction' and proposal == current


def old_vault():
    v = Vault()
    v.meta.update(tag_scope_v1='a'*24, export_sha256_v1='b'*64, project_id='synthetic')
    for value,hint in [('Ласточка','Ласточка'),('Алексей','Алексей'),('Ласточке Алексею Николаевичу','Ласточке Алексей Николаевич'),('Алексея','Алексея')]:
        v.assign('PERSON',value,key='synthetic-person',hint=hint)
    v.assign('EMAIL','test@example.invalid')
    return v


def test_explicit_legacy_repair_preserves_every_other_field(tmp_path):
    v = old_vault()
    path = tmp_path/'old.vault.json'
    v.save(path,'synthetic-only-password')
    saved = path.read_bytes()
    v = Vault.load(path,'synthetic-only-password')
    before = copy.deepcopy(v.to_dict())
    proposals = v.review_person_nominatives()
    assert proposals == [{'tag':'PERSON_1','status':'correction','current':'Ласточке Алексей Николаевич','proposed':'Ласточка Алексей Николаевич'}]
    assert v.to_dict() == before and path.read_bytes() == saved
    v.apply_person_nominative('PERSON_1',proposals[0]['current'],proposals[0]['proposed'])
    before['entities']['PERSON_1']['nominative'] = proposals[0]['proposed']
    assert v.to_dict() == before
    tag = v.rendered('PERSON_1')
    assert unmask_text(tag,v,'canonical') == (proposals[0]['proposed'],[])
    assert unmask_text(' '.join([tag]*4),v,'sequential') == ('Ласточка Алексей Ласточке Алексею Николаевичу Алексея',[])
    assert unmask_text('#PERSON_1#',v,'canonical')[1]
    assert unmask_text('#PERSON_1#~p'+'c'*24,v,'canonical')[1]
    repaired = tmp_path/'repaired.vault.json'
    v.save(repaired,'synthetic-only-password')
    assert Vault.load(repaired,'synthetic-only-password').to_dict() == before
    assert path.read_bytes() == saved


def test_repair_rejects_stale_or_arbitrary_proposal():
    v = old_vault()
    before = copy.deepcopy(v.to_dict())
    for expected,proposed in [('Ласточке Алексей Николаевич','Другое Алексей Николаевич'),('устарело','Ласточка Алексей Николаевич')]:
        with pytest.raises(ValueError):
            v.apply_person_nominative('PERSON_1',expected,proposed)
        assert v.to_dict() == before


def test_real_file_mask_and_restore(tmp_path):
    src = tmp_path/'synthetic.txt'
    original = 'Ласточка. Алексей. Ласточке Алексею Николаевичу. Алексея.'
    src.write_text(original,encoding='utf-8')
    password = 'synthetic-only-password'
    report = mask_document(src,passphrase=password)
    assert report.clean
    loaded = Vault.load(report.vault_path,password)
    assert loaded.entities['PERSON_1'].nominative == 'Ласточка Алексей Николаевич'
    restored,unknown = unmask_document(report.masked_path,report.vault_path,mode='sequential',passphrase=password)
    assert not unknown and restored.read_text(encoding='utf-8') == original
    reply = tmp_path/'ai.txt'
    reply.write_text('Ответственный: '+loaded.rendered('PERSON_1')+'.',encoding='utf-8')
    restored,unknown = unmask_document(reply,report.vault_path,mode='canonical',passphrase=password)
    assert not unknown and restored.read_text(encoding='utf-8') == 'Ответственный: Ласточка Алексей Николаевич.'


def test_docx_preserves_paragraphs_and_warns_about_structure(tmp_path):
    import docx
    from pii_shield.documents import open_document
    src = tmp_path/'synthetic.docx'
    doc = docx.Document()
    doc.add_paragraph('Ласточка').runs[0].bold = True
    doc.add_paragraph('Алексей')
    doc.add_paragraph('Ласточке Алексею Николаевичу')
    doc.add_paragraph('Алексея')
    doc.save(src)
    before = src.read_bytes()
    password = 'synthetic-only-password'
    report = mask_document(src,passphrase=password)
    assert src.read_bytes() == before
    assert not report.clean and any(f.kind=='audit:deep-audit-required' for f in report.residual)
    assert len(report.vault.entities)==1
    loaded = Vault.load(report.vault_path,password)
    assert loaded.entities['PERSON_1'].nominative == 'Ласточка Алексей Николаевич'
    restored,unknown = unmask_document(report.masked_path,report.vault_path,passphrase=password)
    assert not unknown
    assert open_document(src).read_units() == open_document(restored).read_units()
    assert docx.Document(restored).paragraphs[0].runs[0].bold


def test_warning_survives_encrypted_storage(tmp_path):
    r = mask_text('Ласточке Алексею Николаевичу')
    path = tmp_path/'synthetic.vault.json'
    r.vault.save(path,'synthetic-only-password')
    v = Vault.load(path,'synthetic-only-password')
    assert v.meta['person_normalization_warnings_v1']=={'PERSON_1':'unconfirmed_surname'}
    assert v.entities['PERSON_1'].nominative=='Ласточке Алексей Николаевич'
    before=copy.deepcopy(v.to_dict())
    assert v.review_person_nominatives()[0]['status']=='unconfirmed_surname'
    with pytest.raises(ValueError):
        v.apply_person_nominative('PERSON_1','Ласточке Алексей Николаевич','Ласточка Алексей Николаевич')
    assert v.to_dict()==before


def test_conflicting_attested_names_do_not_change_tokens():
    v = old_vault()
    v.assign('PERSON','Ласточка Мария Сергеевна',key='other-synthetic-person',hint='Ласточка Мария Сергеевна')
    before=copy.deepcopy(v.to_dict())
    v.apply_person_nominative('PERSON_1','Ласточке Алексей Николаевич','Ласточка Алексей Николаевич')
    before['entities']['PERSON_1']['nominative']='Ласточка Алексей Николаевич'
    assert v.to_dict()==before

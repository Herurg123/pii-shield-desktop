# -*- coding: utf-8 -*-
"""Synthetic regression suite for names in tables and prose; fully offline."""
import re
import pytest
from pii_shield import mask_text, mask_units, unmask_text, MaskConfig
from pii_shield.names_ru import find_person_mentions

TAG = re.compile(r'#PERSON_\d+#')

def cell(value, header='ФИО', cfg=None):
    out, vault, _ = mask_units([value], cfg=cfg, contexts=[header])
    return out[0], vault

# Reproduce the 13 upstream PR #1 scenarios on synthetic fixtures.
@pytest.mark.parametrize('name', [
    'Сидоров Владимир Иванович', 'Кузнецов Герман Петрович',
    'Вертинская Любовь Ааронова', 'Рашидов Эльчин Аликович оглы',
    'Мамедова Лейла Алиевна кызы',
])
def test_full_cell(name):
    masked, vault = cell(name)
    assert TAG.fullmatch(masked)
    assert unmask_text(masked, vault, 'sequential') == (name, [])

@pytest.mark.parametrize('name', ['Сидоров Владимир Иванович','Иванова Хаджар Рашидовна'])
def test_patronymic_anchor(name):
    mentions = find_person_mentions(name)
    assert len(mentions) == 1 and mentions[0].surface == name

def test_ogly():
    name = 'Рашидов Эльчин Аликович оглы'
    mentions = find_person_mentions('Заявитель '+name+' подписал акт.')
    assert len(mentions) == 1 and mentions[0].surface == name

def test_same_person_cells():
    name = 'Рашидов Эльчин Аликович оглы'
    out, _, _ = mask_units([name,name], contexts=['ФИО','ФИО'])
    assert out[0] == out[1] and TAG.fullmatch(out[0])

@pytest.mark.parametrize('value,header', [
    ('Центр аналитики','Отдел'), ('Ведущий разработчик','Должность'),
    ('Отдел продаж 2026','ФИО'), ('Менеджер','ФИО'),
])
def test_non_names(value, header):
    assert cell(value,header)[0] == value

# Additional project-specific tests.
@pytest.mark.parametrize('name', ['Сидоров Владимир Иванович','Рашидов Эльчин Аликович оглы',
    'Мамедова Лейла Алиевна кызы','Вертинская Любовь Ааронова','Ким Хаджар'])
@pytest.mark.parametrize('reverse',[False,True])
def test_table_and_text_same_tag(name,reverse):
    units = [name, 'Подписант: '+name+'.']
    contexts = ['ФИО','']
    if reverse:
        units.reverse(); contexts.reverse()
    masked,vault,spans=mask_units(units,contexts=contexts)
    assert len([e for e in vault.entities.values() if e.label=='PERSON']) == 1
    assert [TAG.findall(x) for x in masked] == [['#PERSON_1#'],['#PERSON_1#']]
    assert vault.canonical_of('PERSON',1) == name
    state={}
    assert [unmask_text(x,vault,'sequential',state)[0] for x in masked] == units

def test_homonyms_same_initials_not_merged():
    names=['Сидоров Иван Иванович','Сидоров Игорь Ильич','Сидоров И.И.']
    masked,vault,_=mask_units(names,contexts=['ФИО','ФИО',''])
    assert len(set(masked))==3
    assert all(TAG.fullmatch(x) for x in masked)
    assert vault.canonical_of('PERSON',1)==names[0]
    assert vault.canonical_of('PERSON',2)==names[1]

def test_unique_initials_link():
    units=['Сидоров В.И.', 'Сидоров Владимир Иванович', 'Сидорову Владимиру Ивановичу']
    out,vault,_=mask_units(units,contexts=['','ФИО',''])
    assert out == ['#PERSON_1#']*3
    assert vault.canonical_of('PERSON',1)==units[1]

@pytest.mark.parametrize('value,header',[('Главный Инженер','Ответственный'),('Центр Аналитики','Клиент'),('Отдел Продаж','ФИО'),('ООО Ромашка','ФИО')])
def test_no_context_false_person(value,header):
    assert not TAG.search(cell(value,header)[0])

def test_allowlist_and_disable():
    name='Ким Хаджар'
    assert cell(name,cfg=MaskConfig(allowlist=[name]))[0]==name
    assert cell(name,cfg=MaskConfig().disable('PERSON'))[0]==name

def test_no_invented_surname_from_greeting():
    r=mask_text('Уважаемый Иван Иванович!')
    assert r.text.startswith('Уважаемый ')
    assert r.vault.canonical_of('PERSON',1)=='Иван Иванович'

def test_known_cell_does_not_absorb_longer_name():
    units=['Иванов Иван','Иванов Иван Петрович']
    out,vault,_=mask_units(units,contexts=['ФИО',''])
    assert out==['#PERSON_1#','#PERSON_1#']
    assert vault.canonical_of('PERSON',1)==units[1]

def test_context_length_mismatch():
    with pytest.raises(ValueError):
        mask_units(['Первый','Второй'], contexts=['ФИО'])

def test_context_not_reused_for_another_document():
    cfg=MaskConfig()
    cell('Ким Хаджар',cfg=cfg)
    out,_,_=mask_units(['Ким Хаджар'],cfg=cfg)
    assert out==['Ким Хаджар']

def test_city_named_like_person_is_not_linked():
    text='Сидоров Владимир Иванович. Совещание прошло в г. Владимир.'
    r=mask_text(text)
    assert r.text=='#PERSON_1#. Совещание прошло в г. Владимир.'

def test_repeated_turkic_name_keeps_marker_and_punctuation():
    name='Рашидов Эльчин Аликович оглы'
    r=mask_text(name+'. '+name+'!')
    assert r.text=='#PERSON_1#. #PERSON_1#!'
    assert r.vault.canonical_of('PERSON',1)==name
    assert unmask_text(r.text,r.vault,'sequential')==(name+'. '+name+'!',[])

@pytest.mark.parametrize('ext',['csv','xlsx','docx'])
def test_document_roundtrip(tmp_path,ext):
    from pii_shield import mask_document, unmask_document
    from pii_shield.documents import open_document
    name='Ким Хаджар'
    rows=[['ФИО','Отдел','Комментарий'],[name,'Отдел Продаж','Подписант: '+name+'.'],['Сидоров Владимир Иванович','Снабжение','']]
    path=tmp_path/('synthetic.'+ext)
    if ext=='csv':
        import csv
        with path.open('w',encoding='utf-8',newline='') as f: csv.writer(f).writerows(rows)
    elif ext=='xlsx':
        import openpyxl
        wb=openpyxl.Workbook()
        for row in rows: wb.active.append(row)
        wb.active['A2'].font=openpyxl.styles.Font(bold=True)
        wb.save(path)
    else:
        import docx
        doc=docx.Document(); tab=doc.add_table(rows=3,cols=3)
        for i,row in enumerate(rows):
            for j,value in enumerate(row): tab.cell(i,j).text=value
        tab.cell(1,0).paragraphs[0].runs[0].bold=True
        doc.save(path)
    password='STAGE23-SYNTHETIC-ONLY'
    original=path.read_bytes()
    r=mask_document(path,passphrase=password)
    assert path.read_bytes()==original
    assert not r.clean # document security gate remains conservative
    assert any(f.kind.startswith('audit:') for f in r.residual)
    assert len([e for e in r.vault.entities.values() if e.label=='PERSON'])==2
    assert r.vault.canonical_of('PERSON',1)==name
    masked=open_document(r.masked_path).read_units()
    tag=r.vault.rendered('PERSON_1')
    assert sum(u.count(tag) for u in masked)==2
    assert all(name not in u for u in masked)
    assert 'Отдел Продаж' in masked
    restored,unknown=unmask_document(r.masked_path,r.vault_path,passphrase=password)
    assert not unknown
    assert open_document(path).read_units()==open_document(restored).read_units()
    if ext=='xlsx':
        assert openpyxl.load_workbook(restored).active['A2'].font.bold
    if ext=='docx':
        assert docx.Document(restored).tables[0].cell(1,0).paragraphs[0].runs[0].bold
    recovered,unknown=unmask_text('Ответственный: '+tag+'.',r.vault,'canonical')
    assert (recovered,unknown)==('Ответственный: '+name+'.',[])

def test_docx_no_header_guess_on_merged_grid(tmp_path):
    import docx
    from pii_shield.documents import open_document
    p=tmp_path/'merged.docx'; doc=docx.Document(); tab=doc.add_table(rows=3,cols=3)
    tab.cell(0,0).text='ФИО'; tab.cell(0,1).text='Отдел';tab.cell(0,2).text='Комментарий'
    tab.cell(1,0).text='Ким Хаджар'; tab.cell(1,1).text='Склад'; tab.cell(1,2).text='Сноска'
    tab.cell(2,0).merge(tab.cell(2,1)).text='Описание'
    doc.save(p)
    adapter=open_document(p)
    units=adapter.read_units(); contexts=adapter.read_contexts()
    assert len(units)==len(contexts)
    assert contexts[units.index('Ким Хаджар')]!='ФИО'

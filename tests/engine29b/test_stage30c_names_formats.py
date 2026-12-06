"""Синтетическая исходная диагностика Stage 30C (не обязательный CI до исправления)."""
import pytest
from pii_shield import mask_text, unmask_text, verify

@pytest.mark.parametrize('prefix,name', [
    ('', 'УСЛОВНОВ ИВАН ПЕТРОВИЧ'),
    ('ФИО: ', 'условнов иван петрович'),
    ('ФИО: ', 'Условнов\tИван\tПетрович'),
    ('ФИО: ', 'Условнов   Иван   Петрович'),
    ('ФИО: ', 'Условнов Иван\nПетрович'),
    ('ФИО: ', 'Условнов, Иван Петрович'),
    ('', 'Условнов Иван Петрович'),
    ('', 'Условнов-Пробнов Иван Петрович'),
    ('', 'Условнов Иван-Пётр Петрович'),
    ('', 'Условновой-Пробновой Анне Сергеевне'),
    ('', 'И. П. Условнов'),
])
def test_exact_name_range(prefix,name):
    # Явное поле ФИО для неоднозначных разделителей; одна текстовая единица.
    source=prefix+name
    result=mask_text(source)
    spans=[s for s in result.spans if s.label=='PERSON']
    assert [(s.start,s.end,s.value) for s in spans]==[(len(prefix),len(source),name)]
    assert not verify(result.text)
    assert unmask_text(result.text,result.vault,mode='sequential')==(source,[])


def test_cases_share_entity():
    source='Условнов Иван Петрович; Условнову Ивану Петровичу'
    r=mask_text(source)
    assert len(r.spans)==2 and len(r.vault.entities)==1
    assert unmask_text(r.text,r.vault,mode='sequential')==(source,[])


def test_ambiguous_initials_do_not_merge_people():
    source='Условнов Иван Петрович; Условнов Игорь Петрович; Условнов И. П.'
    r=mask_text(source)
    assert len(r.spans)==3 and len(r.vault.entities)==3
    assert unmask_text(r.text,r.vault,mode='sequential')==(source,[])


def test_uppercase_heading_is_not_person():
    source='ОСНОВНОЙ ВИД ДЕЯТЕЛЬНОСТИ'
    assert not any(s.label=='PERSON' for s in mask_text(source).spans)

# New synthetic regressions: precise offsets, not just presence of a tag.
@pytest.mark.parametrize('prefix,name', [
    ('ПОДПИСАНТ ', 'УСЛОВНОВ ИВАН ПЕТРОВИЧ'),
    ('Ф.И.О.: ', 'условнову Ивану ПЕТРОВИЧУ'),
    ('Ф. И. О.: ', 'Условнова\tАННА\tСергеевна'),
    ('Фамилия, имя, отчество: ', 'УСЛОВНОВ,\u00a0ИВАН\u202fПЕТРОВИЧ'),
    ('ФИО: ', 'Условнов Иван\r\nПетрович'),
    ('ФИО: ', 'Условнов\r\nИван Петрович'),
    ('ФИО: ', 'Условнов-Пробнов, Иван Петрович'),
    ('ФИО: ', 'УСЛОВНОВ-ПРОБНОВ ИВАН ПЕТРОВИЧ'),
    ('ФИО: ', 'условнова анна сергеевна'),
])
def test_formatted_span_in_context(prefix, name):
    source=prefix+name+'; итог 2026.'
    r=mask_text(source)
    assert [(s.start,s.end,s.value) for s in r.spans if s.label=='PERSON']==[(len(prefix),len(prefix)+len(name),name)]
    assert r.text.endswith('; итог 2026.')
    assert unmask_text(r.text,r.vault,mode='sequential')==(source,[])
    assert not verify(r.text)

@pytest.mark.parametrize('source', [
    'ПЛАН РАБОТ ОТДЕЛА', 'ФИО: Отдел продаж', 'ФИО: Основной вид деятельности',
    'ФИО: Условнов\n\nИван Петрович', # ordinary two-word recognition can remain; no combined name
    'ФИО: Условнов\nИван\nПетрович',
    'ФИО: Условнов Иван Петрович-123',
    'ФИО: Условнов, Иван\t2026',
    'УСЛОВНОВ ИВАН ПЕТРОВИЧ123',
    'НЕФИО: условнов иван петрович',
    'ФИО: условнов обычное сообщение',
])
def test_no_new_full_false_positive(source):
    from pii_shield.names_ru import find_person_mentions
    assert not any(m.formatted for m in find_person_mentions(source))

@pytest.mark.parametrize('values', [
    ['УСЛОВНОВ ИВАН ПЕТРОВИЧ','Условнову Ивану Петровичу','Условнов И. П.'],
    ['условнов иван петрович','Условнову Ивану Петровичу','Условнов И. П.'],
    ['Условнов, Иван Петрович','Условнову Ивану Петровичу','Условнов И. П.'],
    ['Условнов\tИван\tПетрович','Условнову Ивану Петровичу','Условнов И. П.'],
])
@pytest.mark.parametrize('reverse',[False,True])
def test_cell_identity_and_canonical(values,reverse):
    from pii_shield import mask_units
    contexts=['ФИО','','']
    if reverse:
        values=values[::-1];contexts=contexts[::-1]
    masked,vault,spans=mask_units(values,contexts=contexts)
    assert len(set(masked))==1 and len(vault.entities)==1
    assert vault.canonical_of('PERSON',1)=='Условнов Иван Петрович'
    state={}
    assert [unmask_text(x,vault,'sequential',state)[0] for x in masked]==values

@pytest.mark.parametrize('source', [
    'ФИО: Условнов Иван\nПетрович',
    'ФИО: Условнов\tИван\tПетрович',
    'УСЛОВНОВ ИВАН ПЕТРОВИЧ',
])
def test_confirmed_boundary_is_not_crossed(source):
    from pii_shield import mask_units
    from pii_shield.masker import verify_units
    cut=source.index('Иван' if 'Иван' in source else 'ИВАН')
    original=[];residual=[]
    masked,vault,spans=mask_units([source],boundaries=[(cut,)],boundary_findings=original,masked_findings=residual)
    assert not any(s.label=='PERSON' for s in spans)
    assert masked==[source]
    for findings in (original,residual,verify_units([source],boundaries=[(cut,)])):
        f=next(f for f in findings if f.kind=='paranoid:person-boundary')
        assert f.unit_index==0 and f.end is None and not f.replaceable
        a,b=f.diagnostic_ranges[0]
        assert a<cut<b and source[a:b].endswith(('Петрович','ПЕТРОВИЧ'))
    assert not vault.entities

@pytest.mark.parametrize('reliable',[True,False])
def test_region_geometry(reliable):
    from pii_shield import mask_units
    from pii_shield.detectors import AddressRegion
    source='ФИО: Условнов Иван\nПетрович'
    boundary=[];residual=[]
    masked,vault,spans=mask_units([source],address_regions=[(AddressRegion(0,len(source),reliable=reliable),)],boundary_findings=boundary,masked_findings=residual)
    if reliable:
        assert len(spans)==1 and spans[0].value==source[5:]
        assert not any(f.kind=='paranoid:person-boundary' for f in boundary+residual)
        assert unmask_text(masked[0],vault,'sequential')==(source,[])
    else:
        assert masked==[source] and not spans
        assert any(f.kind=='paranoid:person-boundary' for f in boundary)


def test_no_cross_unit_join():
    from pii_shield import mask_units
    units=['ФИО: Условнов','Иван','Петрович']
    masked,vault,spans=mask_units(units)
    assert not any(s.value=='Условнов Иван Петрович' for s in spans)
    state={}
    assert [unmask_text(x,vault,'sequential',state)[0] for x in masked]==units


def test_explicit_cell_verify_offsets():
    from pii_shield.masker import verify_units
    source='  условнов иван петрович  '
    findings=verify_units([source],contexts=['ФИО'])
    f=next(f for f in findings if f.kind=='PERSON')
    assert (f.unit_index,f.position,f.end,f.value)==(0,2,len(source)-2,source[2:-2])


def test_scoped_encrypted_vault(tmp_path):
    from pii_shield import Vault
    v=Vault();v.meta['tag_scope_v1']='1234567890abcdef12345678'
    source='ФИО: условнов иван петрович; Условнов И. П.'
    r=mask_text(source,vault=v)
    assert len(v.entities)==1 and r.text.count(v.rendered('PERSON_1'))==2
    path=tmp_path/'synthetic.vault.json';v.save(path,'synthetic-only-passphrase')
    loaded=Vault.load(path,'synthetic-only-passphrase')
    assert unmask_text(r.text,loaded,'sequential')==(source,[])
    assert unmask_text(v.rendered('PERSON_1'),loaded,'canonical')==('Условнов Иван Петрович',[])


def test_disabled_and_allowlist():
    from pii_shield import MaskConfig
    source='ФИО: условнов иван петрович'
    assert mask_text(source,cfg=MaskConfig().disable('PERSON')).text==source
    assert mask_text(source,cfg=MaskConfig(allowlist=[source[5:]])).text==source


def test_conflicting_candidate_does_not_establish_identity():
    from pii_shield import mask_units
    source='ФИО: Условнов Иван\nПетрович; Иван.'
    masked,vault,spans=mask_units([source],boundaries=[(source.index('Иван'),)])
    assert masked==[source] and not spans and not vault.entities

@pytest.mark.parametrize('ext',['csv','xlsx','docx'])
def test_real_document_formatted_cells(tmp_path,ext):
    from pii_shield import mask_document,unmask_document
    from pii_shield.documents import open_document
    name='условнов\tиван\tпетрович'
    rows=[['ФИО','Отдел','Комментарий'],[name,'Отдел Продаж','Условнову Ивану Петровичу']]
    path=tmp_path/('synthetic.'+ext)
    if ext=='csv':
        import csv
        with path.open('w',encoding='utf-8',newline='') as f:csv.writer(f).writerows(rows)
    elif ext=='xlsx':
        import openpyxl
        wb=openpyxl.Workbook()
        for row in rows:wb.active.append(row)
        wb.active['A2'].font=openpyxl.styles.Font(bold=True);wb.save(path)
    else:
        import docx
        doc=docx.Document();tab=doc.add_table(rows=2,cols=3)
        for i,row in enumerate(rows):
            for j,value in enumerate(row):tab.cell(i,j).text=value
        tab.cell(1,0).paragraphs[0].runs[0].bold=True;doc.save(path)
    password='synthetic-only-passphrase';old=path.read_bytes()
    r=mask_document(path,passphrase=password)
    assert path.read_bytes()==old
    assert len([e for e in r.vault.entities.values() if e.label=='PERSON'])==1
    assert r.vault.canonical_of('PERSON',1)=='Условнов Иван Петрович'
    assert len([s for s in r.spans if s.label=='PERSON'])==2
    restored,unknown=unmask_document(r.masked_path,r.vault_path,passphrase=password)
    assert not unknown and open_document(restored).read_units()==open_document(path).read_units()
    if ext=='xlsx':assert openpyxl.load_workbook(restored).active['A2'].font.bold
    if ext=='docx':assert docx.Document(restored).tables[0].cell(1,0).paragraphs[0].runs[0].bold


def test_source_boundary_recheck_separate_manual_edits():
    from pii_shield import Vault,AddressRegion,recheck_person_boundaries
    source='ФИО: Условнов Иван\nПетрович'
    regions=[(AddressRegion(0,len(source),reliable=False),)]
    sha='a'*64
    vault=Vault();vault.meta['source_sha256']=sha
    partial=source.replace('Условнов',vault.assign('CUSTOM','Условнов'),1)
    f=recheck_person_boundaries([source],[partial],vault,address_regions=regions,source_sha256=sha)
    assert len(f)==1 and f[0].coordinate_space=='source' and f[0].end is None
    assert all('Условнов' not in source[a:b] for a,b in f[0].diagnostic_ranges)
    masked=partial.replace('Иван',vault.assign('CUSTOM','Иван'),1).replace('Петрович',vault.assign('CUSTOM','Петрович'),1)
    assert recheck_person_boundaries([source],[masked],vault,address_regions=regions,source_sha256=sha)==[]
    assert unmask_text(masked,vault,'sequential')==(source,[])
    with pytest.raises(ValueError):
        recheck_person_boundaries([source],[masked+'!'],vault,address_regions=regions,source_sha256=sha)
    with pytest.raises(ValueError):
        recheck_person_boundaries([source],[masked],vault,address_regions=regions,source_sha256='b'*64)


def test_boundary_recheck_rejects_crossing_exact_edit():
    from pii_shield import Vault,AddressRegion,recheck_person_boundaries
    source='ФИО: Условнов Иван\nПетрович'
    vault=Vault();tag=vault.assign('CUSTOM',source[5:]);masked=source[:5]+tag
    with pytest.raises(ValueError):
        recheck_person_boundaries([source],[masked],vault,address_regions=[(AddressRegion(0,len(source),reliable=False),)],source_sha256='a'*64)


def test_boundary_coordinate_spaces():
    from pii_shield import mask_units
    source='Email: alpha@example.invalid; ФИО: Условнов Иван\nПетрович'
    a=[];b=[]
    masked,vault,spans=mask_units([source],boundaries=[(source.index('Иван'),)],boundary_findings=a,masked_findings=b)
    for lst,space,text in [(a,'source',source),(b,'current',masked[0])]:
        f=next(f for f in lst if f.kind=='paranoid:person-boundary')
        assert f.coordinate_space==space and f.diagnostic_action=='inspect_ranges'
        x,y=f.diagnostic_ranges[0]
        assert text[x:y]=='Условнов Иван\nПетрович'

@pytest.mark.parametrize('name',[
    'УСЛОВНОВ Иван Петрович','Условнов ИВАН Петрович','Условнов Иван ПЕТРОВИЧ',
    'ИВАН ПЕТРОВИЧ УСЛОВНОВ','Иван Петрович УСЛОВНОВ','УСЛОВНОВ И. П.',
    'И. П. УСЛОВНОВ','УСЛОВНОВ И.П.','УСЛОВНОВ И.',
    'Условнов   Иван   Петрович',
])
def test_extra_format_variants(name):
    r=mask_text(name)
    assert [(s.start,s.end,s.value) for s in r.spans if s.label=='PERSON']==[(0,len(name),name)]
    assert not verify(r.text)
    assert unmask_text(r.text,r.vault,'sequential')==(name,[])


def test_formatted_organization_does_not_create_person():
    source='ООО «УСЛОВНОВ ИВАН ПЕТРОВИЧ»; Иван.'
    r=mask_text(source)
    assert [(s.label,s.value) for s in r.spans]==[('ORG',source.split(';')[0])]
    assert unmask_text(r.text,r.vault,'sequential')==(source,[])


def test_formatted_org_does_not_establish_person_index():
    from pii_shield import mask_units
    units=['ООО «УСЛОВНОВ ИВАН ПЕТРОВИЧ»','Иван.']
    masked,vault,spans=mask_units(units)
    assert masked[1]==units[1] and [s.label for s in spans]==['ORG']


def test_upper_initials_ambiguity():
    source='УСЛОВНОВ ИВАН ПЕТРОВИЧ; УСЛОВНОВ ИГОРЬ ПЕТРОВИЧ; УСЛОВНОВ И. П.'
    r=mask_text(source)
    assert len(r.spans)==len(r.vault.entities)==3
    assert unmask_text(r.text,r.vault,'sequential')==(source,[])


def test_docx_cut_recheck_preserves_source_warning():
    from pii_shield import Vault,recheck_person_boundaries
    source='ФИО: Условнов Иван\nПетрович'
    cut=source.index('Иван')
    kw={'address_regions':None,'boundaries':[(cut,)],'source_sha256':'a'*64}
    vault=Vault()
    assert len(recheck_person_boundaries([source],[source],vault,**kw))==1
    masked=source.replace('Условнов',vault.assign('CUSTOM','Условнов'),1).replace('Иван',vault.assign('CUSTOM','Иван'),1).replace('Петрович',vault.assign('CUSTOM','Петрович'),1)
    assert recheck_person_boundaries([source],[masked],vault,**kw)==[]
    assert unmask_text(masked,vault,'sequential')==(source,[])

# -*- coding: utf-8 -*-
"""Stage 29B: только сконструированные адреса, никаких клиентских данных."""
from pathlib import Path
import pytest
from pii_shield import Vault, mask_text, mask_units, unmask_text, verify
from pii_shield.documents import open_document

HEADER = 'Юридический адрес'
NEXT = 'Основной вид\nдеятельности\nПроизводство условных изделий (00.00)\nРуководители'
PREFIX = '000000, г. Тестоград, вн.тер.г. Муниципальный Округ Примерный, '
STREET = 'ул. Условная Тестовая'
TAIL = 'д. 987, помещ. 3Ц'
LONG = PREFIX + STREET + ', ' + TAIL
SCOPE = '1234567890abcdef12345678'
CUSTOM = '#CUSTOM_340282366920938463463374607431768211456#~p' + SCOPE
ADDRESS = '#ADDRESS_2#~p' + SCOPE
OPEN_PREFIX = '000000, г. Тестоград, вн.тер.г. Муниципальный Окру'


def exact(source, address):
    result = mask_text(source)
    spans = [s for s in result.spans if s.label == 'ADDRESS']
    assert [(s.start, s.end, s.value) for s in spans] == [(source.index(address), source.index(address) + len(address), address)]
    assert result.text == source.replace(address, '#ADDRESS_1#', 1)
    assert not verify(result.text), verify(result.text)
    assert unmask_text(result.text, result.vault, 'sequential') == (source, [])


@pytest.mark.parametrize('address', [
    LONG,
    PREFIX + 'ул. Условная \nТестовая, ' + TAIL,
    '000000, г. Тестоград, вн.тер.г. Муниципальный\nОкруг Примерный,\n' + STREET + ',\n' + TAIL,
    '000000, Образцовая область, г. Тестоград,\nмуниципальный округ Примерный,\nул. Условная\nТестовая,\nд. 987, корп. 4, стр. 8, помещ. 3Ц, офис 12',
    '000000, Тестоград, Условная Тестовая, 987, офис 12',
    '000000, г. Тестоград, вн.тер.г. Муниципальный\r\nОкруг Примерный,\r\n' + STREET + ',\r\n' + TAIL,
])
def test_fresh_full_address(address):
    exact(HEADER + '\n' + address + '\n' + NEXT, address)


def test_unlabelled_full_address():
    exact(LONG, LONG)


@pytest.mark.parametrize('tag', [ADDRESS, CUSTOM, '#ADDRESS_2#', '[[ADDRESS_2]]', '<ADDRESS_2>'])
def test_historical_open_prefix_exact(tag):
    source = HEADER + '\n' + OPEN_PREFIX + tag + '\n' + NEXT
    findings = [f for f in verify(source) if f.kind.startswith('paranoid:address-')]
    assert findings
    assert any(f.position == len(HEADER)+1 and f.value == OPEN_PREFIX for f in findings)
    assert all(f.value == OPEN_PREFIX or not f.value for f in findings)
    assert mask_text(source).text == source


@pytest.mark.parametrize('tag', [ADDRESS, '#ADDRESS_1#', '[[ADDRESS_1]]', '<ADDRESS_1>'])
def test_complete_address_followed_by_sections(tag):
    source = HEADER + '\n' + tag + '\n' + NEXT + '\n#PERSON_1# (Руководитель)'
    assert not verify(source)
    assert mask_text(source).text == source


def test_custom_requires_review_without_replacement():
    source = HEADER + '\n' + CUSTOM + '\n' + NEXT + '\n#PERSON_1# (Руководитель)'
    findings = [f for f in verify(source) if f.kind.startswith('paranoid:address-')]
    assert findings and all(not f.value for f in findings)


@pytest.mark.parametrize('tail', ['интетическая', ', офис 654', '\nд. 987', '\nТестовая, д. 987', '\n987, офис 654'])
@pytest.mark.parametrize('tag', [ADDRESS, CUSTOM])
def test_historical_tail_exact(tag, tail):
    source = HEADER + '\n' + tag + tail + '\n' + NEXT
    findings = [f for f in verify(source) if f.kind.startswith('paranoid:address-') and f.value]
    assert findings
    assert all(f.value in tail and source[f.position:f.position+len(f.value)] == f.value for f in findings)


def test_no_cross_tag_or_midword():
    source = OPEN_PREFIX + ADDRESS + '\n' + NEXT
    assert all(not (s.start < source.index(ADDRESS) + len(ADDRESS) and s.end > source.index(ADDRESS)) for s in mask_text(source).spans)
    assert not any(s.start > 0 and source[s.start-1].isalpha() and source[s.start].isalpha() for s in mask_text(source).spans if s.label == 'ADDRESS')


@pytest.mark.parametrize('source', [
    'Основной вид деятельности\nПроизводство условных изделий (00.00)\nРуководители',
    'Рассмотрели юридический адрес организации.',
    'Обсуждался муниципальный округ и его развитие.',
    'Перечень зданий: офис 12 и корпус 3.',
])
def test_negative_prose(source):
    assert not [s for s in mask_text(source).spans if s.label == 'ADDRESS']
    assert not [f for f in verify(source) if f.kind.startswith('paranoid:address-')]


def test_docx_table_long_runs(tmp_path):
    from docx import Document
    doc = Document()
    table = doc.add_table(rows=2, cols=2)
    table.cell(0,0).text = HEADER
    p = table.cell(0,1).paragraphs[0]
    p.add_run(PREFIX).bold = True
    p.add_run('ул. Условная\nТестовая, ').italic = True
    p.add_run(TAIL)
    table.cell(1,0).text = 'Основной вид деятельности'
    table.cell(1,1).text = 'Производство условных изделий (00.00)'
    path = tmp_path / 'synthetic.docx'
    doc.save(path)
    adapter = open_document(path)
    units = adapter.read_units()
    masked, vault, spans = mask_units(units, contexts=adapter.read_contexts(), boundaries=adapter.read_boundaries())
    address = PREFIX + 'ул. Условная\nТестовая, ' + TAIL
    assert [(s.start,s.end,s.value) for s in spans if s.label == 'ADDRESS'] == [(0,len(address),address)]
    assert masked[0] == HEADER and masked[1] == '#ADDRESS_1#' and masked[2:] == units[2:]
    state = {}
    assert [unmask_text(u, vault, 'sequential', state)[0] for u in masked] == units


def make_table_pdf(path, lines, interleaved=False):
    import fitz
    with fitz.open() as doc:
        page = doc.new_page(width=800,height=500)
        page.draw_rect(fitz.Rect(30,30,770,250))
        page.draw_line((170,30),(170,250))
        page.draw_line((30,155),(770,155))
        writer = fitz.TextWriter(page.rect)
        font = fitz.Font('cjk')
        writer.append((40,50),HEADER,font=font,fontsize=10)
        for i,line in enumerate(lines):
            writer.append((180,50+i*18),line,font=font,fontsize=10)
            if i==0 and interleaved:
                writer.append((40,175),'Основной вид',font=font,fontsize=10)
        if not interleaved:
            writer.append((40,175),'Основной вид',font=font,fontsize=10)
        writer.append((40,193),'деятельности',font=font,fontsize=10)
        writer.append((180,175),'Производство условных изделий (00.00)',font=font,fontsize=10)
        writer.write_text(page)
        doc.save(path)


def test_pdf_full_address(tmp_path):
    path = tmp_path / 'synthetic.pdf'
    lines = (PREFIX.rstrip(), STREET + ', ' + TAIL)
    make_table_pdf(path, lines)
    doc = open_document(path)
    try:
        units = doc.read_units()
        exact(units[0], '\n'.join(lines))
    finally:
        doc._doc.close()


def test_pdf_confirmed_regions_and_masked_coordinates(tmp_path):
    from pii_shield import verify_units, mask_document
    path = tmp_path / 'confirmed.pdf'
    lines = (PREFIX.rstrip(), STREET + ', ' + TAIL)
    make_table_pdf(path, lines)
    before = path.read_bytes()
    doc = open_document(path)
    try:
        units = doc.read_units()
        regions = doc.read_address_regions()
        assert regions and regions[0] and len(regions[0]) == 4
        assert regions[0][1].context == HEADER
        assert regions[0][2].context == ''
        assert all(r.reliable for r in regions[0])
        found = verify_units(units, address_regions=regions)
        addr = '\n'.join(lines)
        start = units[0].index(addr)
        assert any(f.kind=='ADDRESS' and f.unit_index==0 and f.position==start and f.end==start+len(addr) and f.value==addr and f.replaceable for f in found)
        warnings, residual = [], []
        masked, vault, spans = mask_units(units, contexts=doc.read_contexts(), address_regions=regions,
                                          boundary_findings=warnings, masked_findings=residual)
        assert masked == [units[0].replace(addr,'#ADDRESS_1#')]
        assert not warnings and not residual
        assert unmask_text(masked[0],vault,'sequential') == (units[0],[])
        assert path.read_bytes() == before
    finally:
        doc._doc.close()
    report = mask_document(path,passphrase='synthetic-only',write=False)
    assert not any(f.kind.startswith('paranoid:address-') for f in report.residual)
    assert not report.clean  # previous PDF structure guard is still mandatory
    assert path.read_bytes() == before


def test_pdf_interleaved_cells_never_join(tmp_path):
    from pii_shield import verify_units, mask_document
    path = tmp_path / 'interleaved.pdf'
    make_table_pdf(path,(PREFIX.rstrip(),STREET+', '+TAIL),interleaved=True)
    doc = open_document(path)
    try:
        units=doc.read_units(); regions=doc.read_address_regions()
        assert regions and regions[0] and any(not r.reliable and r.context==HEADER for r in regions[0])
        assert 'Основной вид\n' in units[0]
        warnings, residual=[],[]
        masked,vault,spans=mask_units(units,address_regions=regions,boundary_findings=warnings,masked_findings=residual)
        assert not [s for s in spans if s.label=='ADDRESS']
        assert masked==units
        assert any(f.kind=='paranoid:address-geometry' and f.unit_index==0 and f.end is None and not f.replaceable for f in warnings+residual)
        assert any(f.kind=='paranoid:address-geometry' for f in verify_units(units,address_regions=regions))
    finally:
        doc._doc.close()
    report=mask_document(path,passphrase='synthetic-only',write=False)
    assert not report.clean and any(f.kind=='paranoid:address-geometry' for f in report.residual)


def test_explicit_region_boundary_prohibits_cross_cell():
    from pii_shield import AddressRegion, verify_units
    first = '000000, г. Тестоград, ул. Условная'
    second = '\nТестовая, д. 987'
    text = first + second
    regions = [(AddressRegion(0,len(first)),AddressRegion(len(first),len(text)))]
    warnings, residual=[],[]
    masked,vault,spans=mask_units([text],address_regions=regions,boundary_findings=warnings,masked_findings=residual)
    assert all(not (s.start < len(first) < s.end) for s in spans)
    assert any(f.kind=='paranoid:address-geometry' for f in warnings+residual)
    assert any(f.kind=='paranoid:address-geometry' for f in verify_units([text],address_regions=regions))


def test_long_docx_context_and_encrypted_roundtrip(tmp_path):
    from docx import Document
    from pii_shield import mask_document, unmask_document
    source = tmp_path/'source.docx'; output=tmp_path/'mask.docx'; restored=tmp_path/'restored.docx'
    document=Document(); t=document.add_table(rows=2,cols=2)
    t.cell(0,0).text=HEADER
    p=t.cell(0,1).paragraphs[0]
    parts=[PREFIX,'ул. Условная\nТестовая, ',TAIL]
    for i,part in enumerate(parts):
        run=p.add_run(part); run.bold=(i==0); run.italic=(i==1)
    t.cell(1,0).text='Основной вид деятельности'; t.cell(1,1).text='Производство условных изделий (00.00)'
    document.save(source); before=source.read_bytes()
    report=mask_document(source,out=output,passphrase='synthetic-test-only')
    assert all(f.kind.startswith("audit:") for f in report.residual),report.residual
    assert not report.clean  # structure guard is not weakened
    assert [(s.start,s.end,s.value) for s in report.spans if s.label=='ADDRESS']==[(0,len(''.join(parts)),''.join(parts))]
    assert source.read_bytes()==before
    assert output.exists() and report.vault_path.exists()
    loaded=Vault.load(report.vault_path,'synthetic-test-only')
    assert loaded.canonical_of('ADDRESS',1)==''.join(parts)
    out,unknown=unmask_document(output,report.vault_path,out=restored,passphrase='synthetic-test-only')
    assert not unknown
    r=Document(out).tables[0].cell(0,1).paragraphs[0]
    assert [x.text for x in r.runs]==parts
    assert [x.bold for x in r.runs]==[True,False,False]
    assert [x.italic for x in r.runs]==[False,True,False]
    assert Document(out).tables[0].cell(1,1).text==t.cell(1,1).text


def test_docx_historical_context_precise_and_no_vault_mutation(tmp_path):
    from docx import Document
    from pii_shield import verify_units
    document=Document(); t=document.add_table(rows=2,cols=2)
    t.cell(0,0).text=HEADER; t.cell(0,1).text=OPEN_PREFIX+ADDRESS
    t.cell(1,0).text='Основной вид деятельности';t.cell(1,1).text='Производство условных изделий (00.00)'
    path=tmp_path/'old.docx';document.save(path); before=path.read_bytes()
    adapter=open_document(path); units=adapter.read_units(); contexts=adapter.read_contexts()
    findings=verify_units(units,contexts=contexts,boundaries=adapter.read_boundaries())
    fs=[f for f in findings if f.kind.startswith('paranoid:address-')]
    assert fs and all(f.unit_index==1 for f in fs)
    assert any(f.value==OPEN_PREFIX and f.position==0 and f.end==len(OPEN_PREFIX) and f.replaceable for f in fs)
    assert path.read_bytes()==before
    # The historic Vault is not reconstructed or renumbered from the mask.
    v=Vault();v.meta['tag_scope_v1']=SCOPE;v.assign('ADDRESS','Синтетический прежний адрес');v.assign('ADDRESS','г Примерный, '+STREET+', '+TAIL)
    state=v.to_dict(); old=Vault.from_dict(state)
    old_tag=old.rendered('ADDRESS_2')
    assert old_tag==ADDRESS
    assert unmask_text(old_tag,old,'canonical')==('г Примерный, '+STREET+', '+TAIL,[])
    verify_units(units,contexts=contexts)
    assert old.to_dict()==state


def test_repeated_exact_findings_keep_occurrence_positions():
    from pii_shield import verify_units
    text = OPEN_PREFIX + ADDRESS
    units=[text, text]
    findings=verify_units(units,contexts=[HEADER,HEADER])
    fs=[f for f in findings if f.kind=='paranoid:address-field']
    assert [(f.unit_index,f.position,f.end,f.value) for f in fs]==[(0,0,len(OPEN_PREFIX),OPEN_PREFIX),(1,0,len(OPEN_PREFIX),OPEN_PREFIX)]


def test_repeat_address_one_tag_two_occurrences():
    source=HEADER+': '+LONG+'\n'+NEXT+'\n'+HEADER+': '+LONG
    result=mask_text(source)
    assert [s.value for s in result.spans if s.label=='ADDRESS']==[LONG,LONG]
    assert result.text.count('#ADDRESS_1#')==2
    assert result.vault.stats()['ADDRESS']==1
    assert not verify(result.text)
    assert unmask_text(result.text,result.vault,'sequential')==(source,[])


@pytest.mark.parametrize('bad', [(-1,4),(1,4),(0,5),(0,0)])
def test_invalid_region_rejected(bad):
    from pii_shield import AddressRegion, verify_units
    with pytest.raises(ValueError):
        verify_units(['test'],address_regions=[(AddressRegion(*bad),)])


def test_mcp_exact_range_contract():
    from mcp_server import t_verify_text
    text=HEADER+'\n'+OPEN_PREFIX+ADDRESS+'\n'+NEXT
    result=t_verify_text({'text':text})
    assert not result['safe_to_send']
    assert any(f['kind']=='paranoid:address-field' and f['position']==len(HEADER)+1 and f['end']==len(HEADER)+1+len(OPEN_PREFIX) and f['value']==OPEN_PREFIX and f['replaceable'] for f in result['findings'])


@pytest.mark.parametrize('address',[
    '000000, Образцовая область, Тестоград, муниципальный округ Примерный, Условная Тестовая, 987, офис 12',
    '000000, г. Тестоград, м.о. Примерный, ул. Условная, дом 12А, корпус 3, комната 7',
    PREFIX+'ул. Услов-\nная Тестовая, '+TAIL,
    '000000, Российская Федерация, Образцовая область, г. Тестоград, муниципальный округ Примерный, улица Условная, дом 12, корпус 3, строение 8, офис 9',
    '000000, г. тестоград, муниципальный округ примерный, ул. условная тестовая, д. 987, офис 12',
])
def test_component_variants_and_hyphen(address):
    exact(HEADER+'\n'+address+'\n'+NEXT,address)


def test_address_longer_than_old_limit():
    address='000000, Российская Федерация, Образцовая Северная область, г. Тестоград, муниципальный округ Примерный Северный, район Условный Центральный, поселок Испытательный Большой, микрорайон Макетный Новый, улица Условная Синтетическая Тестовая, дом 987, корпус 123, строение 456, помещение 789, офис 654'
    assert len(address)>256
    exact(HEADER+'\n'+address.replace(', ', ',\n')+'\n'+NEXT,address.replace(', ', ',\n'))


def test_ordinary_same_line_never_proposed_as_address():
    text=HEADER+'\n'+ADDRESS+' Описание деятельности (00.00)'
    findings=verify(text)
    assert any(f.kind=='paranoid:address-ambiguous' and f.end is None and not f.replaceable for f in findings)
    assert not any(f.value and 'деятельности' in f.value for f in findings if f.kind.startswith('paranoid:address-'))
    assert mask_text(text).text==text


@pytest.mark.parametrize('tag',['#ORG_1#','#PERSON_1#'])
def test_adjacent_independent_tags_not_replaced(tag):
    text=HEADER+'\n'+ADDRESS+' '+tag+' (Описание деятельности)'
    assert not verify(text)
    assert mask_text(text).text==text


def test_incomplete_prefix_does_not_consume_generic_next_title():
    prefix='000000, г. Тестоград,'
    text=HEADER+'\n'+prefix+'\n'+NEXT
    findings=[f for f in verify(text) if f.kind.startswith('paranoid:address-')]
    assert findings and all(f.value==prefix or not f.value for f in findings)
    assert not any(f.replaceable for f in findings)
    assert mask_text(text).text==text


@pytest.mark.parametrize('sep',['\t','\n\n','\r\n\r\n'])
def test_hard_break_tail_no_cross_boundary(sep):
    text=HEADER+'\n'+ADDRESS+','+sep+'д. 987, офис 654'
    findings=verify(text)
    assert any(f.kind=='paranoid:address-geometry' and f.end is None and not f.replaceable for f in findings)
    assert not any(f.kind.startswith('paranoid:address-') and f.replaceable for f in findings)


def test_two_independent_unlabelled_values_after_header():
    other=LONG.replace('Тестоград','Макетоград').replace('987','988')
    text=HEADER+'\n'+LONG+'\n'+other+'\n'+NEXT
    result=mask_text(text)
    assert [s.value for s in result.spans if s.label=='ADDRESS']==[LONG,other]
    assert result.text==HEADER+'\n#ADDRESS_1#\n#ADDRESS_2#\n'+NEXT
    assert not verify(result.text)
    assert unmask_text(result.text,result.vault,'sequential')==(text,[])


def test_separate_docx_paragraphs_in_same_cell_review_only(tmp_path):
    from docx import Document
    from pii_shield import verify_units,mask_document
    d=Document(); t=d.add_table(rows=2,cols=2)
    t.cell(0,0).text=HEADER;t.cell(0,1).text=PREFIX.rstrip()
    t.cell(0,1).add_paragraph(STREET+', '+TAIL)
    t.cell(1,0).text='Основной вид деятельности';t.cell(1,1).text='Производство условных изделий (00.00)'
    path=tmp_path/'split.docx';d.save(path);before=path.read_bytes()
    adapter=open_document(path); units=adapter.read_units(); regions=adapter.read_address_regions()
    assert regions[1] and regions[2] and all(not r.reliable for i in (1,2) for r in regions[i])
    residual=[]; warnings=[]
    masked, vault, spans=mask_units(units,contexts=adapter.read_contexts(),address_regions=regions,masked_findings=residual,boundary_findings=warnings)
    assert masked==units and not [s for s in spans if s.label=='ADDRESS']
    assert {f.unit_index for f in residual+warnings if f.kind=='paranoid:address-geometry'}=={1,2}
    assert not any(f.replaceable for f in residual+warnings if f.kind.startswith('paranoid:address-'))
    assert path.read_bytes()==before
    report=mask_document(path,passphrase='synthetic-only',write=False)
    assert not report.clean and any(f.kind=='paranoid:address-geometry' for f in report.residual)


def test_unruled_pdf_interleaving_no_cross(tmp_path):
    import fitz
    path=tmp_path/'unruled.pdf'
    with fitz.open() as d:
        p=d.new_page(width=800,height=500); w=fitz.TextWriter(p.rect); font=fitz.Font('cjk')
        for x,y,txt in [(40,50,HEADER),(180,50,PREFIX.rstrip()),(40,175,'Основной вид'),(180,68,STREET+', '+TAIL),(40,193,'деятельности')]:
            w.append((x,y),txt,font=font,fontsize=10)
        w.write_text(p);d.save(path)
    a=open_document(path)
    try:
        units=a.read_units(); regs=a.read_address_regions(); assert regs and regs[0]
        warnings=[]; residual=[]
        masked,vault,spans=mask_units(units,address_regions=regs,boundary_findings=warnings,masked_findings=residual)
        assert 'Основной вид\n' in masked[0] and 'деятельности' in masked[0]
        assert all('Основной вид' not in s.value for s in spans if s.label=='ADDRESS')
        assert any(f.kind=='paranoid:address-geometry' for f in warnings+residual)
    finally: a._doc.close()


def test_unruled_pdf_aligned_lines_full(tmp_path):
    import fitz
    path=tmp_path/'aligned.pdf'
    lines=(HEADER,PREFIX.rstrip(),STREET+', '+TAIL,'Основной вид деятельности')
    with fitz.open() as d:
        p=d.new_page(width=800,height=500); w=fitz.TextWriter(p.rect); font=fitz.Font('cjk')
        for i,line in enumerate(lines):w.append((40,50+18*i),line,font=font,fontsize=10)
        w.write_text(p);d.save(path)
    a=open_document(path)
    try:
        units=a.read_units(); residual=[];warnings=[]
        masked,vault,spans=mask_units(units,address_regions=a.read_address_regions(),masked_findings=residual,boundary_findings=warnings)
        assert masked==[HEADER+'\n#ADDRESS_1#\nОсновной вид деятельности\n']
        assert not residual and not warnings
    finally:a._doc.close()


@pytest.mark.parametrize('newline',['\n','\r\n'])
def test_txt_exact_line_endings_roundtrip(tmp_path,newline):
    from pii_shield import mask_document,unmask_document
    path=tmp_path/'in.txt';out=tmp_path/'masked.txt';restored=tmp_path/'restored.txt'
    src=HEADER+newline+PREFIX+STREET+','+newline+TAIL+newline+NEXT.replace('\n',newline)
    path.write_bytes(src.encode('utf-8'))
    report=mask_document(path,out=out,passphrase='synthetic-only')
    assert report.clean,report.residual
    final,unknown=unmask_document(out,report.vault_path,out=restored,passphrase='synthetic-only')
    assert not unknown and final.read_bytes()==src.encode('utf-8')
    assert path.read_bytes()==src.encode('utf-8')


def test_wrapped_mixed_case_heading_not_an_address_name():
    text=HEADER+'\n000000, г. Тестоград, ул. Условная\nОсновной вид деятельности, д. 987'
    result=mask_text(text)
    assert 'Основной вид деятельности' in result.text
    assert not any('Основной вид' in s.value for s in result.spans if s.label=='ADDRESS')
    assert any(f.kind.startswith('paranoid:address-') for f in verify(result.text))


def test_valid_address_named_like_person():
    value=PREFIX+'ул. Синтетова Макетова Тестовича, '+TAIL
    exact(HEADER+'\n'+value+'\n'+NEXT,value)


def test_unlabelled_unknown_admin_not_partial():
    value='000000, Неподдерживаемая зона, г. Тестоград, ул. Условная, д. 987'
    result=mask_text(value)
    assert not [s for s in result.spans if s.label=='ADDRESS']
    assert any(f.kind=='paranoid:address-field' and not f.replaceable for f in verify(result.text))


def test_historical_other_tag_inside_address():
    text=HEADER+'\n'+PREFIX+'#PERSON_1#'+', д. 987\n'+NEXT
    findings=[f for f in verify(text) if f.kind.startswith('paranoid:address-')]
    assert any(f.value==PREFIX.strip() for f in findings)
    assert all('#PERSON_1#' not in f.value and 'Основной вид' not in f.value for f in findings)
    assert any(not f.replaceable for f in findings)

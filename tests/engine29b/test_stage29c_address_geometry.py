# -*- coding: utf-8 -*-
"""Synthetic, exact regression cases for Stage 29C address-geometry review."""
from dataclasses import asdict
import hashlib
import json
from pathlib import Path

import pytest
from pii_shield import AddressRegion, Finding, Vault, mask_units, verify, verify_units, unmask_text
from pii_shield.documents import open_document, PdfAdapter
from pii_shield.tags import STRICT_TAG_RE
from test_stage29b_long_addresses import HEADER, LONG, PREFIX, STREET, TAIL, NEXT, make_table_pdf

SHA = 'a' * 64
SCOPE = '1234567890abcdef12345678'


def geom(findings):
    return [f for f in findings if f.kind == 'paranoid:address-geometry']


def exact_ranges(findings, source, current):
    for f in geom(findings):
        assert f.end is None and not f.replaceable and f.value == ''
        assert f.geometry_status in {'residual_evidence','boundary_conflict','structure_unconfirmed'}
        assert f.geometry_reasons and f.diagnostic_group
        assert f.coordinate_space in {'source','current'}
        text = source if f.coordinate_space == 'source' else current
        for a,b in f.diagnostic_ranges + f.geometry_data_ranges + f.geometry_boundary_ranges:
            assert 0 <= a < b <= len(text)
        assert f.diagnostic_action == ('inspect_ranges' if f.diagnostic_ranges else 'inspect_unit')
        for a,b in f.geometry_data_ranges:
            assert not any(a < m.end() and m.start() < b for m in STRICT_TAG_RE.finditer(text))


def check_review(source, masked, vault, regions, **kwargs):
    from pii_shield import recheck_address_geometry
    return recheck_address_geometry([source],[masked],vault,address_regions=[regions],
                                    unit_index=0,source_sha256=SHA,**kwargs)


def manual(source, values, *, style='hash', scoped=True):
    vault = Vault(style=style)
    if scoped:
        vault.meta.update(tag_scope_v1=SCOPE,source_sha256=SHA,project_id='synthetic-project')
    chunks=[];cursor=0
    for label,value in values:
        a=source.index(value,cursor);b=a+len(value)
        chunks.extend((source[cursor:a],vault.assign(label,value)))
        cursor=b
    chunks.append(source[cursor:])
    return ''.join(chunks),vault


@pytest.mark.parametrize('text',['Описание условных работ\n','Проверка деятельности организации\n','Номер версии документа\n','С учётом условных работ\n'])
def test_plain_non_address_is_not_geometry(text):
    regs=(AddressRegion(0,len(text),reliable=False),)
    assert not geom(verify(text,address_regions=regs))


def test_unreliable_region_does_not_contaminate_other_cell():
    first='Описание условных работ\n'; text=first+LONG+'\n'
    regs=(AddressRegion(0,len(first),reliable=False),AddressRegion(len(first),len(text)))
    findings=verify(text,address_regions=regs)
    assert not geom(findings)
    assert any(f.kind=='ADDRESS' and f.value==LONG and f.replaceable for f in findings)
    source=[];current=[]
    masked,vault,_=mask_units([text],address_regions=[regs],boundary_findings=source,masked_findings=current)
    assert not geom(source+current)
    assert unmask_text(masked[0],vault,'sequential',exact=True)==(text,[])


@pytest.mark.parametrize('tag',['#ADDRESS_1#','[[ADDRESS_1]]','<ADDRESS_1>','#ADDRESS_1#~p'+SCOPE])
def test_masked_token_is_structure_not_raw_data(tag):
    text=HEADER+'\n'+tag+'\n'
    regs=(AddressRegion(0,len(text),reliable=False),)
    findings=geom(verify(text,address_regions=regs))
    assert len(findings)==1
    f=findings[0]
    assert f.geometry_status=='structure_unconfirmed' and not f.geometry_data_ranges
    assert (text.index(tag),text.index(tag)+len(tag)) in f.diagnostic_ranges
    exact_ranges(findings,text,text)


def test_source_and_current_group_preserves_provenance():
    first='Проверка\n'; text=first+HEADER+'\n'+LONG+'\n'
    regs=(AddressRegion(0,len(text),reliable=False,geometry_reason='pdf_line_stream_mismatch'),)
    source=[];current=[]
    masked,vault,spans=mask_units([text],address_regions=[regs],boundary_findings=source,masked_findings=current)
    a,b=geom(source),geom(current)
    assert a and b and a[0].diagnostic_group==b[0].diagnostic_group=='address-geometry:unit:0'
    assert a[0].coordinate_space=='source' and b[0].coordinate_space=='current'
    assert a[0].geometry_status=='residual_evidence'
    assert 'pdf_line_stream_mismatch' in a[0].geometry_reasons
    assert not any(s.label=='ADDRESS' for s in spans)
    exact_ranges(a+b,text,masked[0])
    assert asdict(a[0])['diagnostic_ranges']
    assert json.loads(json.dumps(asdict(a[0])))['coordinate_space']=='source'


def test_current_offsets_project_after_independent_edit():
    text='mail: demo@example.invalid\n'+HEADER+'\n'+LONG+'\n'
    regs=(AddressRegion(0,len(text),reliable=False),)
    source=[];current=[];edits=[]
    masked,vault,spans=mask_units([text],address_regions=[regs],unit_edits=edits,boundary_findings=source,masked_findings=current)
    assert 'demo@example.invalid' not in masked[0]
    sf=geom(source)[0]; mf=geom(current)[0]
    assert sf.diagnostic_group==mf.diagnostic_group
    assert any(text[a:b]==LONG for a,b in sf.geometry_data_ranges)
    assert any(masked[0][a:b]==LONG for a,b in mf.geometry_data_ranges)
    assert sf.diagnostic_ranges!=mf.diagnostic_ranges
    exact_ranges(source+current,text,masked[0])


def test_page_index_and_group_never_merge_different_pages():
    text=HEADER+'\n#ADDRESS_1#\n'; regs=(AddressRegion(0,len(text),reliable=False),)
    fs=geom(verify_units([text,text],address_regions=[regs,regs]))
    assert {f.unit_index for f in fs}=={0,1}
    assert len({f.diagnostic_group for f in fs})==2


@pytest.mark.parametrize('style',['hash','bracket','angle'])
@pytest.mark.parametrize('label',['ADDRESS','CUSTOM'])
@pytest.mark.parametrize('scoped',[True,False])
def test_review_complete_manual_mask_requires_exact_confirmation(style,label,scoped):
    source=HEADER+'\n'+LONG+'\n'+NEXT
    regs=(AddressRegion(0,len(source),reliable=False),)
    masked,vault=manual(source,[(label,LONG)],style=style,scoped=scoped)
    before=json.dumps(vault.to_dict(),ensure_ascii=False,sort_keys=True)
    review=check_review(source,masked,vault,regs)
    assert review.state=='requires_review' and review.can_confirm and review.review_id and review.remaining
    assert any(f.coordinate_space=='source' for f in review.evidence)
    assert check_review(source,masked,vault,regs,confirmed_review_id=review.review_id).state=='requires_review'
    confirmed=check_review(source,masked,vault,regs,confirmed_review_id=review.review_id,reviewed_whole_unit=True)
    assert confirmed.state=='confirmed' and not confirmed.remaining and confirmed.evidence==review.evidence
    assert json.dumps(vault.to_dict(),ensure_ascii=False,sort_keys=True)==before
    assert unmask_text(masked,vault,'sequential',exact=True)==(source,[])


def test_partial_marker_mask_cannot_hide_source_data():
    source=HEADER+'\n'+LONG+'\n'+NEXT
    regs=(AddressRegion(0,len(source),reliable=False),)
    # The marker disappears from the flat text but the source suffix is open.
    masked,vault=manual(source,[('CUSTOM','000000, г. Тестоград, вн.тер.г.')])
    result=check_review(source,masked,vault,regs,confirmed_review_id='b'*64,reviewed_whole_unit=True)
    assert result.state=='remaining_address_evidence' and not result.can_confirm
    assert any('Условная' in source[a:b] for a,b in result.open_source_ranges)
    assert result.remaining and unmask_text(masked,vault,'sequential',exact=True)==(source,[])


def test_partial_open_prefix_after_custom_tail():
    source=HEADER+'\n'+LONG+'\n'+NEXT;regs=(AddressRegion(0,len(source),reliable=False),)
    masked,vault=manual(source,[('CUSTOM',STREET+', '+TAIL)])
    review=check_review(source,masked,vault,regs)
    assert review.state=='remaining_address_evidence' and not review.can_confirm
    assert any('Тестоград' in source[a:b] for a,b in review.open_source_ranges)


def test_unlocalized_context_has_no_fake_range():
    source='Описание условных работ\n';regs=(AddressRegion(0,len(source),HEADER,False),)
    findings=geom(verify(source,address_regions=regs))
    assert findings and not findings[0].diagnostic_ranges and not findings[0].geometry_data_ranges
    assert findings[0].diagnostic_action=='inspect_unit' and findings[0].position==0
    review=check_review(source,source,Vault(),regs)
    assert review.state=='requires_review' and review.can_confirm
    after=check_review(source,source,Vault(),regs,confirmed_review_id=review.review_id,reviewed_whole_unit=True)
    assert after.state=='confirmed' and after.evidence


def test_legacy_warning_does_not_vanish_without_review():
    source='Описание условных работ\n';regs=(AddressRegion(0,len(source),reliable=False),)
    assert check_review(source,source,Vault(),regs).state=='clear'
    r=check_review(source,source,Vault(),regs,prior_geometry_warning=True)
    assert r.state=='requires_review' and r.evidence[0].geometry_reasons==('legacy_source_geometry',)
    assert not r.evidence[0].diagnostic_ranges
    assert check_review(source,source,Vault(),regs,prior_geometry_warning=True,
                        confirmed_review_id=r.review_id,reviewed_whole_unit=True).state=='confirmed'


def test_receipt_invalidated_by_scope_layout_or_review_input():
    source=HEADER+'\n'+LONG+'\n';regs=(AddressRegion(0,len(source),reliable=False),)
    masked,vault=manual(source,[('ADDRESS',LONG)])
    r=check_review(source,masked,vault,regs)
    assert r.can_confirm
    changed=(AddressRegion(0,len(source),reliable=False,geometry_reason='pdf_line_stream_mismatch'),)
    stale=check_review(source,masked,vault,changed,confirmed_review_id=r.review_id,reviewed_whole_unit=True)
    assert stale.state=='stale_review' and stale.remaining and stale.review_id!=r.review_id
    with pytest.raises(ValueError):
        check_review(source,masked,vault,regs,project_id='other-project')


@pytest.mark.parametrize('mutation',['foreign_scope','changed_mask','extra_occurrence','missing_occurrence','wrong_source','unknown_tag'])
def test_exact_replay_fail_closed(mutation):
    source=HEADER+'\n'+LONG+'\n';regs=(AddressRegion(0,len(source),reliable=False),)
    masked,vault=manual(source,[('ADDRESS',LONG)])
    if mutation=='foreign_scope': masked=masked.replace(SCOPE,'f'*24)
    elif mutation=='changed_mask': masked+='Изменение'
    elif mutation=='extra_occurrence': vault.occurrences.append(dict(vault.occurrences[0]))
    elif mutation=='missing_occurrence': vault.occurrences.clear()
    elif mutation=='wrong_source': source=source.replace('987','988')
    elif mutation=='unknown_tag': masked=masked.replace('ADDRESS_1','ADDRESS_99')
    with pytest.raises(ValueError): check_review(source,masked,vault,regs)


def test_non_address_findings_preserved():
    source=HEADER+'\n'+LONG+'\ndemo@example.invalid\n';regs=(AddressRegion(0,len(source),reliable=False),)
    masked,vault=manual(source,[('ADDRESS',LONG)])
    r=check_review(source,masked,vault,regs)
    assert r.state=='requires_review' and r.can_confirm
    assert any(f.kind=='EMAIL' for f in r.remaining)
    confirmed=check_review(source,masked,vault,regs,confirmed_review_id=r.review_id,reviewed_whole_unit=True)
    assert confirmed.state=='confirmed' and any(f.kind=='EMAIL' for f in confirmed.remaining)


def test_cross_region_manual_edit_not_authorized():
    first='000000, г. Тестоград, ул. Условная';second='\nТестовая, д. 987';source=first+second
    regs=(AddressRegion(0,len(first)),AddressRegion(len(first),len(source)))
    masked,vault=manual(source,[('CUSTOM',source)])
    r=check_review(source,masked,vault,regs)
    assert r.state=='blocked_projection' and not r.can_confirm
    assert any('projection_crossing' in f.geometry_reasons for f in r.evidence)


def test_multiline_manual_edit_in_unknown_geometry_not_authorized():
    source=HEADER+'\n'+PREFIX.rstrip()+'\n'+STREET+', '+TAIL+'\n'
    regs=(AddressRegion(0,len(source),reliable=False),)
    value=PREFIX.rstrip()+'\n'+STREET+', '+TAIL
    masked,vault=manual(source,[('CUSTOM',value)])
    r=check_review(source,masked,vault,regs)
    assert r.state=='blocked_projection' and not r.can_confirm
    assert any('unconfirmed_multiline_edit' in f.geometry_reasons for f in r.evidence)


@pytest.mark.parametrize('sep',['\t','\n\n','\r\n\r\n'])
def test_hard_break_tail_has_exact_diagnostic_range(sep):
    tail='д. 987, офис 654';text=HEADER+'\n#ADDRESS_1#,'+sep+tail
    fs=geom(verify(text));assert fs
    assert any(text[a:b]==tail for f in fs for a,b in f.geometry_data_ranges)
    exact_ranges(fs,text,text)


def test_interleaved_pdf_real_review_after_separate_manual_edits(tmp_path):
    from pii_shield import recheck_pdf_address_geometry
    path=tmp_path/'interleaved.pdf';first=PREFIX.rstrip();second=STREET+', '+TAIL
    make_table_pdf(path,(first,second),interleaved=True)
    original=path.read_bytes();sha=hashlib.sha256(original).hexdigest()
    adapter=open_document(path)
    try:
        units=adapter.read_units();regions=adapter.read_address_regions()
        assert any(not r.reliable and r.context==HEADER for r in regions[0])
        source=[];current=[]
        masked,vault,spans=mask_units(units,address_regions=regions,boundary_findings=source,masked_findings=current)
        assert not any(s.label=='ADDRESS' for s in spans)
        assert geom(source) and geom(current)
        exact_ranges(source+current,units[0],masked[0])
        assert any('pdf_interleaved_cell' in f.geometry_reasons for f in geom(source))
    finally: adapter._doc.close()
    # Two distinct confirmed physical fragments, never the intervening cell.
    new,vault=manual(units[0],[('CUSTOM',first),('CUSTOM',second)],scoped=False)
    assert 'Основной вид\n' in new and 'деятельности' in new
    r=recheck_pdf_address_geometry(path,[new],vault,source_sha256=sha,unit_index=0,prior_geometry_warning=True)
    assert r.state=='requires_review',r
    assert r.can_confirm and not r.open_source_ranges
    confirmed=recheck_pdf_address_geometry(path,[new],vault,source_sha256=sha,unit_index=0,prior_geometry_warning=True,
                                           confirmed_review_id=r.review_id,reviewed_whole_unit=True)
    assert confirmed.state=='confirmed' and not confirmed.remaining and confirmed.evidence
    assert unmask_text(new,vault,'sequential',exact=True)==(units[0],[])
    assert path.read_bytes()==original
    with pytest.raises(ValueError):
        recheck_pdf_address_geometry(path,[new],vault,source_sha256='0'*64,unit_index=0)


def test_pdf_confirmed_multiline_address_clear(tmp_path):
    from pii_shield import recheck_pdf_address_geometry
    path=tmp_path/'confirmed.pdf';make_table_pdf(path,(PREFIX.rstrip(),STREET+', '+TAIL))
    sha=hashlib.sha256(path.read_bytes()).hexdigest()
    adapter=open_document(path)
    try:
        units=adapter.read_units();regions=adapter.read_address_regions()
        source=[];current=[]
        masked,vault,spans=mask_units(units,address_regions=regions,boundary_findings=source,masked_findings=current)
        assert len([s for s in spans if s.label=='ADDRESS'])==1 and not geom(source+current)
    finally: adapter._doc.close()
    assert recheck_pdf_address_geometry(path,masked,vault,source_sha256=sha,unit_index=0).state=='clear'
    assert unmask_text(masked[0],vault,'sequential',exact=True)==(units[0],[])


def test_glyph_level_cell_split_requires_real_separator(tmp_path):
    import fitz
    path=tmp_path/'one-line.pdf'
    with fitz.open() as d:
        page=d.new_page(width=400,height=200)
        page.insert_text((30,50),'left  right',fontsize=12)
        d.save(path)
    adapter=open_document(path)
    try:
        page=adapter._doc[0]; text=adapter.read_units()[0]
        line,value=PdfAdapter._exact_address_lines(page,text)[0]
        chars=[c for s in line['spans'] for c in s['chars']]
        spaces=[c for c in chars if c['c']==' '];cut=(spaces[0]['bbox'][0]+spaces[-1]['bbox'][2])/2
        cells={(0,0,0):fitz.Rect(0,0,cut,100),(0,0,1):fitz.Rect(cut,0,400,100)}
        parts=PdfAdapter._address_cell_parts(line,value,cells,fitz)
        assert parts==[('left  ',(0,0,0),True),('right\n',(0,0,1),True)]
        assert ''.join(p[0] for p in parts)==text
        # A divider inside a word cannot be called a confirmed split.
        mid=chars[1]['bbox'][2]; cells={(0,0,0):fitz.Rect(0,0,mid,100),(0,0,1):fitz.Rect(mid,0,400,100)}
        assert PdfAdapter._address_cell_parts(line,value,cells,fitz)==[(value,None,False)]
    finally: adapter._doc.close()


def test_legacy_region_serialization_remains_compatible():
    assert AddressRegion(**{'start':0,'end':5,'context':'','reliable':False}).geometry_reason==''
    assert Finding('legacy','',0).diagnostic_ranges==()


@pytest.mark.parametrize('text',['Заявитель находится в г. Тестоград','Указан адрес: 000000, г. Тестоград, ул. Условная'])
def test_inline_incomplete_address_not_silently_accepted(text):
    regs=(AddressRegion(0,len(text),reliable=False),)
    fs=geom(verify(text,address_regions=regs));assert fs
    assert any(f.geometry_data_ranges or f.geometry_boundary_ranges for f in fs)
    exact_ranges(fs,text,text)


def test_ambiguous_boundary_classification_bound_to_ranges():
    # One weak marker inside ordinary prose is not proof of an address.
    source='Рассматривается улица в общем описании работ.'
    regs=(AddressRegion(0,len(source),reliable=False),)
    r=check_review(source,source,Vault(),regs)
    assert r.state=='requires_boundary_review' and r.open_boundary_ranges and r.can_confirm
    assert not r.open_source_ranges
    assert check_review(source,source,Vault(),regs,confirmed_review_id=r.review_id,
                        reviewed_whole_unit=True).state=='requires_boundary_review'
    assert check_review(source,source,Vault(),regs,confirmed_review_id=r.review_id,reviewed_whole_unit=True,
                        reviewed_non_address_ranges=((0,1),)).state=='requires_boundary_review'
    confirmed=check_review(source,source,Vault(),regs,confirmed_review_id=r.review_id,reviewed_whole_unit=True,
                           reviewed_non_address_ranges=r.open_boundary_ranges)
    assert confirmed.state=='confirmed' and not confirmed.remaining


def test_repeated_scoped_tags_and_document_wide_review_binding():
    from pii_shield import recheck_address_geometry
    source=[HEADER+'\n'+LONG+'\n',LONG+'\n']
    regs=[(AddressRegion(0,len(u),reliable=False),) for u in source]
    vault=Vault();vault.meta['tag_scope_v1']=SCOPE
    masked=[u.replace(LONG,vault.assign('ADDRESS',LONG)) for u in source]
    r=recheck_address_geometry(source,masked,vault,address_regions=regs,unit_index=0,source_sha256=SHA)
    assert r.state=='requires_review'
    assert recheck_address_geometry(source,masked,vault,address_regions=regs,unit_index=1,source_sha256=SHA,
                                    confirmed_review_id=r.review_id,reviewed_whole_unit=True).state=='stale_review'
    state={}
    assert [unmask_text(u,vault,'sequential',state,exact=True)[0] for u in masked]==source


@pytest.mark.parametrize('before,after',[(PREFIX.rstrip(),' '),( '', ' '+TAIL)])
def test_historical_partial_tag_geometry_excludes_existing_token(before,after):
    tag='#ADDRESS_2#~p'+SCOPE
    text=HEADER+'\n'+before+tag+after+'\nОсновной вид деятельности'
    regs=(AddressRegion(0,len(text),reliable=False),)
    fs=geom(verify(text,address_regions=regs));assert fs
    assert any(f.geometry_status=='residual_evidence' and f.geometry_data_ranges for f in fs)
    assert all('Основной вид' not in text[a:b] for f in fs for a,b in f.geometry_data_ranges)
    exact_ranges(fs,text,text)


def test_projection_failure_is_explicit_and_never_guesses_position():
    source='demo@example.invalid'; cut=source.index('@')
    regs=(AddressRegion(0,cut),AddressRegion(cut,len(source)))
    boundary=[];current=[]
    masked,vault,spans=mask_units([source],address_regions=[regs],boundary_findings=boundary,masked_findings=current)
    assert masked[0]=='#EMAIL_1#' and not geom(boundary)
    fs=geom(current);assert fs and any('projection_crossing' in f.geometry_reasons for f in fs)
    assert all(not f.diagnostic_ranges and f.diagnostic_action=='inspect_unit' for f in fs)
    r=check_review(source,masked[0],vault,regs)
    assert r.state=='blocked_projection' and not r.can_confirm
    assert unmask_text(masked[0],vault,'sequential',exact=True)==(source,[])


def test_real_pdf_no_address_with_unconfirmed_geometry(tmp_path):
    from pii_shield import recheck_pdf_address_geometry
    import fitz
    path=tmp_path/'no-address.pdf'
    with fitz.open() as doc:
        page=doc.new_page(width=400,height=200)
        writer=fitz.TextWriter(page.rect)
        writer.append((40,60),'Описание условных работ',font=fitz.Font('cjk'),fontsize=10)
        writer.write_text(page)
        page.set_rotation(90)
        doc.save(path)
    sha=hashlib.sha256(path.read_bytes()).hexdigest()
    adapter=open_document(path)
    try:
        units=adapter.read_units();regions=adapter.read_address_regions()
        assert regions[0][0].geometry_reason=='pdf_unsupported_orientation'
        assert not geom(verify_units(units,address_regions=regions))
    finally: adapter._doc.close()
    r=recheck_pdf_address_geometry(path,units,Vault(),source_sha256=sha,unit_index=0,prior_geometry_warning=True)
    assert r.state=='requires_review' and not r.evidence[0].diagnostic_ranges
    assert recheck_pdf_address_geometry(path,units,Vault(),source_sha256=sha,unit_index=0,prior_geometry_warning=True,
                                       confirmed_review_id=r.review_id,reviewed_whole_unit=True).state=='confirmed'


def test_encrypted_vault_read_only_legacy_review(tmp_path):
    source=HEADER+'\n'+LONG+'\n';regs=(AddressRegion(0,len(source),reliable=False),)
    masked,vault=manual(source,[('ADDRESS',LONG)],scoped=False)
    path=tmp_path/'legacy.vault.json';vault.save(path,'synthetic-only')
    before=path.read_bytes();loaded=Vault.load(path,'synthetic-only')
    r=check_review(source,masked,loaded,regs)
    result=check_review(source,masked,loaded,regs,confirmed_review_id=r.review_id,reviewed_whole_unit=True)
    assert result.state=='confirmed' and path.read_bytes()==before
    assert loaded.to_dict()==vault.to_dict()
    assert unmask_text(masked,loaded,'sequential',exact=True)==(source,[])


def test_ordinary_tail_can_be_reviewed_without_masking_it():
    source='Указан адрес: 000000, г. Тестоград, описание условных работ.'
    value='000000, г. Тестоград'; regs=(AddressRegion(0,len(source),reliable=False),)
    masked,vault=manual(source,[('CUSTOM',value)])
    r=check_review(source,masked,vault,regs)
    assert r.state=='requires_boundary_review' and not r.open_source_ranges
    assert r.open_boundary_ranges and all('описание условных работ' in source[a:b] for a,b in r.open_boundary_ranges)
    assert 'описание условных работ' in masked
    assert check_review(source,masked,vault,regs,confirmed_review_id=r.review_id,reviewed_whole_unit=True).state=='requires_boundary_review'
    result=check_review(source,masked,vault,regs,confirmed_review_id=r.review_id,reviewed_whole_unit=True,
                        reviewed_non_address_ranges=r.open_boundary_ranges)
    assert result.state=='confirmed' and not result.remaining
    assert unmask_text(masked,vault,'sequential',exact=True)==(source,[])

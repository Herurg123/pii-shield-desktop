"""Ограниченная реконструкция PDF из проверенных текстовых строк.

Не переносим PDF-контейнер, ссылки, шрифты или ресурсы. Геометрия даёт
только кандидата структуры: порядок строк и значения проверяются по
сохранённому результату. Сложные/неоднозначные таблицы требуют fallback.
Интерфейс выделен отдельно от сохранённого Vault и движка.
"""
from dataclasses import dataclass
from html import escape
from statistics import median
import math
import re

from .engine import EngineIssue, read_document_bytes, fingerprint
from .token_restore import WARNING_MARKER

PDF_LAYOUT_WARNING = WARNING_MARKER + (
    "Воссоздана базовая структура PDF: таблицы и оформление строк. "
    "Светлые цвета текста адаптированы к светлому фону. "
    "Замена наследует стиль первого затронутого символа; "
    "точная исходная вёрстка и размеры страниц не гарантированы."
)


@dataclass(frozen=True)
class Line:
    text: str
    box: tuple
    size: float
    bold: bool
    italic: bool
    color: int
    start: int = 0
    end: int = 0
    styles: tuple = ()
    in_cell: bool = False


@dataclass(frozen=True)
class Table:
    start: int
    end: int
    cells: tuple


@dataclass(frozen=True)
class Page:
    lines: tuple
    tables: tuple


def _norm(text):
    return " ".join(text.split())


def table_geometry(page):
    """Фактические ячейки, без фиктивных столбцов find_tables.

    Разрешаем изменяемую ширину столбцов и полную горизонтальную
    объединённую строку. Вертикальные объединения и дырки не угадываем.
    """
    import fitz
    paths = page.get_drawings()
    if len(paths) > 10000:
        raise EngineIssue("PDF: слишком много векторных элементов.")
    if not paths:
        return ()
    result = []
    tol = 2
    for table in page.find_tables(paths=paths).tables:
        if not (1 <= table.row_count <= 500 and 2 <= table.col_count <= 40
                and table.row_count * table.col_count <= 5000):
            raise EngineIssue("PDF: слишком сложная таблица.")
        box = fitz.Rect(table.bbox)
        rows = [tuple(sorted((fitz.Rect(c) for c in r.cells if c is not None),
                             key=lambda r:r.x0)) for r in table.rows]
        if not rows or any(not r for r in rows):
            raise EngineIssue("PDF: пустая геометрическая строка таблицы.")
        width = max(map(len,rows))
        if width < 2 or any(len(row) not in {1,width} for row in rows):
            raise EngineIssue("PDF: неподдерживаемая форма объединённых ячеек.")
        y = box.y0
        for row in rows:
            x = box.x0
            bottom = row[0].y1
            if bottom <= y:
                raise EngineIssue("PDF: пересекающиеся строки таблицы.")
            for cell in row:
                if (not all(math.isfinite(v) for v in cell)
                        or cell.is_empty or abs(cell.x0-x)>tol
                        or abs(cell.y0-y)>tol or abs(cell.y1-bottom)>tol):
                    raise EngineIssue("PDF: неоднозначная геометрия ячеек.")
                x=cell.x1
            if abs(x-box.x1)>tol:
                raise EngineIssue("PDF: неполная геометрическая строка.")
            y=bottom
        if abs(y-box.y1)>tol:
            raise EngineIssue("PDF: неполная геометрическая таблица.")
        if any(box.intersects(old[0]) for old in result):
            raise EngineIssue("PDF: перекрывающиеся таблицы.")
        result.append((box,tuple(rows)))
    return tuple(result)


def _piece(chars, lo, hi, start):
    """Непрерывный фрагмент исходного текстового потока."""
    import fitz
    from collections import Counter
    part = chars[lo:hi]
    text = "".join(c["c"] for c,_ in part)
    if not text.strip():
        raise EngineIssue("PDF: пустой фрагмент.")
    counts=Counter(s for c,s in part if not c["c"].isspace())
    size,flags,color = counts.most_common(1)[0][0]
    box=fitz.Rect(part[0][0]["bbox"])
    for c,_ in part[1:]:
        box |= fitz.Rect(c["bbox"])
    if not all(math.isfinite(x) for x in (*box,size)) or not 1<=size<=200:
        raise EngineIssue("PDF: непроверенная геометрия строки.")
    styles=[]
    for i,(_,style) in enumerate(part):
        if styles and styles[-1][2]==style:
            styles[-1]=(styles[-1][0],i+1,style)
        else:
            styles.append((i,i+1,style))
    return Line(text,tuple(box),size,bool(flags&16),bool(flags&2),color,
                start+lo,start+hi,tuple(styles))


def _split_line(raw, offset, geometry, budget):
    import fitz
    if (raw.get("wmode") != 0 or abs(raw["dir"][0]-1)>.001 or abs(raw["dir"][1])>.001):
        raise EngineIssue("PDF: вертикальные или повёрнутые строки.")
    chars=[]
    for span in raw["spans"]:
        style=(float(span["size"]),int(span["flags"]),int(span["color"])&0xFFFFFF)
        chars.extend((ch,style) for ch in span["chars"])
    if any(len(ch["c"])!=1 for ch,_ in chars):
        raise EngineIssue("PDF: неоднозначная граница символа.")
    raw_text="".join(ch["c"] for ch,_ in chars)
    rect=fitz.Rect(raw["bbox"])
    candidates=[]
    relevant=[]
    for ti,(box,rows) in enumerate(geometry):
        if not rect.intersects(box):
            continue
        relevant.append(box)
        for ri,row in enumerate(rows):
            for ci,cell in enumerate(row):
                if rect.intersects(cell):
                    candidates.append(((ti,ri,ci),cell))
    budget[0] += len(chars)*max(1,len(candidates))
    if budget[0]>8_000_000:
        raise EngineIssue("PDF: превышен предел проверки геометрии.")
    parts=[]
    previous=None
    begin=last=None
    for k,(ch,_) in enumerate(chars):
        if ch["c"].isspace():
            continue
        r=fitz.Rect(ch["bbox"])
        center=(r.tl+r.br)/2
        hits=[(owner,cell) for owner,cell in candidates if center in cell]
        if len(hits)>1:
            raise EngineIssue("PDF: неоднозначная принадлежность символа ячейке.")
        owner=hits[0][0] if hits else None
        if hits and not (hits[0][1]+(-2,-2,2,2)).contains(r):
            raise EngineIssue("PDF: символ пересекает границу ячейки.")
        if not hits and any(center in box for box in relevant):
            raise EngineIssue("PDF: символ в непроверенной части таблицы.")
        if begin is None:
            begin=k
        elif owner!=previous:
            if owner is None or previous is None or owner[:2]!=previous[:2] or owner<=previous:
                raise EngineIssue("PDF: неподтверждённый переход между ячейками.")
            if k<=last+1:
                raise EngineIssue("PDF: нет разделителя соседних ячеек в текстовом слое.")
            parts.append((_piece(chars,begin,last+1,offset),previous))
            begin=k
        previous=owner
        last=k
    if begin is not None:
        parts.append((_piece(chars,begin,last+1,offset),previous))
    return raw_text,parts


def _tables(geometry, owners):
    result=[]
    for ti,(_,rows) in enumerate(geometry):
        grid=[[[] for _ in row] for row in rows]
        seen=[]
        order=[]
        for k,owner in enumerate(owners):
            if owner is None or owner[0]!=ti:
                continue
            _,i,j=owner
            grid[i][j].append(k)
            seen.append(k)
            order.append((i,j))
        if (not seen or order!=sorted(order)
                or seen!=list(range(seen[0],seen[-1]+1))):
            raise EngineIssue("PDF: порядок чтения таблицы не подтверждён.")
        result.append(Table(seen[0],seen[-1]+1,
                            tuple(tuple(tuple(c) for c in row) for row in grid)))
    return tuple(sorted(result,key=lambda t:t.start))


def extract_layout(data, units):
    """Сверка с точным текстовым порядком и координатами символов."""
    import fitz
    from .pdf_text import read_pdf_units
    if read_pdf_units(data,max_chars=400_000)!=units:
        raise EngineIssue("PDF: текстовый слой не совпал с сохранённым снимком.")
    pages=[]
    budget=[0]
    global_offset=0
    with fitz.open(stream=data,filetype="pdf") as doc:
        for page,unit in zip(doc,units):
            if page.rotation:
                raise EngineIssue("PDF: повёрнутая страница.")
            geometry=table_geometry(page)
            entries=[]
            offset=global_offset
            for line in unit.split("\n"):
                if line.strip():
                    entries.append((offset,line))
                offset+=len(line)+1
            lines,owners=[],[]
            index=0
            for block in page.get_text("rawdict",flags=fitz.TEXTFLAGS_RAWDICT & ~fitz.TEXT_PRESERVE_IMAGES)["blocks"]:
                if block["type"]!=0:
                    raise EngineIssue("PDF: неподдерживаемый блок.")
                for raw in block["lines"]:
                    raw_text="".join(c["c"] for s in raw["spans"] for c in s["chars"])
                    if not raw_text.strip():
                        continue
                    if index>=len(entries) or raw_text!=entries[index][1]:
                        raise EngineIssue("PDF: строки не совпали с сохранённым текстовым порядком.")
                    _,parts=_split_line(raw,entries[index][0],geometry,budget)
                    index+=1
                    for line,owner in parts:
                        lines.append(line)
                        owners.append(owner)
            if index!=len(entries) or len(lines)>5000:
                raise EngineIssue("PDF: несовпадение числа фрагментов.")
            pages.append(Page(tuple(lines),_tables(geometry,owners)))
            global_offset+=len(unit)+1
    return tuple(pages)


def group_cell_lines(pages,original):
    """Объединить только непрерывные фрагменты ОДНОЙ проверенной ячейки."""
    import fitz
    from dataclasses import replace
    grouped=[]
    for page in pages:
        starts={}
        consumed=set()
        for table in page.tables:
            for row in table.cells:
                for cell in row:
                    if not cell:
                        continue
                    if list(cell)!=list(range(cell[0],cell[-1]+1)) or consumed.intersection(cell):
                        raise EngineIssue("PDF: неоднозначная группа строк ячейки.")
                    starts[cell[0]]=cell
                    consumed.update(cell)
        lines=[]
        mapping={}
        for i,line in enumerate(page.lines):
            if i not in consumed:
                mapping[i]=len(lines)
                lines.append(line)
                continue
            if i not in starts:
                continue
            cell=starts[i]
            first,last=page.lines[cell[0]],page.lines[cell[-1]]
            styles=[]
            end=first.start
            box=fitz.Rect(first.box)
            for k in cell:
                part=page.lines[k]
                gap=original[end:part.start]
                if end>part.start or (gap and not gap.isspace()):
                    raise EngineIssue("PDF: неподтверждённый разрыв внутри ячейки.")
                if gap:
                    styles.append((end-first.start,part.start-first.start,styles[-1][2]))
                for a,b,style in part.styles:
                    styles.append((part.start-first.start+a,part.start-first.start+b,style))
                end=part.end
                box |= fitz.Rect(part.box)
                mapping[k]=len(lines)
            lines.append(replace(first,text=original[first.start:last.end],box=tuple(box),
                                 end=last.end,styles=tuple(styles),in_cell=True))
        tables=[]
        for table in page.tables:
            cells=tuple(tuple(tuple(dict.fromkeys(mapping[k] for k in cell)) for cell in row)
                        for row in table.cells)
            tables.append(Table(mapping[table.start],mapping[table.end-1]+1,cells))
        grouped.append(Page(tuple(lines),tuple(tables)))
    return tuple(grouped)


def _pieces(original, pages):
    """Разделить точный текст на геометрические фрагменты и пробельные gaps."""
    parts=[]
    indices=[]
    pos=0
    for page in pages:
        for line in page.lines:
            if not (pos<=line.start<line.end<=len(original)) or original[line.start:line.end]!=line.text:
                raise EngineIssue("PDF: неверные границы геометрического фрагмента.")
            gap=original[pos:line.start]
            if gap and not gap.isspace():
                raise EngineIssue("PDF: потерян текст между фрагментами.")
            if gap:
                parts.append(gap)
            indices.append(len(parts))
            parts.append(line.text)
            pos=line.end
    gap=original[pos:]
    if gap and not gap.isspace():
        raise EngineIssue("PDF: потерян конец текста.")
    if gap:
        parts.append(gap)
    return parts,indices


def validate_pdf_selection(record,effective,spans,*,require_cell=False):
    """Проверка НОВОЙ правки до резервирования; старый Vault не меняется.

    Используем тот же точный план, что и при записи DOCX/PDF.
    Для простых однострочных замен на неподдерживаемой геометрии
    сохраняем текстовый режим; многострочные без подтверждения запрещены.
    """
    from .exact_edits import unmasked_source_spans
    from pii_shield import Vault
    old=record["text"]
    requested=unmasked_source_spans(
        old,effective["masked"],Vault.from_dict(effective["vault"]),spans)
    multiline=any(any(ch in old[a:b] for ch in "\r\n\u2028\u2029") for a,b in requested)
    # Отсутствующий/изменённый файл не считаем просто неподдержанной геометрией.
    data=read_document_bytes(record["path"])
    if fingerprint(data)!=record["sha256"]:
        raise EngineIssue("PDF изменился после проверки.")
    try:
        pages=group_cell_lines(extract_layout(data,record["units"]),old)
    except (EngineIssue,RuntimeError,ValueError,TypeError):
        if multiline or require_cell:
            raise EngineIssue("Не подтверждена граница ячейки PDF. "
                              "Выделите только нужный однострочный фрагмент.")
        return
    lines=[line for page in pages for line in page.lines]
    for a,b in requested:
        line=next((line for line in lines if line.start<=a<b<=line.end),None)
        if line is None or ((require_cell or multiline) and not line.in_cell):
            raise EngineIssue("Выделение пересекает границу ячейки или строки PDF. "
                              "Выделите только значение в одной ячейке. "
                              "Прежние соответствия не изменены.")


def _masked_pieces(parts,masked,vault):
    """Один точный план правок для PDF и DOCX; границы не угадываем."""
    from .exact_edits import mask_edits
    from .formatted_export import _check_exact_roundtrip
    plan=mask_edits(["".join(parts)],[masked],vault)[0]
    new=[]
    offset=index=0
    for part in parts:
        end=offset+len(part)
        cursor=0
        chunks=[]
        while index<len(plan) and plan[index][0]<end:
            a,b,value=plan[index]
            if a<offset or b>end:
                raise EngineIssue("PDF: псевдоним пересекает границу геометрического фрагмента.")
            chunks.extend((part[cursor:a-offset],value))
            cursor=b-offset
            index+=1
        chunks.append(part[cursor:])
        new.append("".join(chunks))
        offset=end
    if index!=len(plan) or "".join(new)!=masked:
        raise EngineIssue("PDF: не подтверждены границы маски.")
    _check_exact_roundtrip(parts,new,vault)
    return new


def readable_color(color):
    """Без фона исходника белый/бледный текст обязан остаться видимым.

    Сохраняем оттенок, затемняем только светлые цвета. Порог с запасом
    для светлой заливки заголовка; это не полный аудит доступности.
    """
    rgb = [(color >> shift) & 255 for shift in (16,8,0)]
    def linear(channel):
        v = channel / 255
        return v / 12.92 if v <= .04045 else ((v + .055) / 1.055) ** 2.4
    while sum(k * linear(v) for k,v in zip((.2126,.7152,.0722),rgb)) > .13:
        rgb = [int(v * .8) for v in rgb]
    return (rgb[0] << 16) | (rgb[1] << 8) | rgb[2]


def _project_styles(line,new,edits):
    """Точное отображение проверенных правок на исходные стили.

    Неизменившиеся символы сохраняют свои стили. Целый заменитель получает
    стиль первого символа заменяемого фрагмента, даже на стыке runs.
    Выходной текст берём ТОЛЬКО из уже проверенного new.
    """
    styles=line.styles or ((0,len(line.text),(line.size,
            (16 if line.bold else 0)|(2 if line.italic else 0),line.color)),)
    result=[]
    cursor=0

    def append(text,style):
        if not text:
            return
        if result and result[-1][1]==style:
            result[-1]=(result[-1][0]+text,style)
        else:
            result.append((text,style))

    def unchanged(a,b,dest):
        nonlocal cursor
        if line.text[a:b]!=new[dest:dest+b-a]:
            raise EngineIssue("PDF: неизменённый фрагмент не совпал.")
        while cursor<len(styles) and styles[cursor][1]<=a:
            cursor+=1
        for i in range(cursor,len(styles)):
            lo,hi,style=styles[i]
            if lo>=b:
                break
            left,right=max(lo,a),min(hi,b)
            if left<right:
                append(new[dest+left-a:dest+right-a],style)
            if hi>=b:
                cursor=i
                break

    old_pos=new_pos=0
    for a,b,c,d in edits:
        if not (old_pos<=a<b<=len(line.text) and new_pos<=c<d<=len(new)
                and a-old_pos==c-new_pos):
            raise EngineIssue("PDF: неверные границы стилевой правки.")
        unchanged(old_pos,a,new_pos)
        while cursor<len(styles) and styles[cursor][1]<=a:
            cursor+=1
        if cursor>=len(styles) or not styles[cursor][0]<=a<styles[cursor][1]:
            raise EngineIssue("PDF: не определён стиль замены.")
        append(new[c:d],styles[cursor][2])
        old_pos,new_pos=b,d
    if len(line.text)-old_pos!=len(new)-new_pos:
        raise EngineIssue("PDF: изменился конец стилевого фрагмента.")
    unchanged(old_pos,len(line.text),new_pos)
    if "".join(text for text,_ in result)!=new:
        raise EngineIssue("PDF: оформление изменило текст.")
    return tuple(result)


def styled_replacements(pages, replacements, vault, *, restored):
    from pii_shield.tags import STRICT_TAG_RE,TAG_RE,tag_key
    from .exact_edits import mask_edits
    result=[]
    old_lines=[line for page in pages for line in page.lines]
    if len(old_lines)!=len(replacements):
        raise EngineIssue("PDF: несовпадение числа стилевых фрагментов.")
    plans=None if restored else mask_edits([line.text for line in old_lines],replacements,vault)
    for i,(line,new) in enumerate(zip(old_lines,replacements)):
        edits=[]
        shift=0
        if restored:
            for m in STRICT_TAG_RE.finditer(line.text):
                parsed=TAG_RE.fullmatch(m.group())
                key=tag_key(parsed.group("label"),parsed.group("n"))
                if key not in vault.entities or m.group()!=vault.rendered(key):
                    raise EngineIssue("PDF: неподтверждённый тег стилевой правки.")
                ent=vault.entities[key]
                value=ent.nominative or ent.canonical
                a,b=m.span()
                c=a+shift
                d=c+len(value)
                if new[c:d]!=value:
                    raise EngineIssue("PDF: неверное значение стилевой правки.")
                edits.append((a,b,c,d))
                shift+=len(value)-(b-a)
        else:
            for a,b,value in plans[i]:
                c=a+shift
                d=c+len(value)
                edits.append((a,b,c,d))
                shift+=len(value)-(b-a)
        result.append(_project_styles(line,new,edits))
    return tuple(result)


_LIST_LITERAL = re.compile(r"^(?:[•▪◦‣]|[-–—]|[0-9]{1,3}[.)])\s+")


def render_layout(pages, replacements, *, styled=None):
    """Новый HTML, только проверенные заменённые строки и числовые стили."""
    values = iter(replacements)
    styles_iter=iter(styled) if styled is not None else None
    html = ["<html><body>"]
    structured = False
    for page in pages:
        lines = page.lines
        new = [next(values) for _ in lines]
        runs=[next(styles_iter) for _ in lines] if styles_iter is not None else None
        base = median(l.size for l in lines)
        tables = {t.start: t for t in page.tables}

        def inline(i):
            l=lines[i]
            pieces=runs[i] if runs is not None else ((new[i],(l.size,
                     (16 if l.bold else 0)|(2 if l.italic else 0),l.color)),)
            out=[]
            for value,(size,flags,color) in pieces:
                text=escape(value).replace("\r\n","\n").replace("\r","\n").replace("\n","<br>")
                if flags&16:
                    text="<strong>"+text+"</strong>"
                if flags&2:
                    text="<em>"+text+"</em>"
                out.append(('<span style="font-size:%.2fpt;color:#%06x">' %
                            (min(72,max(6,size)),readable_color(color)))+text+"</span>")
            return "".join(out)

        i = 0
        while i < len(lines):
            if i in tables:
                table = tables[i]
                structured = True
                html.append('<table border="1" cellspacing="0" cellpadding="4">')
                width=max(map(len,table.cells))
                for row_no, row in enumerate(table.cells):
                    html.append("<tr>")
                    header = row_no == 0 and all(cell and all(lines[k].bold for k in cell) for cell in row)
                    tag = "th" if header else "td"
                    for cell in row:
                        span=' colspan="%d"' % width if len(row)==1 else ""
                        html.append("<"+tag+span+">" + "<br>".join(inline(k) for k in cell) + "</"+tag+">")
                    html.append("</tr>")
                html.append("</table>")
                i = table.end
                continue
            line = lines[i]
            tag = "h1" if line.size >= 1.65 * base else (
                "h2" if line.size >= 1.25 * base and line.bold else "p")
            literal_list=(tag=="p" and bool(_LIST_LITERAL.match(new[i])))
            structured |= tag!="p" or line.bold or line.italic or literal_list or len(line.styles)>1
            # Маркер уже есть в текстовом слое: автоматическая нумерация
            # создала бы дубликат или изменила текст. Висячий отступ.
            attrs=' style="margin-left:14pt;text-indent:-10pt"' if literal_list else ""
            html.append("<"+tag+attrs+">"+inline(i)+"</"+tag+">")
            i += 1
    if next(values,None) is not None or (styles_iter is not None and next(styles_iter,None) is not None):
        raise EngineIssue("PDF: лишняя строка результата.")
    html.append("</body></html>")
    if not structured:
        raise EngineIssue("PDF: подтверждаемая структура не обнаружена.")
    return "".join(html)


def checked_pdf_html(project, engine, *, restored):
    from pii_shield import Vault
    from .formatted_restore import _restored_units
    from .manual_review import effective_analysis
    from .restoration_draft import checked_restored_text
    from .rich_clipboard import _LocalDocument
    if restored:
        checked_restored_text(project, engine)
        record = project["answer"]
        expected = project["restoration"]["restored"]
    else:
        from .delivery import prepare_masked
        expected = prepare_masked(project, engine).text
        record = project["source"]
    if record.get("format") != ".pdf":
        raise EngineIssue("Ожидается PDF.")
    data = read_document_bytes(record["path"])
    if fingerprint(data) != record["sha256"]:
        raise EngineIssue("PDF изменился после проверки.")
    original = record["text"]
    pages=group_cell_lines(extract_layout(data,record["units"]),original)
    parts,indices = _pieces(original,pages)
    index_set=set(indices)
    analysis, _ = effective_analysis(project)
    vault = Vault.from_dict(analysis["vault"])
    if restored:
        if not project["restoration"].get("substitutions_ok"):
            raise EngineIssue("PDF: неполная подстановка требует текстового режима.")
        new, counts = _restored_units(parts, vault)
        if dict(counts) != project["restoration"]["token_counts"]:
            raise EngineIssue("PDF: число подстановок по строкам не совпало.")
    else:
        new = _masked_pieces(parts,expected,vault)
    if ("".join(new)!=expected or len(parts)!=len(new)
            or any(a!=b for i,(a,b) in enumerate(zip(parts,new)) if i not in index_set)):
        raise EngineIssue("PDF: замена изменила границу геометрического фрагмента.")
    lines=[new[i] for i in indices]
    model_lines=[line for page in pages for line in page.lines]
    if any(not s.strip() or (not line.in_cell and ("\n" in s or "\r" in s))
           for line,s in zip(model_lines,lines)):
        raise EngineIssue("PDF: замена изменила границу строки.")
    if sum(len(p.lines) for p in pages) != len(lines):
        raise EngineIssue("PDF: несовпадение числа строк.")
    styled=styled_replacements(pages,lines,vault,restored=restored)
    html=render_layout(pages,lines,styled=styled)
    view = _LocalDocument()
    view.setHtml(html)
    if _norm(view.toPlainText()) != _norm(expected):
        raise EngineIssue("PDF: при реконструкции изменился видимый текст.")
    if fingerprint(read_document_bytes(record["path"])) != record["sha256"]:
        raise EngineIssue("PDF изменился во время реконструкции.")
    return html

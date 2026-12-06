"""Новый PDF из очищенного HTML: физическая сетка, без копии контейнера.

Рендерим только подтверждённые прямоугольные ячейки или полную
горизонтальную объединённую строку. Никаких внешних ресурсов.
"""
from html import escape
from math import ceil
from bs4 import BeautifulSoup,Tag,NavigableString
from .engine import EngineIssue
from pii_shield.tags import STRICT_TAG_RE


def render_grid(safe,css,visible,max_pages):
    import fitz
    from .pdf_formatted import _token_clusters
    soup=BeautifulSoup(safe,"html.parser")
    body=soup.body or soup
    css=css+"\nbody {margin:0;padding:0;} p {margin:0;} td,th {padding:0;}"
    width,height,margin=595,842,36
    usable=width-2*margin
    bottom=height-margin
    padding=5
    segments=[]
    font=fitz.Font(fontname="cour")
    def norm(text):
        return " ".join(text.split())

    def contiguous_only(html,w):
        # Для ячейки только из двух или более смежных тегов HTML Story
        # может неверно оценить ширину nowrap (в том числе Windows 1.28.2).
        # Печатаем один точный ASCII-фрагмент базовым Courier, без переноса.
        node=BeautifulSoup(html,"html.parser")
        text=visible(node).strip()
        if (_token_clusters(text) != [(0,len(text))]
                or sum(1 for _ in STRICT_TAG_RE.finditer(text)) < 2):
            return None
        if not text.isascii():
            raise EngineIssue("PDF: неподдерживаемый символ в группе токенов.")
        size=min(10.0, (w-4)/max(1.0,font.text_length(text,fontsize=1)))
        if size<6:
            raise EngineIssue("PDF: группа токенов не помещается в ячейке.")
        return text, size

    def prepared(html,w):
        if contiguous_only(html,w) is not None:
            return html
        node=BeautifulSoup(html,"html.parser")
        for span in node.select("span.pii-token"):
            token=span.get_text()
            if _token_clusters(token) != [(0,len(token))]:
                raise EngineIssue("PDF: неподтверждённый токен сетки.")
            need=font.text_length(token,fontsize=10)
            size=min(10,10*(w-4)/max(1,need))
            if size<6:
                raise EngineIssue("PDF: длинный токен не помещается в ячейке.")
            span["style"]="font-size:%.2fpt" % (int(size*100)/100)
        return str(node)

    def measure(html,w):
        if not html.strip():
            return 3
        direct=contiguous_only(html,w)
        if direct is not None:
            return ceil(direct[1]*1.6)+4
        story=fitz.Story(html=html,user_css=css)
        more,filled=story.place(fitz.Rect(0,0,w,bottom-margin))
        if more:
            raise EngineIssue("PDF: блок больше доступной высоты страницы.")
        return max(3,ceil(filled[3]-filled[1])+3)

    with fitz.open() as doc:
        page=None
        y=bottom
        def newpage():
            nonlocal page,y
            if len(doc)>=max_pages:
                raise EngineIssue("PDF: слишком много страниц сетки.")
            page=doc.new_page(width=width,height=height)
            y=margin
        def put(html,x,top,w,h):
            if not html.strip():
                return
            direct=contiguous_only(html,w)
            if direct is not None:
                text,size=direct
                if h<ceil(size*1.6)+4 or font.text_length(text,fontsize=size)>w-4+0.001:
                    raise EngineIssue("PDF: измеренная группа токенов вышла за ячейку.")
                count=page.insert_text((x+1,top+size+2),text,fontname="cour",fontsize=size)
                if count!=1:
                    raise EngineIssue("PDF: группа токенов не записана.")
                return
            spare,scale=page.insert_htmlbox((x,top,x+w,top+h),html,css=css,scale_low=1)
            if spare<0 or scale!=1:
                raise EngineIssue("PDF: текст не помещается в проверенной сетке.")
        for node in body.children:
            if isinstance(node,NavigableString) and not str(node).strip():
                continue
            if isinstance(node,Tag) and node.name=="table":
                rows=[r.find_all(["td","th"],recursive=False) for r in node.find_all("tr")]
                if not rows or any(not row for row in rows) or node.find("table"):
                    raise EngineIssue("PDF: вложенная или пустая таблица сетки.")
                nc=max(map(len,rows))
                if not 2<=nc<=40 or len(rows)*nc>5000:
                    raise EngineIssue("PDF: неподдерживаемый размер сетки.")
                for row in rows:
                    spans=[str(cell.get("colspan","1")) for cell in row]
                    if (len(row)==nc and spans==["1"]*nc) or (len(row)==1 and spans==[str(nc)]):
                        continue
                    raise EngineIssue("PDF: неподтверждённое объединение в сетке.")
                mins=[36.0]*nc
                for row in rows:
                    if len(row)==1:
                        continue
                    for j,cell in enumerate(row):
                        value = visible(cell)
                        for a,b in _token_clusters(value):
                            mins[j]=max(mins[j],font.text_length(value[a:b],fontsize=6)+2*padding+6)
                # Длинная группа тегов не должна вытеснять обычные слова
                # соседней ячейки. Story.place может сообщить успех даже
                # для слишком узкой строки, а insert_htmlbox затем откажет.
                # Для таких таблиц резервируем ширину неделимых слов.
                if any(sum(1 for _ in STRICT_TAG_RE.finditer(value[a:b])) >= 2
                       for row in rows for cell in row
                       for value in (visible(cell),)
                       for a,b in _token_clusters(value)):
                    import re
                    sans=fitz.Font(fontname="helv")
                    fallback=fitz.Font(fontname="cjk")
                    for row in rows:
                        if len(row)==1:
                            continue
                        for j,cell in enumerate(row):
                            ordinary=STRICT_TAG_RE.sub(" ",visible(cell))
                            for word in re.findall(r"\S+",ordinary):
                                need=max(sans.text_length(word,fontsize=10),
                                         fallback.text_length(word,fontsize=10))
                                mins[j]=max(mins[j],need+2*padding+10)
                if sum(mins)>usable:
                    raise EngineIssue("PDF: столбцы сетки слишком узки для текста и токенов.")
                weights=[.25,.75] if nc==2 else [1/nc]*nc
                widths=[m+(usable-sum(mins))*w for m,w in zip(mins,weights)]
                widths[-1]=usable-sum(widths[:-1])
                plans=[]
                for row in rows:
                    ws=[usable] if len(row)==1 else widths
                    htmls=[prepared(cell.decode_contents(),w-2*padding) for cell,w in zip(row,ws)]
                    h=max(measure(html,w-2*padding) for html,w in zip(htmls,ws))+2*padding
                    if h>bottom-margin:
                        raise EngineIssue("PDF: строка таблицы не помещается на странице.")
                    plans.append((row,ws,htmls,h,[norm(visible(cell)) for cell in row]))
                # Объединённая строка должна остаться в сегменте с реальной
                # многоколоночной строкой; не создаём фиктивных столбцов.
                bundles=[]
                pending=[]
                for plan in plans:
                    pending.append(plan)
                    if len(plan[0])>1:
                        bundles.append(pending)
                        pending=[]
                if pending:
                    if not bundles:
                        raise EngineIssue("PDF: отсутствует многоколоночная строка.")
                    bundles[-1].extend(pending)
                group=[]
                segment=[]
                for bundle in bundles:
                    need=sum(plan[3] for plan in bundle)
                    if need>bottom-margin:
                        raise EngineIssue("PDF: объединённые строки не помещаются на странице.")
                    if page is None or y+need>bottom:
                        if segment:
                            group.append(segment)
                            segment=[]
                        newpage()
                    for row,ws,htmls,h,values in bundle:
                        x=margin
                        for cell,w,html in zip(row,ws,htmls):
                            page.draw_rect((x,y,x+w,y+h),color=(.55,.55,.55),width=.6,
                                           fill=(.91,.93,.95) if cell.name=="th" else None)
                            put(html,x+padding,y+padding,w-2*padding,h-2*padding)
                            x+=w
                        segment.append(values)
                        y+=h
                if segment:
                    group.append(segment)
                segments.append(group)
                y+=14
                continue
            html=prepared(str(node) if isinstance(node,Tag) else escape(str(node)),usable)
            h=measure(html,usable)
            if page is None or y+h>bottom:
                newpage()
            put(html,margin,y,usable,h)
            y+=h+5
        if not len(doc):
            raise EngineIssue("PDF: пустая сетка.")
        doc.set_metadata({})
        for page in doc:
            if page.get_links() or page.get_image_info() or page.first_annot or page.first_widget:
                raise EngineIssue("PDF: непредвиденный ресурс в сетке.")
        if doc.embfile_count():
            raise EngineIssue("PDF: непредвиденное вложение в сетке.")
        data=doc.tobytes(garbage=4,deflate=True)
    if len(data)>12*1024*1024:
        raise EngineIssue("PDF: результат сетки превышает лимит.")
    return data,segments

"""Локальная запись TrueType PDF с однозначным Unicode для каждого CID.

Один глиф шрифта может соответствовать нескольким Unicode-символам.
Не используем GID в качестве Unicode-идентификатора. Свежий PDF содержит
только видимый текст, без невидимого слоя и исходного контейнера.
"""
import re
import struct


def _stream(doc, data):
    xref = doc.get_new_xref()
    doc.update_object(xref, "<<>>")
    doc.update_stream(xref, data)
    return xref


def _explicit_font(doc, font, chars, font_xref):
    _, refs = doc.xref_get_key(font_xref, "DescendantFonts")
    match = re.fullmatch(r"\[\s*(\d+)\s+0\s+R\s*\]", refs)
    if not match or doc.xref_get_key(int(match[1]), "Subtype")[1] != "/CIDFontType2":
        raise ValueError("Не поддерживаемый TrueType CID-шрифт.")
    descendant = int(match[1])
    if len(chars) >= 65535:
        raise ValueError("Слишком много уникальных символов.")
    codes = {c: i + 1 for i,c in enumerate(sorted(chars))}
    glyphs = [0] + [font.has_glyph(ord(c)) for c in codes]
    if any(not 0 < g <= 65535 for g in glyphs[1:]):
        raise ValueError("Шрифт не содержит нужного глифа.")
    mapping = _stream(doc, struct.pack(">" + "H" * len(glyphs), *glyphs))
    doc.xref_set_key(descendant, "CIDToGIDMap", f"{mapping} 0 R")
    widths = [round(font.glyph_advance(ord(c)) * 1000) for c in codes]
    doc.xref_set_key(descendant, "W", "[1 [" + " ".join(map(str, widths)) + "]]")
    doc.xref_set_key(descendant, "DW", "1000")
    cmap = ["/CIDInit /ProcSet findresource begin", "12 dict begin", "begincmap",
            "/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def",
            "/CMapName /PIIUnicode def", "/CMapType 2 def", "1 begincodespacerange",
            "<0000> <FFFF>", "endcodespacerange"]
    entries = list(codes.items())
    for i in range(0, len(entries), 100):
        chunk = entries[i:i+100]
        cmap += [f"{len(chunk)} beginbfchar"]
        cmap += [f"<{n:04X}> <{c.encode('utf-16-be').hex().upper()}>" for c,n in chunk]
        cmap += ["endbfchar"]
    cmap += ["endcmap", "CMapName currentdict /CMap defineresource pop", "end", "end"]
    cmap_ref = _stream(doc, "\n".join(cmap).encode("ascii"))
    doc.xref_set_key(font_xref, "ToUnicode", f"{cmap_ref} 0 R")
    doc.xref_set_key(font_xref, "Encoding", "/Identity-H")
    return codes


def explicit_pdf(pages, font, width, height, margin):
    import fitz
    chars = {c for rows in pages for line, _, _ in rows for c in line}
    with fitz.open() as doc:
        codes = None
        configured = set()
        for rows in pages:
            page = doc.new_page(width=width, height=height)
            fx = page.insert_font(fontname="PIIUnicode", fontbuffer=font.buffer)
            if fx not in configured:
                codes = _explicit_font(doc, font, chars, fx)
                configured.add(fx)
            content = []
            for line, size, y in rows:
                encoded = "".join(f"{codes[c]:04X}" for c in line)
                content.append(f"BT /PIIUnicode {size:.6f} Tf 1 0 0 1 {margin:.6f} {height-y:.6f} Tm <{encoded}> Tj ET")
            page.set_contents(_stream(doc, "\n".join(content).encode("ascii")))
        doc.set_metadata({})
        return doc.tobytes(garbage=4, deflate=True)

# -*- coding: utf-8 -*-
"""Ядро: маскирование текста, проверка на утечку, обратная подстановка."""
from __future__ import annotations

import ast
import re
from collections import defaultdict
from dataclasses import dataclass, field, replace
from typing import Iterable

from . import detectors as det
from . import names_ru as nru
from .tags import DEFAULT_STYLE, STRICT_TAG_RE, TAG_RE, tag_key
from .vault import Vault

#: Метки, маскируемые по умолчанию.
DEFAULT_LABELS = {
    "PERSON", "ORG", "EMAIL", "PHONE", "ADDRESS", "BIRTHDATE", "PASSPORT",
    "SNILS", "INN", "IIN", "BIN", "OGRN", "KPP", "BIK", "ACCOUNT", "CARD", "IBAN", "DOCDATE",
    "POLICY", "LICENSE", "PLATE", "IP", "HANDLE", "DOCNUM", "CUSTOM",
}
#: Метки, которые включаются флагами.
OPTIONAL_LABELS = {"DATE", "URL", "GEO"}


@dataclass
class MaskConfig:
    style: str = DEFAULT_STYLE
    labels: set[str] = field(default_factory=lambda: set(DEFAULT_LABELS))
    aggressive_names: bool = False
    custom_terms: list[str] = field(default_factory=list)
    allowlist: list[str] = field(default_factory=list)
    #: индекс латинских фамилий: слово -> ключ персоны (None = неоднозначно).
    latin_index: dict = field(default_factory=dict)
    #: общий для всех фрагментов индекс «основа слова -> ключ персоны».
    #: Позволяет склеить «Кузнецов» в одной ячейке с «Кузнецов И.П.» в другой.
    person_index: dict = field(default_factory=dict)
    #: complete keys and explicit-name cells, document-local only
    person_keys: set = field(default_factory=set)
    person_cells: dict = field(default_factory=dict)

    def enable(self, *labels: str) -> "MaskConfig":
        self.labels |= {l.upper() for l in labels}
        return self

    def disable(self, *labels: str) -> "MaskConfig":
        self.labels -= {l.upper() for l in labels}
        return self


# --------------------------------------------------------------- поиск спанов


def _person_spans(text: str, cfg: MaskConfig, conflicts=()) -> list[det.Span]:
    """Спаны ФИО: полные упоминания + одиночные словоформы известных людей."""
    mentions = [m for m in _mentions(text, cfg) if not any(
        a < m.end and m.start < b for a,b in conflicts)]
    keys = _cluster_persons(mentions, cfg.person_keys)
    spans: list[det.Span] = []
    covered: list[tuple[int, int]] = list(conflicts)
    for m in mentions:
        k = keys[id(m)]
        spans.append(det.Span(m.start, m.end, "PERSON", m.surface,
                              int(76 * m.confidence) + 10, note=repr(k),
                              hint=m.nominative))
        covered.append((m.start, m.end))

    # карта «основа слова -> ключ персоны» для второго прохода
    stem_map: dict[str, tuple[str, str, str]] = {}
    ambiguous: set[str] = set()
    for m in mentions:
        k = keys[id(m)]
        for word in (m.surname, m.first):
            if not word:
                continue
            st = nru.stem(word)
            if stem_map.get(st, k) != k:
                ambiguous.add(st)
            stem_map[st] = k
    # общий индекс документа (собран первым проходом по всем фрагментам)
    for st, k in cfg.person_index.items():
        if k is None:
            ambiguous.add(st)
            stem_map.setdefault(st, (st, "", ""))
        elif stem_map.get(st, k) != k:
            ambiguous.add(st)
        else:
            stem_map[st] = k
    # неоднозначную фамилию всё равно скрываем — просто под собственным тегом,
    # привязанным к основе слова, а не к конкретному человеку.
    for st in ambiguous:
        stem_map[st] = (st, "", "")

    covered.sort()
    for start_i, end_i, k in nru.find_repeat_mentions(text, stem_map, covered):
        spans.append(det.Span(start_i, end_i, "PERSON", text[start_i:end_i], 74,
                              note=repr(k), hint=nru.to_nominative(surname=text[start_i:end_i])))
    return spans


def _cell_key(value: str) -> tuple[str, ...]:
    return tuple(nru.norm(word) for word in value.split())


def _mentions(text: str, cfg: MaskConfig) -> list[nru.PersonMention]:
    """Supplement grammar with exact names learned from explicit name cells.

    No fuzzy matching: do not reconstruct an unknown inflection or consume
    a longer, independently recognized name. Complexity is bounded by the
    number of tokens, not the number of people in the table.
    """
    mentions = nru.find_person_mentions(text, aggressive=cfg.aggressive_names)
    if not cfg.person_cells:
        return mentions
    from dataclasses import replace
    tokens = nru.tokenize(text)
    for i, t in enumerate(tokens):
        if t.kind != "cap" or (t.start and text[t.start-1].isalnum()):
            continue
        for count in (3, 2):
            group = tokens[i:i+count]
            if len(group) != count or any(x.kind != "cap" for x in group):
                continue
            if not all(nru._adjacent(text, a, b) for a,b in zip(group,group[1:])):
                continue
            end = group[-1].end
            if end < len(text) and text[end].isalnum():
                continue
            model = cfg.person_cells.get(tuple(nru.norm(x.text) for x in group))
            if model is None or nru._after_geo_prefix(text, t):
                continue
            overlaps = [m for m in mentions if m.start < end and t.start < m.end]
            if any(m.start < t.start or m.end > end or
                   (m.start == t.start and m.end == end) for m in overlaps):
                continue
            mentions = [m for m in mentions if m not in overlaps]
            mentions.append(replace(model, start=t.start, end=end,
                                    surface=text[t.start:end]))
            break
    return sorted(mentions, key=lambda m: m.start)


def _refines(short: tuple, full: tuple) -> bool:
    """Compatible exact components or initials; never merge different full names."""
    return short[0] == full[0] and all(
        not a or a == b or (len(a) == 1 and b.startswith(a))
        for a,b in zip(short[1:], full[1:]))


def _cluster_persons(mentions: list[nru.PersonMention], shared=()) -> dict[int, tuple[str, str, str]]:
    """Resolve incomplete names only when the most detailed candidate is unique."""
    detailed: dict[str, set[tuple[str, str, str]]] = defaultdict(set)
    for k in set(shared) | {m.key for m in mentions}:
        if k and k[0] and (k[1] or k[2]):
            detailed[k[0]].add(k)
    out = {}
    for m in mentions:
        k = m.key
        if k[0]:
            cands = [c for c in detailed.get(k[0], ()) if _refines(k, c)]
            maximal = [c for c in cands if not any(c != d and _refines(c,d) for d in cands)]
            if len(maximal) == 1:
                k = maximal[0]
        out[id(m)] = k
    return out


_LATIN_WORD = re.compile(r"\b[A-Z][a-z]{2,20}\b")


def _latin_repeat_spans(text: str, base: list[det.Span], cfg: MaskConfig) -> list[det.Span]:
    """Одиночные латинские фамилии уже известных людей: «Ivanov reported…»."""
    if "PERSON" not in cfg.labels:
        return []
    index: dict[str, tuple] = {k: v for k, v in cfg.latin_index.items() if v is not None}
    for sp in base:
        if sp.label != "PERSON" or not sp.note or not sp.note.startswith("('latin'"):
            continue
        try:
            key = ast.literal_eval(sp.note)
        except (ValueError, SyntaxError):
            continue
        for w in re.findall(r"[A-Z][a-z]+", sp.value):
            if det._TAIL_RE.search(w):
                index.setdefault(w.lower(), key)
    if not index:
        return []
    covered = [(sp.start, sp.end) for sp in base]
    out: list[det.Span] = []
    for m in _LATIN_WORD.finditer(text):
        w = m.group(0)
        if w in det.LATIN_STOP or any(a <= m.start() < b for a, b in covered):
            continue
        key = index.get(w.lower())
        if key is not None:
            out.append(det.Span(m.start(), m.end(), "PERSON", w, 73, note=repr(key)))
    return out


def _validate_boundaries(text: str, boundaries: tuple[int, ...]) -> None:
    if (any(type(c) is not int or not 0 < c < len(text) for c in boundaries)
            or tuple(sorted(set(boundaries))) != tuple(boundaries)):
        raise ValueError("Некорректные структурные границы текста")


def _email_spans(text: str, boundaries: tuple[int, ...]) -> list[det.Span]:
    """Приоритет точного EMAIL в пределах видимого фрагмента.

    Если email действительно пересекает разрыв и не распознан внутри
    отдельных фрагментов, сохраняем прежний детектор как защитный fallback.
    Координаты остаются исходными; ни одного вставленного пробела.
    """
    from dataclasses import replace
    if not boundaries:
        return list(det.d_email(text))
    limits = (0, *boundaries, len(text))
    local = [replace(s, start=s.start+a, end=s.end+a)
             for a, b in zip(limits, limits[1:]) for s in det.d_email(text[a:b])]
    for s in det.d_email(text):
        if any(s.start < c < s.end for c in boundaries) and not any(
                s.start < t.end and t.start < s.end for t in local):
            local.append(s)
    return local


def _address_regions(text, regions, boundaries=()):
    if regions is None and boundaries:
        limits = (0, *boundaries, len(text))
        regions = tuple(det.AddressRegion(a,b) for a,b in zip(limits,limits[1:]))
    if regions is None:
        return None
    prev = 0
    for region in regions:
        if (not isinstance(region, det.AddressRegion) or type(region.start) is not int
                or type(region.end) is not int or region.start != prev
                or not region.start < region.end <= len(text)
                or (region.context and not det.is_address_header(region.context))
                or type(region.reliable) is not bool
                or type(region.geometry_reason) is not str
                or region.geometry_reason not in det.ADDRESS_GEOMETRY_REASONS):
            raise ValueError("Некорректные структурные регионы адреса")
        prev = region.end
    if prev != len(text):
        raise ValueError("Структурные регионы адреса не покрывают текст")
    if boundaries and not set(boundaries) <= {r.end for r in regions}:
        raise ValueError("Регион адреса пересекает подтверждённый разрыв")
    return tuple(regions)


def _address_region_text(text, region):
    prefix = region.context.strip().rstrip(':') + ': ' if region.context else ''
    return prefix + text[region.start:region.end], len(prefix)


def _region_address_spans(text, regions):
    if regions is None:
        yield from det.d_address(text)
        return
    for region in regions:
        if not region.reliable:
            continue
        value, shift = _address_region_text(text, region)
        for span in det.d_address(value):
            if span.start < shift:
                continue
            yield replace(span, start=span.start-shift+region.start,
                          end=span.end-shift+region.start)


def _merge_overlapping_ranges(ranges):
    """Deduplicate overlapping evidence without joining adjacent regions."""
    result = []
    for a,b in sorted(set(ranges)):
        if result and a < result[-1][1]:
            result[-1] = (result[-1][0],max(result[-1][1],b))
        else:
            result.append((a,b))
    return tuple(result)


def _geometry_finding(reasons, ranges, status, *, data_ranges=(), boundary_ranges=(), space="current"):
    """Diagnostic-only ranges; legacy position is not a navigation fallback."""
    ranges = tuple(sorted(set(ranges)))
    return Finding("paranoid:address-geometry", "", ranges[0][0] if ranges else 0,
                   geometry_status=status, geometry_reasons=tuple(sorted(set(reasons))),
                   diagnostic_ranges=ranges, geometry_data_ranges=_merge_overlapping_ranges(data_ranges),
                   geometry_boundary_ranges=tuple(sorted(set(boundary_ranges))),
                   coordinate_space=space, diagnostic_group="address-geometry",
                   diagnostic_action="inspect_ranges" if ranges else "inspect_unit")


def _address_geometry_warning(text, regions):
    """Locate evidence in the affected regions, never use a tag anywhere on a page.

    A geometry finding is not an editable span. Even an exact substring may
    cross cells. Source evidence stays blocking until explicit revalidation.
    """
    if regions is None:
        return None
    cuts = {r.end for r in regions[:-1]}
    reasons, ranges, data_ranges, boundary_ranges = set(), set(), set(), set()
    residual = False
    tokens = [(m.start(),m.end()) for m in STRICT_TAG_RE.finditer(text)]

    def data(a,b):
        # Diagnostic data candidates exclude existing strict tokens. They
        # are not edit authorization, even when their text is exact.
        cursor = a
        for x,y in tokens:
            if x >= b:
                break
            if y <= cursor:
                continue
            if cursor < x and any(c.isalnum() for c in text[cursor:x]):
                data_ranges.add((cursor,x))
            cursor = max(cursor,y)
        if cursor < b and any(c.isalnum() for c in text[cursor:b]):
            data_ranges.add((cursor,b))
    crossed = False
    for span in det.d_address(text):
        if any(span.start < cut < span.end for cut in cuts):
            reasons.add("cross_region_address")
            ranges.add((span.start, span.end))
            boundary_ranges.add((span.start,span.end))
            crossed = True
    # A tag-bearing physical field may be split into reliable regions. The
    # address evidence can then lose its nearby tag and disappear from the
    # per-region residual scan. Do not join cells or grant edit permission:
    # only retain evidence not already covered by a local detection/review.
    if cuts:
        local_evidence = {}
        for _,_,evidence,field_start,field_end in _tag_adjacent_address_ranges(text):
            if not any(field_start < cut < field_end for cut in cuts):
                continue
            for a,b in evidence:
                owner = next((r for r in regions if r.start <= a and b <= r.end),None)
                if owner is not None:
                    # Unreliable regions are evaluated by the existing
                    # conservative per-region path below.
                    if not owner.reliable:
                        continue
                    if owner not in local_evidence:
                        value,shift = _address_region_text(text,owner)
                        local_evidence[owner] = [
                            (owner.start+x-shift,owner.start+y-shift)
                            for x,y in [(s.start,s.end) for s in det.d_address(value)] +
                                       [(f.position,f.end) for f in _address_residuals(value) if f.end is not None]
                            if shift <= x < y]
                    if any(x <= a and b <= y for x,y in local_evidence[owner]):
                        continue
                reasons.add("cross_region_tag_address_residual")
                ranges.add((a,b))
                if owner is not None:
                    # Independent strong syntax inside a confirmed region
                    # cannot be cleared merely by classifying it non-address.
                    data(a,b)
                    residual = True
                else:
                    # The syntax itself crosses a confirmed boundary; it
                    # may be a concatenation of separate fields. Review only.
                    boundary_ranges.add((a,b))
                    crossed = True
    unreliable = [r for r in regions if not r.reliable]
    if unreliable:
        headers = {m.end():(m.start(),m.end()) for m in det._ADDRESS_FIELD_RE.finditer(text)}
        for start, _, stop, _ in det.address_fields(text):
            for r in unreliable:
                if start < r.end and r.start < stop:
                    reasons.add("unconfirmed_labelled_field")
                    if start in headers:
                        ranges.add(headers[start])
                    if r.geometry_reason:
                        reasons.add(r.geometry_reason)
                    # A flat field can include a different cell in an interleaved
                    # page. The header is an anchor, not a data range. Local
                    # evidence below supplies raw-data candidates.
    for r in regions:
        if r.reliable:
            continue
        region_reasons = set()
        raw = text[r.start:r.end]
        prefix = r.context.strip().rstrip(':') + ': ' if r.context else ''
        shift = len(prefix)
        candidates = list(det.d_address(prefix + raw))
        for span in candidates:
            if span.start >= shift:
                a,b = r.start+span.start-shift, r.start+span.end-shift
                ranges.add((a,b))
                data(a,b)
                residual = True
                region_reasons.add("unreliable_region_address")
        # Context and token evidence identify an unconfirmed field, not a
        # leak by themselves. Restrict weak prefix evidence to a physical line.
        if r.context:
            region_reasons.add("unreliable_region_context")
        for header in det._ADDRESS_FIELD_RE.finditer(raw):
            ranges.add((r.start+header.start(), r.start+header.end()))
            region_reasons.add("unreliable_region_header")
        for line in re.finditer(r"[^\r\n]+", raw):
            value = line.group()
            stripped = value.lstrip()
            offset = r.start+line.start()+len(value)-len(stripped)
            # Keep genuine inline prefixes as well as line-initial ones. A
            # word boundary prevents "условных " from matching the хутор
            # abbreviation "х "; an undotted one-letter abbreviation must
            # have an actual capitalized name, not a preposition in prose.
            markers = list(det.address_geometry_prefixes(stripped))
            if markers:
                m = markers[0]
                # A word-boundary prefix is an anchor. Use a proven address
                # component for the data range; otherwise retain the weak
                # candidate for explicit whole-page/boundary review.
                rest = stripped[m.start():]
                hard = det._FIELD_BOUNDARY.search(rest)
                part = rest[:hard.start()] if hard else rest
                a,b = offset+m.start(),offset+m.start()+len(part)
                if b>a:
                    ranges.add((a,b))
                    region_reasons.add("unreliable_region_prefix")
                    # A prefix does not validate the rest of a line. Keep
                    # the wider candidate as an ambiguous boundary range;
                    # only complete components become hard data evidence.
                    boundary_ranges.add((a,b))
                    crossed = True
                    for component in re.finditer(r"[^,]+",part):
                        raw_component = component.group()
                        clean = raw_component.strip(' .;\t\r\n')
                        if not clean:
                            continue
                        leading = len(raw_component)-len(raw_component.lstrip(' .;\t\r\n'))
                        if (re.fullmatch(r"\d{6}",clean) or (det._ADDRESS_CONT.fullmatch(clean)
                                and re.search(r"[А-Яа-яЁёA-Za-z]",clean))):
                            ca = a+component.start()+leading
                            data(ca,ca+len(clean))
                            residual = True
            elif r.context and det.address_continuation(stripped) and re.search(r"[А-Яа-яЁё]", stripped):
                a,b = offset,r.start+line.end()
                ranges.add((a,b))
                data(a,b)
                region_reasons.add("unreliable_region_continuation")
                residual = True
        for token in STRICT_TAG_RE.finditer(raw):
            if re.match(r"(?:#|\[\[|<)ADDRESS_",token.group(),re.I):
                ranges.add((r.start+token.start(),r.start+token.end()))
                region_reasons.add("unreliable_region_token")
        # Malformed/legacy token spelling is not proof of completed masking.
        strict_ranges = [(m.start(),m.end()) for m in STRICT_TAG_RE.finditer(raw)]
        for token in TAG_RE.finditer(raw):
            if token.group("label").upper() == "ADDRESS" and not any(a < token.end() and token.start() < b for a,b in strict_ranges):
                ranges.add((r.start+token.start(),r.start+token.end()))
                region_reasons.add("unreliable_region_unconfirmed_token")
        # Detect partial values and tails even in unreliable regions. They
        # are diagnostic-only because the region is not confirmed.
        for f in _address_residuals(prefix+raw):
            if f.end is not None and f.position >= shift:
                # A merely labelled unstructured value needs explicit review;
                # an actionable range / address-shaped continuation blocks it.
                part = (prefix+raw)[f.position:f.end]
                a,b = r.start+f.position-shift,r.start+f.end-shift
                if f.replaceable:
                    ranges.add((a,b))
                    data(a,b)
                    region_reasons.add("unreliable_region_residual")
                    residual = True
                elif det.address_value_evidence(part):
                    ranges.add((a,b))
                    boundary_ranges.add((a,b))
                    region_reasons.add("unreliable_region_unclassified_value")
                    crossed = True
                else:
                    region_reasons.add("unreliable_region_unclassified_value")
        if region_reasons:
            reasons.update(region_reasons)
            if r.geometry_reason:
                reasons.add(r.geometry_reason)
    if not reasons:
        return None
    status = "residual_evidence" if residual else "structure_unconfirmed"
    if crossed and not residual:
        status = "boundary_conflict"
    return _geometry_finding(reasons, ranges, status,data_ranges=data_ranges,boundary_ranges=boundary_ranges)


def _unit_finding(f, index, *, space=None):
    if f.kind == "paranoid:address-geometry":
        return replace(f,unit_index=index,coordinate_space=space or f.coordinate_space,
                       diagnostic_group=f"address-geometry:unit:{index}")
    if f.kind == "paranoid:person-boundary":
        return replace(f,unit_index=index,coordinate_space=space or f.coordinate_space or "current")
    return replace(f,unit_index=index)


def _project_address_regions(text, regions, edits):
    """Project confirmed source regions to masked text, not by string search."""
    if regions is None:
        return None
    projected = []
    for r in regions:
        # No exact projection if an independent detector crosses the boundary.
        if any(a < r.start < b or a < r.end < b for a,b,_ in edits):
            return None
        def shift(pos):
            return sum(len(tag)-(b-a) for a,b,tag in edits if b <= pos)
        a,b = r.start+shift(r.start), r.end+shift(r.end)
        if a < b:
            projected.append(replace(r,start=a,end=b))
    return tuple(projected)


def _formatted_person_conflicts(text, regions, context=""):
    """New name variants cannot authorize replacement across physical cuts.

    Return original coordinates, including only strong formatted candidates;
    unknown geometry remains review-only, never an editable range.
    """
    if regions is None:
        return []
    prefix = "ФИО: " if nru.is_person_header(context) else ""
    shift = len(prefix)
    conflicts = []
    if not nru._formatted_person_mentions(prefix + text):
        return conflicts
    for m in nru.find_person_mentions(prefix + text):
        if not m.formatted or m.start < shift:
            continue
        a, b = m.start-shift, m.end-shift
        if not any(r.reliable and r.start <= a < b <= r.end for r in regions):
            conflicts.append((a,b))
    return conflicts


def _formatted_org_conflicts(text, cfg, org_spans=None):
    # A recognized quoted legal name is an organization, not a standalone
    # person learned merely from the new case/format grammar. Preserve the
    # existing ordinary PERSON parser and allowlist semantics.
    if "ORG" not in cfg.labels or not nru._formatted_person_mentions(text):
        return []
    allowed = {a.strip().lower() for a in cfg.allowlist if a.strip()}
    orgs = [s for s in (det.d_org(text) if org_spans is None else org_spans)
            if s.label == "ORG" and s.value.strip().lower() not in allowed]
    if not orgs:
        return []
    return [(m.start,m.end) for m in nru.find_person_mentions(text) if m.formatted
            and any(s.start <= m.start and m.end <= s.end for s in orgs)]


def _person_boundary_findings(text, cfg, regions, context=""):
    if "PERSON" not in cfg.labels:
        return []
    return [Finding("paranoid:person-boundary", "", a,
                    diagnostic_ranges=((a,b),), replaceable=False,
                    diagnostic_action="inspect_ranges",coordinate_space="current")
            for a,b in _formatted_person_conflicts(text, regions, context)]


def _collect_spans(text: str, cfg: MaskConfig,
                   boundaries: tuple[int, ...] = (), address_regions=None) -> list[det.Span]:
    """Сырые спаны от всех детекторов, без разрешения перекрытий."""
    spans: list[det.Span] = []
    for _name, d in det.all_detectors():
        if _name == "address" and address_regions is not None:
            spans.extend(_region_address_spans(text, address_regions))
        else:
            spans.extend(_email_spans(text, boundaries) if _name == "email" and boundaries else d(text))
    if cfg.custom_terms:
        spans.extend(det.custom_terms_detector(cfg.custom_terms)(text))
    if "PERSON" in cfg.labels:
        conflicts = _formatted_person_conflicts(text, address_regions) + _formatted_org_conflicts(text,cfg,spans)
        spans.extend(_person_spans(text, cfg, conflicts))
    spans += _latin_repeat_spans(text, spans, cfg)

    kz_orgs = list(det.kz_org_fields(text))
    spans = [s for s in spans if not any(s.start < b and a < s.end and
        (not safe or any(a < cut < b for cut in boundaries)) for a,b,safe in kz_orgs)]
    kz_fields = list(det.kz_id_fields(text))
    spans = [s for s in spans if not any(
        s.start < b and a < s.end and (s.label != label or not safe or
        any(a < cut < b for cut in boundaries)) for a,b,label,safe in kz_fields)]

    allow = {a.strip().lower() for a in cfg.allowlist if a.strip()}
    spans = [s for s in spans if s.label in cfg.labels and s.value.strip().lower() not in allow]
    # A validated address may contain a street named like a person. Keep
    # independent PERSON spans and explicit CUSTOM decisions unchanged.
    addresses = [s for s in spans if s.label == "ADDRESS" and s.note == "address:validated"]
    spans = [s for s in spans if not (s.label == "PERSON" and any(
        a.start <= s.start and s.end <= a.end for a in addresses))]
    # Только канонический токен является подтверждённым тегом исходника.
    # Толерантный TAG_RE нужен при восстановлении ответа ИИ; его совпадения
    # с обычными значениями (например, IP или ИНН после метки) не защищают ПД.
    tagged = [(m.start(), m.end()) for m in STRICT_TAG_RE.finditer(text)]
    return [s for s in spans if not any(s.start < b and a < s.end for a, b in tagged)]


def find_spans(text: str, cfg: MaskConfig | None = None, *,
               boundaries: tuple[int, ...] = (),
               address_regions: tuple[det.AddressRegion, ...] | None = None) -> list[det.Span]:
    """Все найденные ПД в тексте, без перекрытий, в порядке следования.

    После разрешения перекрытий делается второй проход по «остаткам»: спан,
    проигравший более приоритетному соседу, мог полностью выпасть из выдачи.
    Пример: строка с кодом ОКТМО, за которой следует почтовый адрес;
    код ОКТМО перекрывал начало следующего адреса, и адрес терялся целиком.
    """
    cfg = cfg or MaskConfig()
    _validate_boundaries(text, boundaries)
    regions = _address_regions(text, address_regions, boundaries)
    resolved = det.resolve_overlaps(_collect_spans(text, cfg, boundaries, regions))
    if not resolved:
        return resolved

    buf = list(text)
    for sp in resolved:
        buf[sp.start:sp.end] = " " * (sp.end - sp.start)
    kz_fields = list(det.kz_id_fields(text))
    kz_orgs = list(det.kz_org_fields(text))
    leftovers = [s for s in _collect_spans("".join(buf), cfg, boundaries, regions)
                 if s.label not in ("IIN", "BIN")
                 and not any(s.start < b and a < s.end for a,b,_,_ in kz_fields)
                 and not any(s.start < b and a < s.end for a,b,_ in kz_orgs)
                 and not any(s.start < r.end and r.start < s.end for r in resolved)]
    if leftovers:
        conflicts = (_formatted_person_conflicts(text, regions) + _formatted_org_conflicts(text,cfg)
                     if "PERSON" in cfg.labels else [])
        leftovers = [s for s in leftovers if not (s.label == "PERSON" and any(
            a < s.end and s.start < b for a,b in conflicts))]
        resolved = det.resolve_overlaps(resolved + leftovers)
    return resolved


# ------------------------------------------------------------------ маскировка


@dataclass
class MaskResult:
    text: str
    spans: list[det.Span]
    vault: Vault

    @property
    def replacements(self) -> int:
        return len(self.spans)


def _separate_orgs_for_bins(units, contexts, vault):
    """Не связывать имя с БИН по соседству: разные БИН => отдельные ORG."""
    values = { "".join(str(int(c)) for c in ent.canonical if c.isdecimal())
               for ent in vault.entities.values() if ent.label == "BIN" }
    for unit, context in zip(units, contexts):
        prefix = context.strip().rstrip(":=№").rstrip() + ": " if det.is_kz_id_header(context) else ""
        text = prefix + unit
        for a,b,label,safe in det.kz_id_fields(text):
            if label != "BIN":
                continue
            if not safe:
                return True
            digits = "".join(str(int(c)) for c in text[a:b] if c.isdecimal())
            if len(digits) != 12:
                return True
            values.add(digits)
    return len(values) > 1


def _apply(text: str, spans: list[det.Span], vault: Vault,
           edits: list[tuple[int, int, str]] | None = None, *, separate_orgs=False) -> str:
    """Присвоить теги слева направо, подставить справа налево."""
    ordered = sorted(spans, key=lambda s: s.start)
    base = len(vault.occurrences)
    tags = [vault.assign(sp.label, sp.value,
                         key=(("kz:ambiguous-org",base+i) if separate_orgs and sp.label == "ORG"
                              else sp.note if (sp.label == "PERSON" and sp.note) else None),
                         hint=sp.hint)
            for i,sp in enumerate(ordered)]
    if edits is not None:
        edits.extend((sp.start, sp.end, tag) for sp, tag in zip(ordered, tags))
    out = text
    for sp, tag in zip(reversed(ordered), reversed(tags)):
        out = out[:sp.start] + tag + out[sp.end:]
    return out


def mask_text(text: str, vault: Vault | None = None,
              cfg: MaskConfig | None = None) -> MaskResult:
    """Замаскировать одну строку текста."""
    cfg = cfg or MaskConfig()
    vault = vault if vault is not None else Vault(style=cfg.style)
    spans = find_spans(text, cfg)
    previous = set(vault.entities)
    masked = _apply(text, spans, vault, separate_orgs=_separate_orgs_for_bins([text],[""],vault))
    vault.finalize_person_nominatives(set(vault.entities) - previous)
    return MaskResult(masked, spans, vault)


def build_person_index(units: list[str], cfg: MaskConfig, contexts: list[str] | None = None, *,
                       address_regions=None) -> None:
    """Первый проход: собрать по всему документу карту «основа -> персона».

    Нужен, чтобы одиночная «Кузнецову» в одной ячейке склеилась с
    «Кузнецов Иван Петрович» в другой. Неоднозначные основы (две разные
    персоны с одной фамилией) помечаются None — такие слова маскируются,
    но отдельным тегом.
    """
    cfg.person_index.clear()
    cfg.latin_index.clear()
    cfg.person_keys.clear()
    cfg.person_cells.clear()
    if "PERSON" not in cfg.labels:
        return
    idx = cfg.person_index
    ctxs = contexts if contexts is not None else [""] * len(units)
    allow = {a.strip().lower() for a in cfg.allowlist if a.strip()}
    for unit, context in zip(units, ctxs):
        mention = nru.person_from_cell(unit, context)
        if mention and mention.verbatim and mention.surface.lower() not in allow:
            cfg.person_cells[_cell_key(mention.surface)] = mention
    for unit in units:
        if not unit or not unit.strip():
            continue
        for sp in det.d_latin_person(unit):
            try:
                key = ast.literal_eval(sp.note)
            except (ValueError, SyntaxError):
                continue
            for w in re.findall(r"[A-Z][a-z]+", sp.value):
                if not det._TAIL_RE.search(w):
                    continue
                low = w.lower()
                if low in cfg.latin_index and cfg.latin_index[low] != key:
                    cfg.latin_index[low] = None
                elif low not in cfg.latin_index:
                    cfg.latin_index[low] = key
    # Collect all full mentions before resolving initials. Order of rows or
    # paragraphs must not decide whether a reference is ambiguous.
    mentions = []
    layouts = address_regions if address_regions is not None else [None] * len(units)
    for unit, context, regions in zip(units, ctxs, layouts):
        if not unit.strip():
            continue
        current = _mentions(unit, cfg)
        cell = nru.person_from_cell(unit, context)
        if cell and cell.formatted and not any(m.start == cell.start and m.end == cell.end for m in current):
            current.append(cell)
        conflicts = _formatted_person_conflicts(unit, regions, context) + _formatted_org_conflicts(unit,cfg)
        mentions.extend(m for m in current if m.surface.strip().lower() not in allow
                        and not any(a < m.end and m.start < b for a,b in conflicts))
    keys = _cluster_persons(mentions)
    cfg.person_keys.update(keys.values())
    for m in mentions:
        k = keys[id(m)]
        if not (k[0] and (k[1] or k[2])):
            continue
        for word in (m.surname, m.first):
            if not word:
                continue
            st = nru.stem(word)
            if st in idx and idx[st] != k:
                idx[st] = None
            elif st not in idx:
                idx[st] = k


def mask_units(units: list[str], vault: Vault | None = None,
               cfg: MaskConfig | None = None,
               contexts: list[str] | None = None, *,
               unit_edits: list[list[tuple[int, int, str]]] | None = None,
               boundaries: list[tuple[int, ...]] | None = None,
               boundary_findings: list[Finding] | None = None,
               address_regions: list[tuple[det.AddressRegion, ...] | None] | None = None,
               masked_findings: list[Finding] | None = None
               ) -> tuple[list[str], Vault, list[det.Span]]:
    """Замаскировать список фрагментов (абзацы, ячейки) общим сейфом.

    Общий сейф — обязательное условие: один и тот же человек в разных
    ячейках таблицы должен получить один и тот же тег.

    `contexts` — необязательные подсказки к каждому фрагменту (заголовок
    колонки таблицы). Ячейка с числовым значением сама по себе неотличима от
    случайного числа; с подсказкой «ИНН» она распознаётся уверенно.
    `unit_edits` — необязательный пустой список для точных правок каждого фрагмента.
    `boundaries` — явные разрывы в исходных координатах (EMAIL и ADDRESS).
    `address_regions` — необязательные доказанные регионы адресов по units.
    `boundary_findings` — предупреждения исходной структуры без диапазона замены.
    `masked_findings` — остаточные находки в координатах итоговых units,
    с unit_index и точным end, если он доказан. Передать оба списка для
    проверки безопасности; отсутствие списка не является разрешением на отправку.
    """
    cfg = cfg or MaskConfig()
    vault = vault if vault is not None else Vault(style=cfg.style)
    if contexts is not None and len(contexts) != len(units):
        raise ValueError("Количество контекстов не соответствует числу фрагментов")
    ctxs = contexts if contexts is not None else [""] * len(units)
    cuts = boundaries if boundaries is not None else [()] * len(units)
    if len(cuts) != len(units):
        raise ValueError("Количество структурных границ не соответствует числу фрагментов")
    if address_regions is not None and len(address_regions) != len(units):
        raise ValueError("Количество регионов адреса не соответствует числу фрагментов")
    layouts = address_regions if address_regions is not None else [None] * len(units)
    regions_by_unit = []
    for unit, cut, regions in zip(units, cuts, layouts):
        _validate_boundaries(unit, cut)
        regions_by_unit.append(_address_regions(unit, regions, cut))
    build_person_index(units, cfg, ctxs, address_regions=regions_by_unit)
    separate_orgs = _separate_orgs_for_bins(units, ctxs, vault)
    previous = set(vault.entities)
    out: list[str] = []
    all_spans: list[det.Span] = []
    if unit_edits is not None and unit_edits:
        raise ValueError("Список правок должен быть пустым")
    for index, (unit, ctx, cut, regions) in enumerate(zip(units, ctxs, cuts, regions_by_unit)):
        edits = []
        if unit_edits is not None:
            unit_edits.append(edits)
        if not unit or not unit.strip():
            out.append(unit)
            continue
        spans = find_spans_with_context(unit, ctx, cfg, boundaries=cut, address_regions=regions)
        geometry_warning = _address_geometry_warning(unit, regions)
        person_warnings = _person_boundary_findings(unit, cfg, regions, ctx)
        if boundary_findings is not None:
            boundary_findings.extend(_unit_finding(f,index,space="source") for f in person_warnings)
        if geometry_warning is not None and boundary_findings is not None:
            boundary_findings.append(_unit_finding(geometry_warning,index,space="source"))
        if boundary_findings is not None and cut:
            # Даже валидный EMAIL внутри сегмента может быть префиксом
            # адреса, продолжающегося после разрыва. Не выдаём уверенность
            # в границах только по совпадению регулярного выражения.
            for candidate in det.d_email(unit):
                if any(candidate.start < c < candidate.end for c in cut):
                    boundary_findings.append(Finding(
                        "paranoid:docx-email-boundary", "EMAIL пересекает разрыв DOCX",
                        candidate.start))
        all_spans.extend(spans)
        masked = _apply(unit, spans, vault, edits, separate_orgs=separate_orgs)
        out.append(masked)
        if masked_findings is not None:
            projected = _project_address_regions(unit, regions, edits)
            if regions is not None and projected is None:
                # A failed projection is independently blocking even if the
                # original page had no address candidate.
                masked_findings.append(_unit_finding(_geometry_finding(
                    ("projection_crossing",), (), "structure_unconfirmed"),index))
                projected = (det.AddressRegion(0,len(masked),reliable=False),) if masked else ()
            current = verify(masked, cfg, address_regions=projected, address_context=ctx if regions is None or nru.is_person_header(ctx) or det.is_kz_id_header(ctx) else "")
            # Source/current evidence belongs to the same group, not the
            # same coordinate space. Keep both; the consumer can group them.
            if boundary_findings is None:
                if geometry_warning is not None:
                    masked_findings.append(_unit_finding(geometry_warning,index,space="source"))
                masked_findings.extend(_unit_finding(f,index,space="source") for f in person_warnings)
            masked_findings.extend(_unit_finding(f,index) for f in current)
    vault.finalize_person_nominatives(set(vault.entities) - previous)
    return out, vault, all_spans


def find_spans_with_context(unit: str, context: str,
                            cfg: MaskConfig | None = None, *,
                            boundaries: tuple[int, ...] = (),
                            address_regions: tuple[det.AddressRegion, ...] | None = None) -> list[det.Span]:
    """find_spans, но с виртуальным префиксом-подсказкой перед фрагментом."""
    cfg = cfg or MaskConfig()
    _validate_boundaries(unit, boundaries)
    if not context or not context.strip() or (det.is_kz_id_header(context) and det.is_kz_id_header(unit)):
        return find_spans(unit, cfg, boundaries=boundaries, address_regions=address_regions)
    header = context.strip().rstrip(":=№").rstrip() if det.is_kz_id_header(context) else context.strip()
    prefix = f"{header}: "
    shift = len(prefix)
    spans = []
    shifted_regions = None
    if address_regions is not None:
        # The virtual hint is not part of a confirmed physical region. The
        # region's own context is authoritative for address recognition.
        shifted_regions = (det.AddressRegion(0, shift),) + tuple(
            replace(r, start=r.start+shift, end=r.end+shift) for r in address_regions)
    for sp in find_spans(prefix + unit, cfg, boundaries=tuple(c + shift for c in boundaries),
                         address_regions=shifted_regions):
        if sp.end <= shift:
            continue            # попало целиком в подсказку — игнорируем
        if sp.label in ("IIN", "BIN") and not det.is_kz_id_header(context):
            if not any(a == sp.start-shift and b == sp.end-shift and label == sp.label and safe
                       for a,b,label,safe in det.kz_id_fields(unit)):
                continue
        spans.append(det.Span(max(0, sp.start - shift), sp.end - shift, sp.label,
                              unit[max(0, sp.start - shift):sp.end - shift],
                              sp.priority, sp.note, sp.hint))
    spans = [sp for sp in spans if sp.start >= 0 and sp.value.strip()]
    if "PERSON" in cfg.labels:
        mention = nru.person_from_cell(unit, context)
        if (mention and mention.verbatim and
                mention.surface.lower() not in {a.strip().lower() for a in cfg.allowlist}):
            k = _cluster_persons([mention], cfg.person_keys)[id(mention)]
            # Never override a non-PERSON detector or an existing tag.
            if (not TAG_RE.search(unit) and not any(sp.label != "PERSON" for sp in spans)):
                spans = [det.Span(mention.start, mention.end, "PERSON", mention.surface,
                                  86, note=repr(k), hint=mention.nominative)]
    return spans


# ------------------------------------------------------- проверка на утечку

_PARANOID = (
    ("email-like", re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")),
    ("long-digit-run", re.compile(r"(?<!\d)\d{7,}(?!\d)")),
    ("phone-like", re.compile(r"\+\d[\d\s\-()]{7,}\d")),
    # Явно помеченный номер лицензии неизвестного формата нельзя считать
    # безопасным только потому, что строгий детектор его не распознал.
    # verify() ищет эти случаи после удаления уже замаскированных тегов.
    ("license-like", re.compile(
        r"(?iu)(?<!\w)(?:номер[ \t]+лицензи[а-яё]*[ \t]*[:№#]?[ \t]*"
        r"|лицензи[а-яё]*[ \t]*(?:№|номер|:)[ \t]*"
        r"|licen[cs]e[ \t]*(?:no\.?|number|#|:)[ \t]*)"
        r"[А-ЯЁа-яёA-Za-z0-9][А-ЯЁа-яёA-Za-z0-9%/_\-–.]{3,40}"
    )),
    # Четыре группы по четыре цифры без банковского контекста: не объявляем
    # картой автоматически, но блокируем статус «проверено» до ревью.
    # Границы не дают принять часть 20-значного числа за 16-значную карту.
    ("card-like", re.compile(
        r"(?<![\d\-])(?<!\d[ \t\-])(?:\d{4}[ \t\-]){3}\d{4}(?!\d|[ \t\-]\d)")),
)


@dataclass
class Finding:
    kind: str
    value: str
    position: int
    # Optional exact half-open range in the inspected text. Legacy/structural
    # findings without an authoritative range leave end=None.
    end: int | None = None
    unit_index: int | None = None
    replaceable: bool = False
    # Optional, backwards-compatible diagnostics for address geometry. Ranges
    # are anchors in coordinate_space, NEVER permission to replace.
    geometry_status: str | None = None
    geometry_reasons: tuple[str, ...] = ()
    diagnostic_ranges: tuple[tuple[int, int], ...] = ()
    geometry_data_ranges: tuple[tuple[int, int], ...] = ()
    geometry_boundary_ranges: tuple[tuple[int, int], ...] = ()
    coordinate_space: str | None = None
    diagnostic_group: str | None = None
    diagnostic_action: str | None = None


def _address_piece_evidence(raw):
    """Strong address fragments on either side of a possible loose tag.

    Tolerant matches delimit evidence only; they are not a shield or proof
    of masking. A bare number or a prose prefix such as 'с учетом' is not
    enough. Return exact offsets in raw, never inferred replacements.
    """
    def evidence(a,b):
        while a < b and raw[a] in ' ,;\t\r\n':
            a += 1
        while b > a and raw[b-1] in ' ,;\t\r\n':
            b -= 1
        value = ' '.join(raw[a:b].split())
        if (re.search(r"[А-Яа-яЁёA-Za-z]", value) and
                (det._ADDRESS_CONT.fullmatch(value) or
                 re.match(r"\d{6}\s*,", value) and
                 re.search(r"(?i)(?:^|[ ,])(?:г\.|ул\.|д\.|обл\.|р-н\.)\s*", value))):
            return a,b
        return None

    result = []
    cursor = 0
    for loose in TAG_RE.finditer(raw):
        piece = evidence(cursor,loose.start())
        if piece is not None:
            result.append(piece)
        cursor = loose.end()
    piece = evidence(cursor,len(raw))
    if piece is not None:
        result.append(piece)
    return tuple(result)


def _tag_adjacent_address_ranges(text):
    """Yield review-only text ranges, actual evidence, and physical field bounds.

    A field must contain a loose or strict token and independent address
    syntax. Strict tokens are never part of a candidate range. The field
    bounds allow the caller to detect evidence lost by region partitioning.
    """
    for match in re.finditer(r"[^\r\n;\t]+",text):
        a,b = match.span()
        raw = match.group()
        boundary = det._FIELD_BOUNDARY.search(raw)
        if boundary:
            b = a + boundary.start()
            raw = text[a:b]
        if not TAG_RE.search(raw):
            continue
        cursor = a
        parts = []
        # Physical fields cannot cut through a strict token (no whitespace,
        # semicolon or colon is permitted within its canonical spelling).
        for token in STRICT_TAG_RE.finditer(text,a,b):
            parts.append((cursor,token.start()))
            cursor = token.end()
        parts.append((cursor,b))
        for x,y in parts:
            while x < y and text[x].isspace():
                x += 1
            while y > x and text[y-1].isspace():
                y -= 1
            ranges = tuple((x+lo,x+hi) for lo,hi in _address_piece_evidence(text[x:y]))
            if ranges:
                yield x,y,ranges,a,b


def _address_residuals(text: str) -> list[Finding]:
    from bisect import bisect_right

    found = []
    tokens = list(STRICT_TAG_RE.finditer(text))
    token_ends = [m.end() for m in tokens]
    covered = set()

    def overlapping_tokens(a,b):
        # Use global token boundaries, including the complete project scope.
        # A bounded regex search could parse only the unscoped prefix when
        # the end of a diagnostic candidate cuts through the suffix.
        i = bisect_right(token_ends, a)
        while i < len(tokens) and tokens[i].start() < b:
            yield tokens[i]
            i += 1

    def emit(kind, a, b, replaceable=False):
        while a < b and text[a].isspace():
            a += 1
        while b > a and text[b-1].isspace():
            b -= 1
        if a < b:
            # Never include an existing token in a proposed replacement.
            if next(overlapping_tokens(a,b), None) is not None:
                raise ValueError("Остаток адреса пересекает псевдоним")
            # A tolerant-looking token may be an ordinary identifier or a
            # damaged placeholder. It is not proof of masking, but neither
            # is it an authoritative range for replacement.
            raw = text[a:b]
            found.append(Finding(kind, raw, a, b,
                                 replaceable=replaceable and not TAG_RE.search(raw)))

    def review_parts(kind, a, b, *, anchored=False):
        # Only strict placeholders are immutable. Never offer a range across
        # one, and do not infer that the whole line is masked because one
        # is present. The caller has bounded the physical line/field.
        cursor = a
        parts = []
        for token in overlapping_tokens(a,b):
            if cursor < token.start():
                parts.append((cursor, token.start()))
            cursor = max(cursor, token.end())
        if cursor < b:
            parts.append((cursor,b))
        for x,y in parts:
            raw = text[x:y]
            if not ((anchored and x == a) or _address_piece_evidence(raw)):
                continue
            while x < y and text[x].isspace():
                x += 1
            while y > x and text[y-1].isspace():
                y -= 1
            if x < y and not any(f.end is not None and f.position <= x and y <= f.end for f in found):
                emit(kind,x,y,False)

    def historical_prefix(a,b):
        raw = text[a:b]
        boundary = det._FIELD_BOUNDARY.search(raw)
        if boundary:
            b = a + boundary.start()
        # A previous line with a loose/strict tag is still evidence. A hard
        # boundary or an uncertain tag prevents authorization of a broad edit.
        if boundary or TAG_RE.search(text[a:b]):
            review_parts("paranoid:address-field",a,b,anchored=True)
        else:
            emit("paranoid:address-field",a,b,True)

    def ambiguous(pos):
        # A safety warning without a replacement range. GUI must not search
        # for the empty value or offer automatic/manual range replacement.
        found.append(Finding("paranoid:address-ambiguous", "", pos))

    def tag_label(m, label):
        return bool(re.search(r"(?:#|\[\[|<)" + label + r"_\d+", m.group(), re.I))

    def continuation_piece(a,b,attached=False):
        raw=text[a:b]
        if not raw.strip(' ,.;\t\r\n'):
            return
        if TAG_RE.search(raw):
            review_parts("paranoid:address-tail",a,b)
            ambiguous(a)
            return
        if attached:
            # A cut word immediately after the token is not the whole prose
            # that may follow it. Keep only the attached run unless the entire
            # suffix has address syntax.
            word=re.match(r"[А-Яа-яёЁA-Za-z]+",raw)
            if word and not det.address_continuation(raw):
                emit("paranoid:address-tail",a,a+word.end(),True)
                if raw[word.end():].strip(' ,.;\t\r\n'):
                    ambiguous(a+word.end())
                return
        # Only proven address syntax becomes an actionable range. Unknown
        # same-line prose is review-only; do not propose masking it.
        if det.address_continuation(raw) and not det._ADDRESS_HARD_BREAK.search(raw):
            emit("paranoid:address-tail",a,b,True)
        else:
            ambiguous(a)

    for start, ends, stop, truncated in det.address_fields(text):
        value = text[start:stop]
        if not truncated and det._ADDRESS_EMPTY_RE.fullmatch(value.strip()):
            continue
        inner = [m for m in tokens if start <= m.start() < stop]
        if not inner:
            if TAG_RE.search(value):
                # Noncanonical token syntax is not an authoritative editable
                # range, even if a legacy parser recognizes its core.
                review_parts("paranoid:address-field",start,stop)
                ambiguous(start)
            else:
                emit("paranoid:address-field", start, stop,
                     replaceable=bool(ends and not truncated))
            if truncated:
                ambiguous(start)
            continue
        cursor = start
        previous = None
        independent = False
        for m in inner:
            related = tag_label(m,"ADDRESS") or tag_label(m,"CUSTOM")
            if previous is None and not related:
                raw=text[cursor:m.start()]
                if raw.strip(' ,.;\t\r\n') and det.address_value_evidence(raw) and not det._ADDRESS_HARD_BREAK.search(raw):
                    emit("paranoid:address-field",cursor,m.start(),True)
                ambiguous(start)
                independent=True
                # The unrelated token is immutable; only report a suffix
                # with independent address syntax, never a cross-token span.
                next_token=next((t for t in inner if t.start()>m.start()),None)
                tail_end=next_token.start() if next_token else stop
                continuation_piece(m.end(),tail_end)
                break
            if previous is None:
                raw=text[cursor:m.start()]
                if raw.strip(' ,.;\t\r\n'):
                    if det.address_value_evidence(raw) and not det._ADDRESS_HARD_BREAK.search(raw):
                        emit("paranoid:address-field",cursor,m.start(),True)
                    else:
                        ambiguous(cursor)
            else:
                continuation_piece(cursor,m.start(),attached=cursor<m.start() and text[cursor].isalpha())
                if not related:
                    # A different entity is not part of this replacement.
                    independent=True
                    break
            covered.add(m.start())
            if not tag_label(m,"ADDRESS"):
                ambiguous(m.start())
            cursor=m.end()
            previous=m
        if not independent and previous is not None and cursor < stop:
            continuation_piece(cursor,stop,attached=text[cursor].isalpha())
        if truncated:
            ambiguous(start)
        if independent or previous is None:
            continue
        # Text beyond the bounded field is not a proposed range. A strong
        # continuation across a tab/blank-line boundary or an uncertain
        # lower-case continuation after a token still prevents clean status.
        following=text[stop:stop+det._ADDRESS_LIMIT]
        tail=following.lstrip(' ,.;\t\r\n')
        skipped=following[:len(following)-len(tail)]
        line=tail.split('\n',1)[0].strip()
        if line and det._ADDRESS_HARD_BREAK.search(skipped) and det.address_continuation(line):
            a = stop+len(skipped)
            b = a+len(line)
            # strip() can discard trailing whitespace; the leading offset is
            # already accounted for by skipped.
            found.append(_geometry_finding(("hard_break_tail",),((a,b),),"residual_evidence",data_ranges=((a,b),)))
        elif len(inner)==1 and not value[:inner[0].start()-start].strip() and not value[inner[0].end()-start:].strip(' .'):
            if '\n' in skipped and line and line[0].islower() and not det.address_continuation(line):
                ambiguous(stop)
    # Historical partial tokens can occur in a separate DOCX paragraph or
    # a flat string with no header. Only anchored ADDRESS is sufficient here;
    # CUSTOM without an address context is an unrelated user-defined token.
    for m in tokens:
        if m.start() in covered or not tag_label(m, "ADDRESS"):
            continue
        line_start = text.rfind('\n', 0, m.start()) + 1
        raw = text[line_start:m.start()]
        if raw.strip() and det._ADDRESS_PREFIX.match(raw.lstrip()):
            historical_prefix(line_start,m.start())
        elif not raw.strip() and line_start > 0:
            previous_end=line_start-1
            previous_start=text.rfind('\n',0,previous_end)+1
            previous_line=text[previous_start:previous_end].rstrip('\r')
            if det._ADDRESS_PREFIX.match(previous_line.lstrip()):
                historical_prefix(previous_start,previous_start+len(previous_line))
        tail = text[m.end():m.end() + det._ADDRESS_LIMIT]
        # Attached letters indicate a cut word, not a new field.
        match = re.match(r"[А-Яа-яёЁA-Za-z]+", tail)
        if match is not None:
            if TAG_RE.match(tail):
                ambiguous(m.end())
            else:
                emit("paranoid:address-tail", m.end(), m.end()+match.end(), True)
        else:
            # Bound a possible continuation to its physical line. A new
            # header or a second token cannot be part of this replacement.
            first = tail.lstrip(' \t,\r\n')
            skip = len(tail)-len(first)
            line = first.split('\n',1)[0].rstrip('\r')
            boundary = det._FIELD_BOUNDARY.search(line)
            if boundary:
                line = line[:boundary.start()].rstrip(' ,')
            token = STRICT_TAG_RE.search(line)
            if token:
                line = line[:token.start()]
            if line and det.address_continuation(line):
                if det._ADDRESS_HARD_BREAK.search(tail[:skip]):
                    found.append(_geometry_finding(("hard_break_tail",),
                                                   ((m.end()+skip,m.end()+skip+len(line)),),
                                                   "residual_evidence",
                                                   data_ranges=((m.end()+skip,m.end()+skip+len(line)),)))
                else:
                    emit("paranoid:address-tail", m.end()+skip, m.end()+skip+len(line), True)
    # Unlabelled postal-index line with explicit address syntax but no
    # validated full span: review rather than silently accepting a suffix.
    candidates = list(det.d_address(text))
    for match in re.finditer(r"(?m)^[ \t]*(\d{6}\s*,[^\r\n;\t]*)", text):
        a,b=match.span(1)
        raw=match.group(1)
        boundary = det._FIELD_BOUNDARY.search(raw)
        if boundary:
            b = a + boundary.start()
            raw = text[a:b]
        if not re.search(r"(?i)(?:^|[ ,])(?:г\.|ул\.|д\.|обл\.|р-н\.)\s*",raw):
            continue
        if any(s.start <= a and s.end >= b for s in candidates):
            continue
        review_parts("paranoid:address-field",a,b,anchored=True)
    # The grammar intentionally rejects uncertain token spellings when
    # deciding whether an entire address is editable. That is not a clean
    # verdict: preserve independently evidenced partial address components
    # on tag-bearing physical lines, even outside labelled fields.
    for a,b,_,_,_ in _tag_adjacent_address_ranges(text):
        if not any(f.end is not None and f.position <= a and b <= f.end for f in found):
            emit("paranoid:address-field",a,b,False)
    return found


def verify(text: str, cfg: MaskConfig | None = None, paranoid: bool = True, *,
           boundaries: tuple[int, ...] = (),
           address_regions: tuple[det.AddressRegion, ...] | None = None,
           address_context: str = "") -> list[Finding]:
    """Что осталось в тексте после маскирования. Пусто => можно отправлять."""
    cfg = cfg or MaskConfig()
    regions = _address_regions(text, address_regions, boundaries)
    if regions is None and text and det.is_address_header(address_context):
        regions = (det.AddressRegion(0,len(text),address_context),)
    kz_header = det.is_kz_id_header(address_context) and not det.is_kz_id_header(text)
    spans = (find_spans_with_context(text, address_context, cfg, boundaries=boundaries if kz_header else (), address_regions=regions)
             if kz_header or nru.is_person_header(address_context) else find_spans(text, cfg, address_regions=regions))
    # Новые типы не разрешают замену через структурную границу.
    spans = [s for s in spans if not (s.label in ("IIN","BIN") and any(s.start < cut < s.end for cut in boundaries))]
    found = [Finding(s.label, s.value, s.start, s.end, replaceable=True) for s in spans]
    # Независимый от cfg и paranoid контроль явно подписанных полей.
    prefix = address_context.strip().rstrip(":=№").rstrip() + ": " if kz_header else ""
    for a,b,label,safe in det.kz_id_fields(prefix + text):
        a,b = a-len(prefix),b-len(prefix)
        if a >= 0 and not any(s.start == a and s.end == b and s.label == label and safe
                              and not any(a < cut < b for cut in boundaries) for s in spans):
            found.append(Finding("KZ_ID_UNRESOLVED", label + ": требуется проверка", a))
    for a,b,safe in det.kz_org_fields(text):
        if not any(s.start <= a and s.end >= b and s.label == "ORG" and safe
                   and not any(a < cut < b for cut in boundaries) for s in spans):
            found.append(Finding("KZ_ORG_UNRESOLVED", "ORG: требуется проверка", a))
    found.extend(_person_boundary_findings(text, cfg, regions, address_context))
    # Не ослабляем покрытие прежнего широкого детектора организаций:
    # неопределённые формы остаются находками даже при paranoid=False.
    if "ORG" in cfg.labels:
        allowed = {a.strip().lower() for a in cfg.allowlist if a.strip()}
        found.extend(Finding("ORG_AMBIGUOUS", s.value, s.start)
                     for s in det.ambiguous_org_candidates(text)
                     if s.value.strip().lower() not in allowed)
    # Дополняем плоскую проверку, никогда не заменяем её.
    if boundaries:
        found.extend(Finding(s.label, s.value, s.start)
                     for s in find_spans(text, cfg, boundaries=boundaries) if s.label == "EMAIL")
    if paranoid:
        if regions is None:
            found.extend(_address_residuals(text))
        else:
            for region in regions:
                if not region.reliable:
                    continue
                value, shift = _address_region_text(text, region)
                for f in _address_residuals(value):
                    if f.position >= shift:
                        found.append(replace(f, position=f.position-shift+region.start,
                                             end=None if f.end is None else f.end-shift+region.start,
                                             diagnostic_ranges=tuple((a-shift+region.start,b-shift+region.start)
                                                                     for a,b in f.diagnostic_ranges),
                                             geometry_data_ranges=tuple((a-shift+region.start,b-shift+region.start)
                                                                        for a,b in f.geometry_data_ranges),
                                             geometry_boundary_ranges=tuple((a-shift+region.start,b-shift+region.start)
                                                                            for a,b in f.geometry_boundary_ranges)))
            geometry = _address_geometry_warning(text, regions)
            if geometry is not None:
                found.append(geometry)
        # Preserve original coordinates for all residual checks. Replace
        # complete tokens with a non-address separator of the same length.
        chars = list(text)
        for m in STRICT_TAG_RE.finditer(text):
            chars[m.start():m.end()] = ['|'] * (m.end()-m.start())
        stripped = ''.join(chars)
        for kind, pat in _PARANOID:
            for m in pat.finditer(stripped):
                found.append(Finding(f"paranoid:{kind}", m.group(0), m.start(), m.end()))
    # дедуп по (kind, value)
    seen: set[tuple[str, str]] = set()
    uniq: list[Finding] = []
    for f in found:
        sig = ((f.kind, f.geometry_status, f.geometry_reasons, f.diagnostic_ranges, f.geometry_data_ranges, f.geometry_boundary_ranges, f.coordinate_space)
               if f.kind == "paranoid:address-geometry" else
               (f.kind, f.value, f.position) if f.kind in {"ADDRESS", "paranoid:person-boundary", "KZ_ID_UNRESOLVED", "KZ_ORG_UNRESOLVED"} or f.kind.startswith("paranoid:address-") else (f.kind, f.value))
        if sig not in seen:
            seen.add(sig)
            uniq.append(f)
    return uniq


def verify_units(units: list[str], cfg: MaskConfig | None = None, *,
                 contexts: list[str] | None = None,
                 boundaries: list[tuple[int, ...]] | None = None,
                 address_regions: list[tuple[det.AddressRegion, ...] | None] | None = None) -> list[Finding]:
    """Verify units with stable, unit-local offsets; no cross-unit guessing.

    Call with the exact current text/regions. An absent end means review-only,
    not a replacement range. A finding never authorizes editing a token.
    """
    n = len(units)
    for values in (contexts,boundaries,address_regions):
        if values is not None and len(values) != n:
            raise ValueError("Количество метаданных не соответствует числу фрагментов")
    return [_unit_finding(f,i) for i,u in enumerate(units)
            for f in verify(u,cfg, boundaries=boundaries[i] if boundaries is not None else (),
                            address_regions=address_regions[i] if address_regions is not None else None,
                            address_context=contexts[i] if contexts is not None else "")]


@dataclass(frozen=True)
class AddressGeometryReview:
    """Local review result, not a document security approval or a Vault update.

    `evidence` always retains source/current geometry findings; only `remaining`
    may omit reviewed geometry. A receipt is bound to the exact input snapshot.
    """
    state: str
    review_id: str | None
    evidence: tuple[Finding, ...]
    remaining: tuple[Finding, ...]
    can_confirm: bool = False
    next_action: str = "inspect_unit"
    open_source_ranges: tuple[tuple[int, int], ...] = ()
    open_boundary_ranges: tuple[tuple[int, int], ...] = ()


def _geometry_exact_plans(source_units, masked_units, vault):
    """Reconstruct all edits from strict scoped tokens and the actual journal.

    No canonical fallback, guessed string matching, ignored extra occurrences,
    or modifications to the Vault. This also validates repeated tags.
    """
    from collections import deque
    if len(source_units) != len(masked_units):
        raise ValueError("Геометрия: количество исходных и итоговых фрагментов различается")
    queues = defaultdict(deque)
    for occ in vault.occurrences:
        key, original = occ.get("tag"), occ.get("original")
        if key not in vault.entities or not isinstance(original,str) or not original:
            raise ValueError("Геометрия: некорректный журнал Vault")
        queues[key].append(original)
    plans = []
    for old,new in zip(source_units,masked_units):
        if not isinstance(old,str) or not isinstance(new,str) or STRICT_TAG_RE.search(old):
            raise ValueError("Геометрия: требуется исходный текст без псевдонимов")
        plan, parts = [], []
        shift = cursor = 0
        for token in STRICT_TAG_RE.finditer(new):
            parsed = TAG_RE.fullmatch(token.group())
            if parsed is None:
                raise ValueError("Геометрия: некорректный псевдоним")
            key = tag_key(parsed.group("label"),parsed.group("n"))
            if not queues[key] or key not in vault.entities or token.group() != vault.rendered(key):
                raise ValueError("Геометрия: не подтверждён псевдоним")
            value = queues[key].popleft()
            a = token.start()+shift
            b = a+len(value)
            if not cursor <= a < b <= len(old) or old[a:b] != value:
                raise ValueError("Геометрия: правка не соответствует исходнику")
            plan.append((a,b,token.group()))
            parts.extend((old[cursor:a],token.group()))
            cursor = b
            shift += len(value)-len(token.group())
        parts.append(old[cursor:])
        if ''.join(parts) != new:
            raise ValueError("Геометрия: маска не воспроизводится точными правками")
        plans.append(plan)
    if any(queues.values()):
        raise ValueError("Геометрия: не использованы вхождения Vault")
    return plans


def _uncovered_ranges(text, ranges, edits, cuts=()):
    """Return exact unmasked portions, partitioned by known boundaries."""
    open_ranges = set()
    for start,end in ranges:
        limits = (start,*[c for c in cuts if start<c<end],end)
        for left,right in zip(limits,limits[1:]):
            cursor = left
            for a,b,_ in edits:
                if b <= cursor:
                    continue
                if a >= right:
                    break
                if cursor < a and any(c.isalnum() for c in text[cursor:min(a,right)]):
                    open_ranges.add((cursor,min(a,right)))
                cursor = max(cursor,b)
            if cursor < right and any(c.isalnum() for c in text[cursor:right]):
                open_ranges.add((cursor,right))
    return _merge_overlapping_ranges(open_ranges)


def _unchanged_source_ranges(source, edits, current_ranges):
    """Map diagnostic current ranges to the original without crossing tokens."""
    oldpos = newpos = 0
    result = []
    for a,b,tag in [*edits,(len(source),len(source),'')]:
        length = a-oldpos
        for x,y in current_ranges:
            lo,hi = max(x,newpos),min(y,newpos+length)
            if lo<hi:
                result.append((oldpos+lo-newpos,oldpos+hi-newpos))
        oldpos,newpos = b,newpos+length+len(tag)
    return result


def recheck_person_boundaries(source_units: list[str], masked_units: list[str], vault: Vault, *,
                              address_regions, source_sha256: str, contexts=None,
                              boundaries=None, project_id: str | None = None) -> list[Finding]:
    """Re-evaluate source PERSON boundary findings using an exact replay.

    This is NOT a geometric authorization or export approval. The caller must
    re-read the source file, check its SHA-256, reproduce its original regions
    and independently validate each manual edit against physical units. Pass
    both original region and boundary metadata (None only when absent).
    Only uncovered original name letters keep the source finding open. A
    successful result does not remove other current findings or document audits.
    Unreliable regions permit only individual Cyrillic-word edits here; a
    cross-region edit is rejected even if its Vault replay is exact.
    """
    if address_regions is None:
        address_regions = [None] * len(source_units)
    if (len(address_regions) != len(source_units)
            or (contexts is not None and len(contexts) != len(source_units))
            or (boundaries is not None and len(boundaries) != len(source_units))
            or not isinstance(source_sha256,str) or not re.fullmatch(r"[a-f0-9]{64}",source_sha256)
            or vault.meta.get("source_sha256",source_sha256) != source_sha256
            or (project_id is not None and (not isinstance(project_id,str) or not project_id
                                           or vault.meta.get("project_id",project_id) != project_id))):
        raise ValueError("ФИО: не подтверждён исходный снимок")
    plans = _geometry_exact_plans(source_units,masked_units,vault)
    result = []
    for i,(text,regions,edits) in enumerate(zip(source_units,address_regions,plans)):
        cuts = tuple(boundaries[i]) if boundaries is not None else ()
        _validate_boundaries(text,cuts)
        layout = _address_regions(text,regions,cuts)
        context = contexts[i] if contexts is not None else ""
        conflicts = _formatted_person_conflicts(text,layout,context)
        if not conflicts:
            continue
        for a,b,_ in edits:
            if not any(x < b and a < y for x,y in conflicts):
                continue
            region = next((r for r in layout if r.start <= a < b <= r.end),None)
            if region is None or (not region.reliable and not re.fullmatch(
                    r"[А-ЯЁа-яё]+(?:-[А-ЯЁа-яё]+)*",text[a:b])):
                raise ValueError("ФИО: правка пересекает неподтверждённую границу")
        for a,b in conflicts:
            remaining = _uncovered_ranges(text,((a,b),),edits,tuple(r.end for r in layout))
            if remaining:
                result.append(_unit_finding(Finding("paranoid:person-boundary", "", remaining[0][0],
                    diagnostic_ranges=tuple(remaining),replaceable=False,
                    diagnostic_action="inspect_ranges"),i,space="source"))
    return result


def recheck_address_geometry(source_units: list[str], masked_units: list[str], vault: Vault, *,
                             address_regions: list[tuple[det.AddressRegion, ...] | None],
                             unit_index: int, source_sha256: str,
                             confirmed_review_id: str | None = None,
                             reviewed_whole_unit: bool = False,
                             prior_geometry_warning: bool = False,
                             project_id: str | None = None,
                             reviewed_non_address_ranges: tuple[tuple[int,int], ...] = ()) -> AddressGeometryReview:
    """Recheck one unit on exact source and current masked snapshots.

    Caller must re-read/verify the actual source file SHA-256, metadata and
    project binding before calling. For PDF use recheck_pdf_address_geometry
    to derive the regions from the verified bytes, not a stale project cache.
    The caller must independently validate manual selections against the
    source layout before any replacement; this API cannot authorize edits. The complete document units and existing
    Vault journal must replay exactly. The receipt is local and is NOT a
    signature or proof that a human inspected the page. Only pass confirmation
    after an explicit visual comparison of the ENTIRE original and masked unit,
    including candidate ranges and neighbouring cells. Ambiguous remaining
    source ranges must be explicitly classified as non-address, by exact
    range, not by an ordinary ignore action. Strong data evidence cannot be
    cleared this way. Do not persist it in
    Vault, apply it to other units, or use it to bypass other findings/audits.
    """
    import hashlib
    import json
    from dataclasses import asdict
    if (type(unit_index) is not int or not 0 <= unit_index < len(source_units)
            or type(prior_geometry_warning) is not bool
            or (project_id is not None and (not isinstance(project_id,str) or not project_id
                                           or vault.meta.get("project_id",project_id) != project_id))
            or len(address_regions) != len(source_units)
            or not isinstance(source_sha256,str) or not re.fullmatch(r"[a-f0-9]{64}",source_sha256)
            or vault.meta.get("source_sha256",source_sha256) != source_sha256):
        raise ValueError("Геометрия: некорректная привязка исходного снимка")
    layouts = [_address_regions(unit,regions) for unit,regions in zip(source_units,address_regions)]
    plans = _geometry_exact_plans(source_units,masked_units,vault)
    old,new = source_units[unit_index],masked_units[unit_index]
    layout,edits = layouts[unit_index],plans[unit_index]
    source_findings = tuple(_unit_finding(f,unit_index,space="source") for f in verify(old,address_regions=layout)
                            if f.kind == "paranoid:address-geometry")
    if prior_geometry_warning and not source_findings:
        # Legacy page-only warning cannot vanish merely because the new
        # detector sees no marker in the masked text. Require re-review.
        source_findings = (_unit_finding(_geometry_finding(("legacy_source_geometry",),(),
                                                          "structure_unconfirmed"),unit_index,space="source"),)
    projected = _project_address_regions(old,layout,edits)
    # A multiline manual edit inside an unreliable region is not justified
    # by the Vault journal alone. Require a proven layout or separate edits.
    uncertain_multiline = layout is not None and any(
        not r.reliable and any(r.start <= a < b <= r.end and re.search(r"[\r\n\t]",old[a:b])
                               for a,b,_ in edits) for r in layout)
    if layout is not None and (projected is None or uncertain_multiline):
        reason = "unconfirmed_multiline_edit" if uncertain_multiline else "projection_crossing"
        failure = _unit_finding(_geometry_finding((reason,),(),"structure_unconfirmed"),unit_index)
        fallback = (det.AddressRegion(0,len(new),reliable=False),) if new else ()
        current = tuple(_unit_finding(f,unit_index) for f in verify(new,address_regions=fallback))
        evidence = source_findings+(failure,)+tuple(f for f in current if f.kind == "paranoid:address-geometry")
        other = tuple(f for f in current if f.kind != "paranoid:address-geometry")
        return AddressGeometryReview("blocked_projection",None,evidence,evidence+other,next_action="reextract_or_rebuild")
    current = tuple(_unit_finding(f,unit_index) for f in verify(new,address_regions=projected))
    geometry = tuple(f for f in current if f.kind == "paranoid:address-geometry")
    other = tuple(f for f in current if f.kind != "paranoid:address-geometry")
    evidence = source_findings+geometry
    remaining = evidence+other
    if not evidence:
        return AddressGeometryReview("clear" if not other else "remaining_findings",None,(),other,
                                     next_action="continue_review" if other else "continue_audit")
    cuts = tuple(r.end for r in layout[:-1]) if layout is not None else ()
    open_ranges = _uncovered_ranges(old,(r for f in source_findings for r in f.geometry_data_ranges),edits,cuts)
    if open_ranges or any(f.geometry_data_ranges or f.geometry_status == "residual_evidence" for f in geometry):
        return AddressGeometryReview("remaining_address_evidence",None,evidence,remaining,
                                     next_action="inspect_and_mask_confirmed_fragments",open_source_ranges=open_ranges)
    if any("unreliable_region_unconfirmed_token" in f.geometry_reasons for f in geometry):
        return AddressGeometryReview("unconfirmed_token",None,evidence,remaining,next_action="reextract_or_rebuild")
    if any(f.kind == "ADDRESS" or f.kind.startswith("paranoid:address-") for f in other):
        return AddressGeometryReview("remaining_findings",None,evidence,remaining,next_action="continue_review")
    boundary_candidates = [r for f in source_findings for r in f.geometry_boundary_ranges]
    boundary_candidates.extend(_unchanged_source_ranges(old,edits,
                               [r for f in geometry for r in f.geometry_boundary_ranges]))
    open_boundary = _uncovered_ranges(old,boundary_candidates,edits,cuts)
    # Fingerprint binds the review to all units, layouts, journal, project,
    # current mask and exact source file. Do not log this local digest.
    payload = ["address-geometry-review-v1",source_sha256,project_id,unit_index,prior_geometry_warning,source_units,masked_units,
               [[asdict(r) for r in unit] if unit is not None else None for unit in layouts],
               vault.to_dict()]
    review_id = hashlib.sha256(json.dumps(payload,ensure_ascii=False,sort_keys=True,
                                           separators=(",",":")).encode("utf-8")).hexdigest()
    action = "inspect_boundary_ranges_and_unit" if open_boundary else "inspect_entire_unit"
    if confirmed_review_id is not None and confirmed_review_id != review_id:
        return AddressGeometryReview("stale_review",review_id,evidence,remaining,True,action,
                                     open_boundary_ranges=open_boundary)
    try:
        classifications = tuple(sorted(tuple(r) for r in reviewed_non_address_ranges))
        valid_classifications = (all(len(r)==2 and all(type(x) is int for x in r) for r in classifications)
                                 and classifications == open_boundary)
    except (TypeError, ValueError):
        valid_classifications = False
    if confirmed_review_id == review_id and reviewed_whole_unit is True and valid_classifications:
        # Independent findings remain blocking, even after address geometry is
        # resolved. Only this diagnostic group may be marked reviewed.
        return AddressGeometryReview("confirmed",review_id,evidence,other,False,
                                     "continue_review" if other else "continue_audit",
                                     open_boundary_ranges=open_boundary)
    return AddressGeometryReview("requires_boundary_review" if open_boundary else "requires_review",
                                 review_id,evidence,remaining,True,action,open_boundary_ranges=open_boundary)


class LeakGuardError(RuntimeError):
    """Поднимается, когда в тексте, готовом к отправке, остались ПД."""


def assert_clean(text: str, cfg: MaskConfig | None = None, paranoid: bool = True) -> None:
    residual = verify(text, cfg, paranoid=paranoid)
    if residual:
        preview = "; ".join(f"{f.kind}={f.value[:24]!r}" for f in residual[:6])
        raise LeakGuardError(
            f"обнаружено {len(residual)} незамаскированных фрагментов: {preview}")


# ------------------------------------------------------- обратная подстановка


def unmask_text(text: str, vault: Vault, mode: str = "canonical",
                state: dict | None = None, *,
                edits: list[tuple[int, int, str]] | None = None,
                exact: bool = False) -> tuple[str, list[str]]:
    """Вернуть оригиналы вместо тегов.

    mode="canonical"  — по каждому тегу подставляется каноничная форма
                        (для ответа модели: там другой порядок и состав тегов).
    mode="sequential" — по журналу вхождений, символ-в-символ
                        (для восстановления нашего же замаскированного файла).

    `state` — общий словарь позиций для документов из нескольких фрагментов.
    Без него каждый вызов начинал бы журнал заново и подставлял в каждую
    ячейку первое вхождение тега.
    """
    unknown: list[str] = []
    if mode == "sequential":
        if state is None:
            state = {}
        if "queue" not in state:
            queue: dict[str, list[str]] = defaultdict(list)
            for occ in vault.occurrences:
                queue[occ["tag"]].append(occ["original"])
            state["queue"] = queue
            state["pos"] = defaultdict(int)
        queue, pos = state["queue"], state["pos"]

        def repl(m: re.Match) -> str:
            k = tag_key(m.group("label"), m.group("n"))
            scope = vault.meta.get("tag_scope_v1")
            if scope is not None and (m.group("scope") or "").casefold() != scope.casefold():
                unknown.append(k + ":scope")
                return m.group(0)
            if scope is None and m.group("scope") is not None:
                unknown.append(k + ":foreign-scope")
                return m.group(0)
            items = queue.get(k)
            if items and pos[k] < len(items):
                val = items[pos[k]]
                pos[k] += 1
                return val
            ent = vault.entities.get(k)
            if ent:
                return ent.nominative or ent.canonical
            unknown.append(k)
            return m.group(0)
    else:
        def repl(m: re.Match) -> str:
            k = tag_key(m.group("label"), m.group("n"))
            scope = vault.meta.get("tag_scope_v1")
            if scope is not None and (m.group("scope") or "").casefold() != scope.casefold():
                unknown.append(k + ":scope")
                return m.group(0)
            if scope is None and m.group("scope") is not None:
                unknown.append(k + ":foreign-scope")
                return m.group(0)
            ent = vault.entities.get(k)
            if ent is None:
                unknown.append(k)
                return m.group(0)
            return ent.nominative or ent.canonical

    def record(m):
        value = repl(m)
        if edits is not None and value != m.group(0):
            edits.append((m.start(), m.end(), value))
        return value

    if exact:
        # Only for a bound sequential export: do not absorb surrounding quotes,
        # Markdown decorations or whitespace via the tolerant response parser.
        if mode != "sequential":
            raise ValueError("Точный разбор доступен только для sequential")
        parts = []
        cursor = 0
        for m in STRICT_TAG_RE.finditer(text):
            parsed = TAG_RE.fullmatch(m.group(0))
            if parsed is None:
                raise ValueError("Некорректный тег в исходном экспорте")
            value = repl(parsed)
            if edits is not None and value != m.group(0):
                edits.append((m.start(), m.end(), value))
            parts.extend((text[cursor:m.start()], value))
            cursor = m.end()
        parts.append(text[cursor:])
        return "".join(parts), unknown
    return TAG_RE.sub(record, text), unknown

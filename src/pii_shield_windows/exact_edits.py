"""Точные правки GUI из сохранённого журнала, без эвристики совпадений."""
from collections import defaultdict,deque
from pii_shield.tags import STRICT_TAG_RE,TAG_RE,tag_key
from .engine import EngineIssue


def mask_edits(original,masked,vault):
    from .formatted_export import _check_exact_roundtrip
    _check_exact_roundtrip(original,masked,vault)
    queues=defaultdict(deque)
    for item in vault.occurrences:
        queues[item["tag"]].append(item["original"])
    result=[]
    for old,new in zip(original,masked):
        plan=[]
        shift=0
        pos=0
        for match in STRICT_TAG_RE.finditer(new):
            parsed=TAG_RE.fullmatch(match.group())
            key=tag_key(parsed.group("label"),parsed.group("n"))
            if not queues[key] or match.group()!=vault.rendered(key):
                raise EngineIssue("Не подтверждён псевдоним точной правки.")
            original_value=queues[key].popleft()
            a=match.start()+shift
            b=a+len(original_value)
            if not pos<=a<b<=len(old) or old[a:b]!=original_value:
                raise EngineIssue("Не подтверждены границы точной правки.")
            plan.append((a,b,match.group()))
            shift+=len(original_value)-len(match.group())
            pos=b
        rendered=[]
        pos=0
        for a,b,value in plan:
            rendered.extend((old[pos:a],value))
            pos=b
        rendered.append(old[pos:])
        if "".join(rendered)!=new:
            raise EngineIssue("Точные правки не соответствуют маске.")
        result.append(plan)
    if any(queues.values()):
        raise EngineIssue("Не учтены вхождения в точных правках.")
    return result



def unmasked_source_spans(original, masked, vault, spans):
    """Точное отображение новых, ещё не скрытых фрагментов в оригинал."""
    from bisect import bisect_right
    plan = mask_edits([original], [masked], vault)[0]
    intervals = []
    old_pos = new_pos = 0
    for a, b, token in plan:
        length = a - old_pos
        intervals.append((new_pos, new_pos + length, old_pos))
        new_pos += length + len(token)
        old_pos = b
    intervals.append((new_pos, len(masked), old_pos))
    starts = [x for x, _, _ in intervals]
    requested = []
    for a, b in spans:
        i = bisect_right(starts, a) - 1
        if i < 0:
            raise EngineIssue("Не подтверждены исходные границы выделения.")
        x, y, z = intervals[i]
        if not x <= a < b <= y:
            raise EngineIssue("Выделение пересекает существующий псевдоним.")
        lo, hi = z + a - x, z + b - x
        if original[lo:hi] != masked[a:b]:
            raise EngineIssue("Не подтверждены исходные границы выделения.")
        requested.append((lo, hi))
    if not requested:
        raise EngineIssue("Подозрительный фрагмент не найден. Повторите проверку.")
    return requested


def validate_docx_selection(record, effective, spans):
    """Не допускаем новых замен через границы исходных единиц Word."""
    from bisect import bisect_right
    from pii_shield import Vault
    from .engine import fingerprint, read_document_bytes

    units = record.get("units")
    original = record["text"]
    if (not isinstance(units, list) or not units
            or not all(isinstance(unit, str) for unit in units)
            or "\n".join(units) != original):
        raise EngineIssue("Не подтверждены исходные абзацы и ячейки DOCX.")
    if fingerprint(read_document_bytes(record["path"])) != record["sha256"]:
        raise EngineIssue("DOCX изменился после проверки.")
    requested = unmasked_source_spans(
        original, effective["masked"], Vault.from_dict(effective["vault"]), spans)
    starts = []
    pos = 0
    for unit in units:
        starts.append(pos)
        pos += len(unit) + 1
    for a, b in requested:
        i = bisect_right(starts, a) - 1
        if i < 0 or not starts[i] <= a < b <= starts[i] + len(units[i]):
            raise EngineIssue("Выделение пересекает границу абзаца или ячейки DOCX. "
                              "Выделите только нужное значение. "
                              "Прежние соответствия не изменены.")

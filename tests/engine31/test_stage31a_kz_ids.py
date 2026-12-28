# -*- coding: utf-8 -*-
"""KZ-02A1: контроль исходного oracle, контекста и обратимости."""
import re
import hashlib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from pii_shield.masker import MaskConfig, find_spans, mask_text, mask_units, verify, verify_units, unmask_text
from pii_shield.detectors import iin_check_digit
from pii_shield.pipeline import mask_document, unmask_document
from pii_shield.vault import Vault

ROOT = Path(__file__).resolve().parent
MARK = re.compile(r"\[\[([A-Z]+)(?:@([a-z]+))?\|(.+?)\]\]")
IDS = {"K11","K12","K13","K14","K15","K16","K17","K18","K19","K20","K45",
       "K47","K50","K51","K52","K53","K54","K55","K59",
       "H01","H02","H03","H04","H05","H06","H15","H16"}


def corpus(ids):
    for name in ("cases.tsv", "holdout.tsv"):
        raw = (ROOT / "docs" / "kz02a" / name).read_bytes()
        expected_hash = {
            "cases.tsv": "7848d661e20cb963418b6e805bbbcce462efa886e3a2778260c5d4d0bbbad28d",
            "holdout.tsv": "efb71c631abd347b1b4afec8d76d5fdb6b5938752cbcd85e9b7100889621eb3a",
        }[name]
        if hashlib.sha256(raw).hexdigest() != expected_hash:
            raise ValueError("Изменён зафиксированный oracle: " + name)
        for line in raw.decode("utf-8").splitlines():
            case, mode, annotated = line.split("\t", 2)
            if case not in ids:
                continue
            annotated = annotated.replace("\\n", "\n").replace("\\u200b", "\u200b")
            text, gold, pos = "", [], 0
            for match in MARK.finditer(annotated):
                text += annotated[pos:match.start()]
                start = len(text)
                text += match[3]
                gold.append((start, len(text), match[1], match[2]))
                pos = match.end()
            yield case, mode, text + annotated[pos:], gold


def assert_targeted_review(test, case, text, gold, result, findings):
    """R: только точный тип/диапазон или целевой остаток в текущем тексте."""
    spans = sorted(result.spans, key=lambda s: s.start)
    expected = {g[:3] for g in gold}
    observed = {(s.start, s.end, s.label) for s in spans}
    test.assertEqual(len(spans), len(observed), case)
    test.assertTrue(observed <= expected, (case, "лишняя или частичная замена", observed - expected))
    journal = result.vault.occurrences
    test.assertEqual(len(journal), len(spans), case)
    edits, parts, cursor = [], [], 0
    for s, occ in zip(spans, journal):
        test.assertTrue(cursor <= s.start < s.end <= len(text), case)
        test.assertEqual(occ["original"], text[s.start:s.end], case)
        tag = result.vault.rendered(occ["tag"])
        parts.extend((text[cursor:s.start], tag))
        edits.append((s.start, s.end, tag))
        cursor = s.end
    parts.append(text[cursor:])
    test.assertEqual("".join(parts), result.text, case)
    unresolved = []
    for a,b,label,_ in gold:
        if (a,b,label) in observed:
            continue
        test.assertFalse(any(s.start < b and a < s.end for s in spans), case)
        shift = sum(len(tag)-(y-x) for x,y,tag in edits if y <= a)
        pos, end = a+shift, b+shift
        test.assertEqual(result.text[pos:end], text[a:b], case)
        if case == "K51":
            matches = [f for f in findings if f.kind == "paranoid:long-digit-run"
                       and f.position == pos and f.end == end and f.value == text[a:b]]
        elif label in ("IIN", "BIN"):
            matches = [f for f in findings if f.kind == "KZ_ID_UNRESOLVED"
                       and f.position == pos and f.value.startswith(label + ":")
                       and not f.replaceable]
        elif label == "ORG":
            matches = [f for f in findings if f.kind == "KZ_ORG_UNRESOLVED"
                       and f.position == pos and not f.replaceable]
        else:
            matches = []
        test.assertTrue(matches, (case, "нет целевого остатка", label, pos))
        unresolved.append((pos,end,label))
    return unresolved


class KzIdTests(unittest.TestCase):
    def test_exact_oracle(self):
        seen = set()
        for case, mode, text, gold in corpus(IDS):
            seen.add(case)
            with self.subTest(case=case):
                result = mask_text(text)
                spans = [(s.start,s.end,s.label) for s in result.spans]
                if mode != "R":
                    self.assertEqual(spans, [g[:3] for g in gold])
                    self.assertFalse(verify(result.text))
                else:
                    findings = verify(result.text)
                    unresolved = assert_targeted_review(self, case, text, gold, result, findings)
                    if unresolved:
                        from pii_shield.masker import assert_clean, LeakGuardError
                        with self.assertRaises(LeakGuardError):
                            assert_clean(result.text)
                    else:
                        self.assertFalse(findings)
                self.assertEqual(unmask_text(result.text,result.vault,"sequential",exact=True),(text,[]))
                groups = {}
                for g,occ in zip(gold,result.vault.occurrences):
                    if g[3]:
                        groups.setdefault(g[3],set()).add(occ["tag"])
                self.assertTrue(all(len(tags)==1 for tags in groups.values()))
        self.assertEqual(seen, IDS)

    def test_context_and_residual(self):
        units = ["000 000 000 009","000040000009","42"]
        ctx = ["ЖСН:","БСН","Сумма"]
        masked,vault,spans = mask_units(units,contexts=ctx)
        self.assertEqual([s.label for s in spans],["IIN","BIN"])
        self.assertEqual(masked[2],units[2])
        self.assertFalse(verify_units(masked,contexts=ctx))
        self.assertTrue(verify_units(units,contexts=ctx))
        disabled = MaskConfig().disable("IIN","BIN")
        self.assertTrue(verify("ИИН: 000 000 000 009",disabled,paranoid=False))
        self.assertTrue(verify("БИН: 000040000009",MaskConfig(allowlist=["000040000009"]),paranoid=False))
        self.assertFalse(find_spans("ИИН: 000000000009",boundaries=(10,)))
        self.assertTrue(verify("ИИН: 000000000009",boundaries=(10,)))

    def test_scoped_encrypted_file(self):
        import secrets
        password = secrets.token_urlsafe(24)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            src, dst, vpath, restored = [root/n for n in ("in.txt","out.txt","map.json","back.txt")]
            text = "ИИН: 000000000009; БИН: 000040000009"
            src.write_text(text,encoding="utf-8")
            report = mask_document(src,out=dst,vault_path=vpath,passphrase=password)
            self.assertTrue(report.clean)
            before = vpath.read_bytes()
            v = Vault.load(vpath,password)
            self.assertEqual(set(v.stats()),{"IIN","BIN"})
            for mode in ("canonical","sequential"):
                written, unknown = unmask_document(dst,vpath,out=restored,mode=mode,passphrase=password)
                self.assertFalse(unknown)
                self.assertEqual(written.read_text(encoding="utf-8"),text)
                self.assertEqual(vpath.read_bytes(),before)
            with self.assertRaises(ValueError):
                unmask_document(dst,vpath,out=vpath,passphrase=password)
            self.assertEqual(vpath.read_bytes(),before)
            foreign = v.rendered("IIN_1").replace(v.meta["tag_scope_v1"],"f"*24)
            self.assertTrue(unmask_text(foreign,v,"canonical")[1])

    def test_checksum_math_not_identity(self):
        self.assertEqual(iin_check_digit("00000000000"),0)
        self.assertEqual(iin_check_digit("00000000001"),0)
        self.assertEqual(iin_check_digit("00000000010"),1)
        self.assertIsNone(iin_check_digit("00000000281"))
        with self.assertRaises(ValueError):
            iin_check_digit("0000000000X")

    def test_table_csv_and_xlsx(self):
        import csv
        import secrets
        from openpyxl import Workbook
        from pii_shield.documents import open_document
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            password = secrets.token_urlsafe(24)
            rows = [["ЖСН","БСН","Сумма"],["000 000 000 009","000040000009","42"]]
            for ext in (".csv",".xlsx"):
                src, dst, back = [root/(name+ext) for name in ("in","out","back")]
                if ext == ".csv":
                    with src.open("w",encoding="utf-8",newline="") as stream:
                        csv.writer(stream).writerows(rows)
                else:
                    book = Workbook()
                    for row in rows:
                        book.active.append(row)
                    book.save(src)
                vpath = root/("map"+ext+".json")
                report = mask_document(src,out=dst,vault_path=vpath,passphrase=password)
                self.assertEqual(set(report.vault.stats()),{"IIN","BIN"})
                # Старый аудит формата остаётся fail-closed; не выдаём clean.
                self.assertFalse(report.clean)
                self.assertFalse(any(f.kind in ("IIN","BIN","KZ_ID_UNRESOLVED") for f in report.residual))
                self.assertEqual(open_document(dst).read_units()[-1],"42")
                unmask_document(dst,vpath,out=back,passphrase=password)
                self.assertEqual(open_document(back).read_units(),open_document(src).read_units())

    def test_tag_styles_and_legacy(self):
        from pii_shield.tags import make_tag
        for style in ("hash","bracket","angle"):
            result = mask_text("ИИН: 000000000009",cfg=MaskConfig(style=style))
            self.assertIn(make_tag("IIN",1,style),result.text)
            self.assertEqual(unmask_text(result.text,result.vault,"sequential",exact=True),
                             ("ИИН: 000000000009",[]))
        old = Vault()
        tag = old.assign("INN","0000000001")
        self.assertEqual(unmask_text(tag,old,"sequential"),("0000000001",[]))

    def test_release_targeted_residual_and_offsets(self):
        from pii_shield.masker import assert_clean, LeakGuardError
        text = ("EMAIL: synthetic@example.invalid; ИИН: 000000X00009; "
                "БИН: 000040000009; ЖСН: 000000Y00008")
        gold = []
        for value,label in (("synthetic@example.invalid","EMAIL"),("000000X00009","IIN"),
                            ("000040000009","BIN"),("000000Y00008","IIN")):
            start = text.index(value)
            gold.append((start,start+len(value),label,None))
        result = mask_text(text)
        self.assertEqual([s.label for s in result.spans],["EMAIL","BIN"])
        findings = verify(result.text,paranoid=False)
        unresolved = assert_targeted_review(self,"release-neighbours",text,gold,result,findings)
        self.assertEqual(len(unresolved),2)
        self.assertEqual([f.position for f in findings if f.kind=="KZ_ID_UNRESOLVED"],
                         [a for a,_,_ in unresolved])
        with self.assertRaises(LeakGuardError):
            assert_clean(result.text,paranoid=False)
        self.assertEqual(unmask_text(result.text,result.vault,"sequential",exact=True),(text,[]))

    def test_release_oracle_rejects_unrelated_finding_and_wrong_type(self):
        from types import SimpleNamespace
        from pii_shield.detectors import Span
        from pii_shield.masker import Finding
        text = "ИИН: 000000X00009; email"
        gold = [(5,17,"IIN",None)]
        # Никакой продуктовой подмены: отрицательные проверки самого oracle.
        empty = SimpleNamespace(text=text,spans=[],vault=SimpleNamespace(occurrences=[]))
        with self.assertRaises(AssertionError):
            assert_targeted_review(self,"oracle",text,gold,empty,[Finding("EMAIL","email",19)])
        with self.assertRaises(AssertionError):
            assert_targeted_review(self,"oracle",text,gold,empty,
                                   [Finding("KZ_ID_UNRESOLVED","BIN: требуется проверка",5)])
        wrong = SimpleNamespace(text=text,spans=[Span(5,17,"PHONE",text[5:17])],vault=empty.vault)
        with self.assertRaises(AssertionError):
            assert_targeted_review(self,"oracle",text,gold,wrong,[])
        good = Finding("KZ_ID_UNRESOLVED","IIN: требуется проверка",5)
        self.assertEqual(assert_targeted_review(self,"oracle",text,gold,empty,[good]),[(5,17,"IIN")])

    def test_release_k52_contract_dates(self):
        from pii_shield.masker import assert_clean
        # Используем исходный отрицательный K52, а не изменённый oracle.
        rows = list(corpus({"K52"}))
        self.assertEqual(len(rows), 1)
        ident, mode, original, gold = rows[0]
        self.assertEqual((ident, mode, gold), ("K52", "N", []))
        cases = (
            (original, ("01.01.2026",)),
            ("Срок действия договора: до 31.12.2026.", ("31.12.2026",)),
            ("Срок действия договора с 01.01.2026 по 31.12.2026.",
             ("01.01.2026", "31.12.2026")),
        )
        for text, values in cases:
            with self.subTest(text=text):
                self.assertEqual(find_spans(text), [])
                self.assertEqual(verify(text), [])
                assert_clean(text)
                result = mask_text(text)
                self.assertEqual(result.text, text)
                self.assertEqual(result.spans, [])
                self.assertEqual(result.vault.occurrences, [])
                for mode in ("canonical", "sequential"):
                    self.assertEqual(unmask_text(result.text, result.vault, mode, exact=(mode == "sequential")),
                                     (text, []))
                # Опциональная защита всех дат остаётся доступной.
                cfg = MaskConfig().enable("DATE")
                expected = [(text.index(value), text.index(value)+len(value), "DATE")
                            for value in values]
                self.assertEqual([(s.start,s.end,s.label) for s in find_spans(text,cfg)], expected)
                selected = mask_text(text,cfg=cfg)
                self.assertEqual([(s.start,s.end,s.label) for s in selected.spans], expected)
                self.assertEqual(verify(selected.text,cfg), [])
                for mode in ("canonical","sequential"):
                    self.assertEqual(unmask_text(selected.text,selected.vault,mode,exact=(mode == "sequential")),
                                     (text,[]))

    def test_release_k52_sensitive_dates(self):
        from pii_shield.masker import assert_clean, LeakGuardError
        cases = (
            ("Срок действия паспорта до 02.02.2030.", (("02.02.2030","DOCDATE"),)),
            ("Срок действия лицензии до 03.03.2031.", (("03.03.2031","DOCDATE"),)),
            ("Срок действия удостоверения до 04.04.2032.", (("04.04.2032","DOCDATE"),)),
            ("Срок действия: 05.05.2033.", (("05.05.2033","DOCDATE"),)),
            ("Паспорт действителен до 06.06.2034.", (("06.06.2034","DOCDATE"),)),
            ("Дата выдачи 07.07.2020.", (("07.07.2020","DOCDATE"),)),
            ("issued 08.08.2020.", (("08.08.2020","DOCDATE"),)),
            ("Документ зарегистрирован 09.09.2020.", (("09.09.2020","DOCDATE"),)),
            ("Дата рождения 10.10.1985.", (("10.10.1985","BIRTHDATE"),)),
            ("12.03.1985 г.р.", (("12.03.1985","BIRTHDATE"),)),
            ("Паспорт выдан 02.02.2020; срок действия договора 01.01.2026.",
             (("02.02.2020","DOCDATE"),)),
            ("Срок действия договора 01.01.2026; паспорт выдан 02.02.2020.",
             (("02.02.2020","DOCDATE"),)),
            ("Срок действия договора; дата выдачи паспорта 02.02.2020.",
             (("02.02.2020","DOCDATE"),)),
            ("Срок действия договора 01.01.2026; срок действия паспорта до 02.02.2030.",
             (("02.02.2030","DOCDATE"),)),
        )
        for text, values in cases:
            with self.subTest(text=text):
                expected = [(text.index(value), text.index(value)+len(value), label)
                            for value,label in values]
                self.assertEqual([(s.start,s.end,s.label) for s in find_spans(text)], expected)
                findings = verify(text)
                for a,b,label in expected:
                    self.assertTrue(any(f.kind == label and f.position == a and f.end == b
                                        for f in findings), (text,label,a,b))
                with self.assertRaises(LeakGuardError):
                    assert_clean(text)
                result = mask_text(text)
                self.assertEqual([(s.start,s.end,s.label) for s in result.spans], expected)
                wanted = text
                for (a,b,_),occ in reversed(list(zip(expected,result.vault.occurrences))):
                    self.assertEqual(occ["original"],text[a:b])
                    wanted = wanted[:a]+result.vault.rendered(occ["tag"])+wanted[b:]
                self.assertEqual(result.text,wanted)
                self.assertEqual(verify(result.text),[])
                assert_clean(result.text)
                for mode in ("canonical","sequential"):
                    self.assertEqual(unmask_text(result.text,result.vault,mode,exact=(mode == "sequential")),(text,[]))

"""Этап 20.1–20.2: строгий исходный контур, только синтетика."""
import copy
import contextlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from PySide6.QtWidgets import QApplication
from pii_shield import Vault
from pii_shield_windows.engine import (
    ScopedDocsMaskedProbe, EngineIssue, SourceAlreadyMasked, fingerprint,
    load_document, )
from legacy_adapter_fixtures import STAGE29C_SCOPED_ADAPTER, install

def setUpModule():
    install()

from pii_shield_windows.token_restore import source_token_spans
from pii_shield_windows.manual_review import effective_analysis, set_decision, _candidate_spans
from pii_shield_windows.formatted_export import _check_exact_roundtrip, _saved_masked_units
from pii_shield_windows.delivery import prepare_masked, save_local_delivery
from pii_shield_windows.portable import PortableStore
from test_v19_009_full_cycle import make_file

IP = "192.0.2.123"  # RFC 5737
RAW = "IP " + IP + "; IP " + IP + "; альфа"

def paste(text):
    return {"text":text,"sha256":fingerprint(text.encode()),"format":".paste","path":""}


class Stage20Restoration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_source_guard_distinguishes_real_labels_and_tokens(self):
        engine = ScopedDocsMaskedProbe()
        for label,value in (("IP",IP),("INN","0"*10),("OGRN","0"*13),
                            ("ACCOUNT","0"*20),("CARD","0"*16),
                            ("PHONE","0"*10),("SNILS","000-000-000 00")):
            for sep in (" ",": ","-","_",""):
                with self.subTest(label=label,sep=sep):
                    raw = label+sep+value
                    self.assertFalse(source_token_spans(raw))
                    analysis = engine.scan("synthetic",paste(raw))
                    self.assertTrue(analysis["entities"] or analysis["residual"])
                    if analysis["entities"]:
                        restored = engine.restore("synthetic",dict(analysis,source_text=raw),"",mode="original")
                        self.assertEqual(restored["restored"],raw)
                        self.assertTrue(restored["substitutions_ok"])
                    self.assertFalse(analysis["export_allowed"])
        token = engine.scan("synthetic",paste("IP "+IP))["entities"][0]["token"]
        for raw in (token,"#IP_1#","[[IP_1]]","<IP_1>","# IP_1 #",
                    token[:-1],token.replace("~p","~P")):
            with self.subTest(tag=raw):
                self.assertTrue(source_token_spans(raw))
                with self.assertRaises(SourceAlreadyMasked):
                    engine.scan("other",paste(raw))
        self.assertEqual(_candidate_spans("IP "+IP,"manual:selection",IP),[(3,14)])
        self.assertFalse(_candidate_spans(token,"manual:selection",token))

    def test_original_all_formats_exact_after_manual_edit_and_backup(self):
        for suffix in (".paste",".txt",".md",".csv",".docx",".xlsx",".pdf"):
            with self.subTest(suffix=suffix), tempfile.TemporaryDirectory() as folder, contextlib.ExitStack() as stack:
                for name in ("socket.socket.connect","socket.create_connection","socket.getaddrinfo","socket.socket.send"):
                    stack.enter_context(patch(name,side_effect=AssertionError("network")))
                root = Path(folder)
                engine = ScopedDocsMaskedProbe()
                store = PortableStore(root/"vault","synthetic-password")
                key = store.add_project("Синтетика")
                original = None
                if suffix==".paste":
                    source = paste(RAW)
                else:
                    path = root/("source"+suffix)
                    make_file(path,RAW)
                    original = path.read_bytes()
                    source = load_document(path)
                project = {"id":key,"name":"Синтетика","source":source,
                           "analysis":engine.scan(key,source)}
                base = copy.deepcopy(project["analysis"])
                project = set_decision(project,{"kind":"manual:selection","value":"альфа"},"mask")
                effective,_ = effective_analysis(project)
                self.assertEqual(project["analysis"],base)
                self.assertNotIn(IP,effective["masked"])
                self.assertNotIn("альфа",effective["masked"])
                self.assertEqual(sum(e["count"] for e in effective["entities"] if e["label"]=="IP"),2)
                vault = Vault.from_dict(effective["vault"])
                _check_exact_roundtrip([source["text"]],[effective["masked"]],vault)
                if source.get("units") is not None:
                    units = _saved_masked_units(source["units"],effective["masked"],vault)
                    _check_exact_roundtrip(source["units"],units,vault)
                report = engine.restore(key,dict(effective,source_text=source["text"]),"",mode="original")
                self.assertTrue(report["substitutions_ok"])
                self.assertEqual(report["restored"],source["text"])
                self.assertEqual(report["token_occurrences"],3)
                self.assertFalse(report["export_allowed"])
                # New answer: canonical substitution of only the named entities.
                ip_token = next(e["token"] for e in effective["entities"] if e["label"]=="IP")
                answer = paste("IP "+ip_token+"; IP "+ip_token)
                report = engine.restore(key,effective,answer["text"])
                self.assertTrue(report["substitutions_ok"])
                self.assertEqual(report["restored"],"IP "+IP+"; IP "+IP)
                self.assertEqual(report["token_occurrences"],2)
                self.assertTrue(report["unused_tokens"])
                project.update(answer=answer,restoration=report)
                store.mutate(lambda state:state["projects"].__setitem__(0,project))
                archive = root/"archive.pii"
                store.backup(archive)
                self.assertNotIn(IP.encode(),archive.read_bytes())
                migrated = PortableStore(root/"other-vault","other-synthetic-password")
                migrated.restore_backup(archive,archive_password="synthetic-password")
                current = migrated.current()
                self.assertEqual(current,store.current())
                with patch.object(engine,"scan",side_effect=AssertionError("rescan")):
                    final = root/"restored.txt"
                    save_local_delivery(current,engine,final,migrated.root,restored=True)
                    self.assertIn("IP "+IP+"; IP "+IP,final.read_text(encoding="utf-8"))
                    effective2,_ = effective_analysis(current)
                    self.assertEqual(effective2["vault"],effective["vault"])
                    self.assertEqual(engine.restore(key,dict(effective2,source_text=source["text"]),"",mode="original")["restored"],source["text"])
                if original is not None:
                    self.assertEqual(path.read_bytes(),original)

    def test_sequential_missing_or_excess_occurrences_cannot_pass(self):
        engine = ScopedDocsMaskedProbe()
        source = paste("IP "+IP+"; IP "+IP)
        analysis = engine.scan("synthetic",source)
        tag = analysis["entities"][0]["token"]
        for mask in (analysis["masked"]+" "+tag,analysis["masked"].replace(tag,"",1)):
            with self.subTest(mask=mask):
                report = engine.restore("synthetic",dict(analysis,masked=mask,source_text=source["text"]),"",mode="original")
                self.assertFalse(report["substitutions_ok"])
                self.assertTrue(report["issues"])
                self.assertFalse(report["export_allowed"])
        report = engine.restore("synthetic",dict(analysis,masked=analysis["masked"]+" "+tag,source_text=source["text"]),"",mode="original")
        self.assertEqual(report["restored"].count(IP),2)
        self.assertIn(tag,report["restored"])

    def test_stage29c_saved_project_restores_without_rescan(self):
        engine = ScopedDocsMaskedProbe()
        source = paste("Почта sample@example.test; альфа")
        analysis = engine.scan("old",source)
        old_sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        analysis["vault"]["meta"].update(adapter=STAGE29C_SCOPED_ADAPTER,engine_commit=old_sha)
        analysis.update(engine_adapter=STAGE29C_SCOPED_ADAPTER,engine_commit=old_sha)
        p = {"id":"old","source":source,"analysis":analysis}
        p = set_decision(p,{"kind":"manual:selection","value":"альфа"},"mask")
        effective,_ = effective_analysis(p)
        before = copy.deepcopy(p)
        with patch.object(engine,"scan",side_effect=AssertionError("historical rescan")):
            delivery = prepare_masked(p,engine)
            self.assertFalse(delivery.external_allowed)
            self.assertEqual(delivery.text,effective["masked"])
            self.assertEqual(engine.restore("old",dict(effective,source_text=source["text"]),"",mode="original")["restored"],source["text"])
            for entity in effective["entities"]:
                result = engine.restore("old",effective,entity["token"])
                self.assertTrue(result["substitutions_ok"])
                self.assertEqual(result["restored"],entity["value"])
        self.assertEqual(p,before)

"""Интеграция многострочного адреса и предыдущей версии проекта."""
import copy
import unittest
from unittest.mock import patch
from PySide6.QtWidgets import QApplication
from pii_shield_windows.engine import (ScopedDocsMaskedProbe,SCOPED_ADAPTER,fingerprint)
from legacy_adapter_fixtures import STAGE24_27_SCOPED_ADAPTER, install

def setUpModule():
    install()

from pii_shield_windows.manual_review import effective_analysis,set_decision
from pii_shield_windows.delivery import prepare_masked


def paste(text):
    return {"text":text,"sha256":fingerprint(text.encode()),"format":".paste","path":""}


class UpdatedEngine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=QApplication.instance() or QApplication([])

    def test_multiline_address_and_exact_roundtrip(self):
        engine=ScopedDocsMaskedProbe()
        raw="Юридический адрес: 000000, г. Тестоград,\nул. Примерная, д. 10, оф. 12\nПочта: sample@example.test"
        src=paste(raw)
        a=engine.scan("p",src)
        self.assertEqual(a["vault"]["meta"]["adapter"],SCOPED_ADAPTER)
        self.assertNotIn("Примерная",a["masked"])
        self.assertNotIn("sample@example.test",a["masked"])
        restored=engine.restore("p",{**a,"source_text":raw},a["masked"],mode="original")
        self.assertTrue(restored["substitutions_ok"])
        self.assertEqual(restored["restored"],raw)

    def test_legacy_stage24_27_manual_token_unchanged(self):
        engine=ScopedDocsMaskedProbe()
        src=paste("Почта: sample@example.test. альфа")
        a=engine.scan("p",src)
        old="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        a["vault"]["meta"].update(adapter=STAGE24_27_SCOPED_ADAPTER,engine_commit=old)
        a.update(engine_adapter=STAGE24_27_SCOPED_ADAPTER,engine_commit=old)
        p=set_decision({"id":"p","source":src,"analysis":a},
                       {"kind":"manual:selection","value":"альфа"},"mask")
        effective,_=effective_analysis(p)
        token=next(e["token"] for e in effective["entities"] if e.get("manual"))
        before=copy.deepcopy(p)
        with patch.object(engine,"scan",side_effect=AssertionError("rescan")):
            delivery=prepare_masked(p,engine)
            self.assertFalse(delivery.external_allowed)
            self.assertEqual(delivery.text,effective["masked"])
            self.assertEqual(engine.restore("p",effective,token)["restored"],"альфа")
        self.assertEqual(p,before)

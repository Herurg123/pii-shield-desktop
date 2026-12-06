"""19.08: локальный контур и совместимость Stage 27, синтетика."""
import contextlib
import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from PySide6.QtWidgets import QApplication
from pii_shield_windows.engine import (ScopedDocsMaskedProbe, SCOPED_ADAPTER, fingerprint)
from legacy_adapter_fixtures import STAGE27_SCOPED_ADAPTER, STAGE29E_ADAPTER, STAGE29E_SCOPED_ADAPTER, install

def setUpModule():
    install()

from pii_shield_windows.manual_review import effective_analysis, set_decision
from pii_shield_windows.delivery import prepare_masked, save_masked_delivery, save_local_delivery
from pii_shield_windows.portable import PortableStore


def paste(text):
    return {"text": text, "sha256": fingerprint(text.encode("utf-8")), "format": ".paste", "path": ""}


class EngineIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.engine = ScopedDocsMaskedProbe()

    def tearDown(self):
        self.temp.cleanup()

    def test_old_stage27_scope_and_manual_registry_no_rescan(self):
        src = paste("Почта: sample@example.test. альфа")
        a = self.engine.scan("p", src)
        old = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        a["vault"]["meta"].update(adapter=STAGE27_SCOPED_ADAPTER, engine_commit=old)
        a.update(engine_adapter=STAGE27_SCOPED_ADAPTER, engine_commit=old)
        p = {"id": "p", "source": src, "analysis": a}
        p = set_decision(p, {"kind": "manual:selection", "value": "альфа"}, "mask")
        effective, _ = effective_analysis(p)
        token = next(e["token"] for e in effective["entities"] if e.get("manual"))
        before = copy.deepcopy(p)
        with patch.object(self.engine, "scan", side_effect=AssertionError("rescan")):
            delivery = prepare_masked(p, self.engine)
            self.assertFalse(delivery.eligible)
            self.assertFalse(delivery.external_allowed)
            self.assertEqual(delivery.text, effective["masked"])
            self.assertEqual(self.engine.restore("p", effective, token)["restored"], "альфа")
            save_local_delivery(p, self.engine, self.root / "old.txt", self.root / "vault", restored=False)
        self.assertEqual(p, before)

    def test_new_engine_local_cycle_no_network(self):
        with contextlib.ExitStack() as stack:
            for name in ("socket.socket.connect", "socket.socket.connect_ex", "socket.create_connection",
                         "socket.getaddrinfo", "socket.socket.send", "socket.socket.sendall", "socket.socket.sendto"):
                stack.enter_context(patch(name, side_effect=AssertionError("Unexpected network")))
            from pii_shield import llm
            stack.enter_context(patch.object(llm, "send", side_effect=AssertionError("Unexpected LLM")))
            store = PortableStore(self.root / "vault", "synthetic-password")
            key = store.add_project("Синтетика")
            src = paste("Почта: sample@example.test")
            a = self.engine.scan(key, src)
            self.assertEqual(a["vault"]["meta"]["adapter"], SCOPED_ADAPTER)
            self.assertEqual(a["vault"]["meta"]["engine_commit"], "sha256:6b21a64e9f6d19e8464d34ad20be3159e0142babdec3ae1f691b794412608b14")
            p = {"id": key, "name": "Синтетика", "source": src, "analysis": a}
            store.mutate(lambda s: s["projects"].__setitem__(0, p))
            delivery = prepare_masked(store.current(), self.engine)
            save_masked_delivery(store.current(), self.engine, self.root / "mask.txt", store.root, delivery)
            self.assertNotIn("sample@example.test", (self.root / "mask.txt").read_text(encoding="utf-8"))
            token = a["entities"][0]["token"]
            self.assertEqual(self.engine.restore(key, a, token)["restored"], "sample@example.test")

    def test_stage29e_project_restores_without_rescan_and_keeps_strict_guard(self):
        from pii_shield_windows.engine import CURRENT_ADAPTERS
        from pii_shield_windows.manual_review import legacy_token_guard
        src = paste("Почта: sample@example.test. альфа")
        store = PortableStore(self.root / "stage29e", "synthetic-password")
        key = store.add_project("Синтетика")
        a = self.engine.scan(key, src)
        old = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        a["vault"]["meta"].update(adapter=STAGE29E_SCOPED_ADAPTER, engine_commit=old)
        a.update(engine_adapter=STAGE29E_SCOPED_ADAPTER, engine_commit=old)
        p = {"id": key, "name": "Синтетика", "source": src, "analysis": a}
        p = set_decision(p, {"kind": "manual:selection", "value": "альфа"}, "mask")
        store.mutate(lambda state: state["projects"].__setitem__(0, p))
        before = store.snapshot()
        reopened = PortableStore(store.root, "synthetic-password")
        self.assertNotIn(STAGE29E_ADAPTER, CURRENT_ADAPTERS)
        self.assertNotIn(STAGE29E_SCOPED_ADAPTER, CURRENT_ADAPTERS)
        self.assertFalse(legacy_token_guard(reopened.current()))
        with patch.object(self.engine, "scan", side_effect=AssertionError("rescan")):
            effective, _ = effective_analysis(reopened.current())
            delivery = prepare_masked(reopened.current(), self.engine)
            self.assertFalse(delivery.eligible)
            self.assertFalse(delivery.external_allowed)
            self.assertEqual(delivery.text, effective["masked"])
            self.assertEqual(self.engine.restore(key, effective, effective["masked"], mode="original")["restored"], src["text"])
        self.assertEqual(reopened.snapshot(), before)

    def test_selftest_expected_engine_matches_snapshot_manifest(self):
        import json
        from pii_shield_windows.__main__ import SELFTEST_ENGINE_COMMIT
        manifest = Path(__file__).resolve().parents[1] / "docs" / "ENGINE_SNAPSHOT.json"
        expected = json.loads(manifest.read_text(encoding="utf-8"))["engine_identity"]
        self.assertEqual(SELFTEST_ENGINE_COMMIT, expected)
        self.assertEqual(self.engine.engine_commit, expected)

    def test_full_exe_selftest_before_packaging(self):
        # Повторяем весь функциональный smoke исходной точки входа до
        # PyInstaller; отдельная проверка настоящего EXE остаётся обязательной.
        from pii_shield_windows.__main__ import run_selftest
        from pii_shield_windows.app_icon import application_icon
        # main() устанавливает иконку QApplication до запуска self-test.
        # Здесь вызываем run_selftest напрямую и воспроизводим это условие,
        # не меняя глобальное состояние QApplication для других тестов.
        previous_icon = self.app.windowIcon()
        try:
            self.app.setWindowIcon(application_icon())
            self.assertFalse(self.app.windowIcon().pixmap(32, 32).isNull())
            self.assertEqual(run_selftest(), 0)
        finally:
            self.app.setWindowIcon(previous_icon)

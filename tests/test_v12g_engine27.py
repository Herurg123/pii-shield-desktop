"""GUI Stage 27: синтетические новые и старые Vault, подтверждение и откат."""
import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from docx import Document
from PySide6.QtWidgets import QApplication, QMessageBox
from pii_shield import Vault
from pii_shield_windows.engine import (
    EngineIssue, ScopedDocsMaskedProbe, PublicDocsMaskedProbe, fingerprint, load_document,
    SCOPED_ADAPTER,
)
from legacy_adapter_fixtures import STAGE23_ADAPTER, STAGE23_SCOPED_ADAPTER, install

def setUpModule():
    install()

from pii_shield_windows.delivery import save_local_delivery, local_restored_text, prepare_masked
from pii_shield_windows.manual_review import effective_analysis
from pii_shield_windows.person_review import review_project, apply_project_corrections
from pii_shield_windows.portable import PortableStore, StorageError, MAGIC
from pii_shield_windows.ui import MainWindow

ORIGINAL = "Ласточка. Алексей. Ласточке Алексею Николаевичу. Алексея."
WRONG = "Ласточке Алексей Николаевич"
RIGHT = "Ласточка Алексей Николаевич"
OLD_COMMIT = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"


def paste(text):
    return {"format": ".paste", "path": "", "text": text,
            "sha256": fingerprint(text.encode("utf-8"))}


class Engine27(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = PortableStore(self.root / "vault", "synthetic-only-password")
        self.engine = ScopedDocsMaskedProbe()

    def tearDown(self):
        self.temp.cleanup()

    def make_old(self, scoped=True, answer_fmt=".paste"):
        key = self.store.add_project("Синтетика")
        source = paste(ORIGINAL)
        scan_engine = self.engine if scoped else PublicDocsMaskedProbe()
        a = scan_engine.scan(key, source)
        # Воспроизводим фактическое состояние Stage 23: тот же журнал и
        # исходная canonical, старые adapter/commit, ошибочная nominative.
        raw = a["vault"]
        raw["entities"]["PERSON_1"]["nominative"] = WRONG
        raw["meta"].pop("person_normalization_warnings_v1", None)
        adapter = STAGE23_SCOPED_ADAPTER if scoped else STAGE23_ADAPTER
        raw["meta"].update(adapter=adapter, engine_commit=OLD_COMMIT)
        a.update(engine_adapter=adapter, engine_commit=OLD_COMMIT)
        token = a["entities"][0]["token"]
        if answer_fmt == ".docx":
            path = self.root / "answer.docx"
            doc = Document()
            doc.add_heading("Сводка", 1)
            doc.add_table(rows=1, cols=1).cell(0,0).paragraphs[0].add_run(token).bold = True
            doc.save(path)
            answer = load_document(path, answer=True)
        else:
            answer = paste("# Сводка\n\n**" + token + "**")
        restoration = self.engine.restore(key, a, answer["text"])
        self.assertIn(WRONG, restoration["restored"])
        # Кеш прежнего GUI не имел полей качества.
        restoration.pop("person_normalization_warnings", None)
        restoration.pop("person_normalization_status", None)
        def change(state):
            state["projects"][-1].update(source=source, analysis=a, answer=answer,
                                         restoration=restoration)
        self.store.mutate(change)
        return token

    def test_new_project_and_original(self):
        a = self.engine.scan("p", paste(ORIGINAL))
        self.assertEqual(a["vault"]["meta"]["adapter"], SCOPED_ADAPTER)
        self.assertEqual(a["vault"]["entities"]["PERSON_1"]["nominative"], RIGHT)
        token = a["entities"][0]["token"]
        r = self.engine.restore("p", a, token)
        self.assertEqual(r["restored"], RIGHT)
        self.assertTrue(r["substitutions_ok"])
        self.assertFalse(r["export_allowed"])
        self.assertEqual(self.engine.restore("p", dict(a, source_text=ORIGINAL), "", mode="original")["restored"], ORIGINAL)

    def test_old_scoped_correction_and_rollback(self):
        token = self.make_old()
        before = self.store.snapshot()
        encrypted = self.store.path.read_bytes()
        p = copy.deepcopy(self.store.current())
        with patch.object(self.engine, "scan", side_effect=AssertionError("No rescan allowed")):
            proposed = review_project(p, self.engine)
            self.assertEqual(proposed, [{"tag":"PERSON_1", "status":"correction", "current":WRONG, "proposed":RIGHT}])
            self.assertEqual(self.store.snapshot(), before)
            self.assertEqual(self.store.path.read_bytes(), encrypted)
            backup = apply_project_corrections(self.store, self.engine, p, proposed)
        self.assertTrue(backup.read_bytes().startswith(MAGIC))
        self.assertEqual(backup.read_bytes(), encrypted)
        self.assertNotIn(WRONG.encode("utf-8"), backup.read_bytes())
        q = self.store.current()
        expected = copy.deepcopy(p["analysis"])
        expected["vault"]["entities"]["PERSON_1"]["nominative"] = RIGHT
        self.assertEqual(q["analysis"], expected)
        self.assertEqual(q["source"], p["source"])
        self.assertEqual(q["answer"], p["answer"])
        self.assertEqual(q["restoration"]["restored"], "# Сводка\n\n**" + RIGHT + "**")
        self.assertEqual(q["analysis"]["entities"][0]["token"], token)
        self.assertEqual(review_project(q, self.engine), [])
        a, _ = effective_analysis(q)
        self.assertEqual(self.engine.restore(q["id"], dict(a, source_text=ORIGINAL), "", mode="original")["restored"], ORIGINAL)
        reopened = PortableStore(self.store.root, "synthetic-only-password")
        self.assertEqual(reopened.current(), q)
        reopened.restore_backup(backup)
        self.assertEqual(reopened.snapshot(), before)

    def test_old_scope_tamper_and_unknown(self):
        token = self.make_old()
        p = self.store.current()
        for bad in (token[:-1], token+"a", "#PERSON_1#", "#PERSON_999#"+token.split("#",2)[-1],
                    token[:-24] + "f"*24):
            result = self.engine.restore(p["id"], p["analysis"], bad)
            self.assertFalse(result["substitutions_ok"])
            self.assertNotIn(WRONG, result["restored"])
        q = copy.deepcopy(p)
        q["analysis"]["vault"]["meta"]["tag_scope_v1"] = "0"*24
        with self.assertRaises(EngineIssue):
            self.engine.restore(q["id"], q["analysis"], token)
        with self.assertRaises(EngineIssue):
            review_project(q, self.engine)
        # Старый адаптер теперь допускается только к локальной выдаче,
        # но повреждённая привязка всё ещё отклоняется.
        with self.assertRaises(EngineIssue):
            prepare_masked(q, self.engine)
        with patch.object(self.engine,"scan",side_effect=AssertionError("rescan")):
            delivery = prepare_masked(p, self.engine)
        self.assertFalse(delivery.eligible)
        self.assertEqual(delivery.text,p["analysis"]["masked"])

    def test_old_unscoped_and_stale_proposal(self):
        token = self.make_old(scoped=False)
        p = copy.deepcopy(self.store.current())
        proposed = review_project(p, self.engine)
        wrong = [dict(proposed[0], proposed="Неверная фамилия")]
        encrypted = self.store.path.read_bytes()
        with self.assertRaises(EngineIssue):
            apply_project_corrections(self.store, self.engine, p, wrong)
        self.assertEqual(encrypted, self.store.path.read_bytes())
        apply_project_corrections(self.store, self.engine, p, proposed)
        self.assertEqual(self.store.current()["analysis"]["vault"]["meta"]["adapter"], STAGE23_ADAPTER)
        self.assertEqual(self.engine.restore(p["id"], self.store.current()["analysis"], token)["restored"], RIGHT)

    def test_old_repaired_docx_and_cross_formats(self):
        self.make_old(answer_fmt=".docx")
        p = copy.deepcopy(self.store.current())
        apply_project_corrections(self.store, self.engine, p, review_project(p, self.engine))
        q = self.store.current()
        for ext in (".docx", ".md", ".txt", ".pdf"):
            with self.subTest(ext=ext):
                target = self.root / ("restored"+ext)
                save_local_delivery(q, self.engine, target, self.store.root, restored=True)
                text = load_document(target, answer=True)["text"]
                self.assertIn(RIGHT, text)
                self.assertNotIn(WRONG, text)
                self.assertNotIn("#PERSON_1#", text)
                if ext == ".docx":
                    doc = Document(target)
                    self.assertEqual(len(doc.tables), 1)
                    self.assertEqual(doc.paragraphs[0].style.name, "Heading 1")
                    self.assertTrue(doc.tables[0].cell(0,0).paragraphs[0].runs[0].bold)

    def test_ambiguity_is_quality_warning_not_substitution_failure(self):
        source = paste("Ласточке Алексею Николаевичу")
        a = self.engine.scan("ambiguous", source)
        token = a["entities"][0]["token"]
        answer = paste(token)
        r = self.engine.restore("ambiguous", a, token)
        self.assertTrue(r["substitutions_ok"])
        self.assertTrue(r["local_draft_allowed"])
        self.assertFalse(r["export_allowed"])
        self.assertEqual(r["person_normalization_status"], "ТРЕБУЕТ ПРОВЕРКИ")
        self.assertEqual(r["restored"], WRONG)
        warnings = r["person_normalization_warnings"]
        self.assertTrue(any(x.startswith("!*!*! ФИО PERSON_1:") for x in warnings))
        project = {"id":"ambiguous", "source":source, "analysis":a, "answer":answer, "restoration":r}
        before = copy.deepcopy(project)
        self.assertTrue(all(x["status"] != "correction" for x in review_project(project, self.engine)))
        self.assertIn("!*!*! ФИО PERSON_1", local_restored_text(project, self.engine))
        out = self.root / "ambiguous.docx"
        messages = []
        save_local_delivery(project, self.engine, out, self.store.root, restored=True,
                            warnings_out=messages)
        self.assertEqual(load_document(out, answer=True)["text"], WRONG)
        for warning in warnings:
            self.assertIn(warning, messages)
        self.assertEqual(project, before)

        # Неоднозначность формы не отменяет проверку принадлежности Vault.
        foreign = copy.deepcopy(project)
        foreign["analysis"]["vault"]["meta"]["project_id"] = "foreign"
        foreign_before = copy.deepcopy(foreign)
        blocked = self.root / "foreign.docx"
        rejected_messages = []
        with self.assertRaises(EngineIssue):
            save_local_delivery(foreign, self.engine, blocked, self.store.root, restored=True,
                                warnings_out=rejected_messages)
        self.assertFalse(blocked.exists())
        self.assertEqual(rejected_messages, [])
        self.assertEqual(foreign, foreign_before)

    def test_failed_write_rolls_back(self):
        self.make_old()
        p = copy.deepcopy(self.store.current())
        before = self.store.snapshot()
        encrypted = self.store.path.read_bytes()
        original_replace = self.store.replace
        def fail_after_write(state):
            original_replace(state)
            raise OSError("synthetic write verification failure")
        with patch.object(self.store, "replace", side_effect=fail_after_write):
            with self.assertRaises(StorageError):
                apply_project_corrections(self.store, self.engine, p, review_project(p,self.engine))
        self.assertEqual(self.store.snapshot(), before)
        self.assertEqual(self.store.path.read_bytes(), encrypted)
        self.assertTrue(list(self.store.root.glob("person-review-*.pii")))

    def test_gui_explicit_confirmation(self):
        self.make_old()
        before = self.store.snapshot()
        window = MainWindow(self.store)
        try:
            with patch.object(QMessageBox, "exec", return_value=QMessageBox.StandardButton.No), patch.object(QMessageBox, "information"):
                window.source.buttons["Проверить ФИО"].click()
            self.assertEqual(self.store.snapshot(), before)
            self.assertFalse(list(self.store.root.glob("person-review-*.pii")))
            with patch.object(QMessageBox, "exec", return_value=QMessageBox.StandardButton.Yes), patch.object(QMessageBox, "information"):
                window.source.buttons["Проверить ФИО"].click()
            self.assertIn(RIGHT, self.store.current()["restoration"]["restored"])
        finally:
            window.close()

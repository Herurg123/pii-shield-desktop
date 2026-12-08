"""19.09: синтетический сквозной локальный цикл и граница scope."""
import contextlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from docx import Document
from openpyxl import Workbook
from PySide6.QtWidgets import QApplication
from pii_shield_windows.engine import ScopedDocsMaskedProbe, EngineIssue, fingerprint, load_document
from pii_shield_windows.manual_review import effective_analysis, set_decision
from pii_shield_windows.delivery import prepare_masked, save_local_delivery
from pii_shield_windows.pdf_text import write_local_pdf
from pii_shield_windows.portable import PortableStore
from pii_shield_windows.token_restore import WARNING_MARKER

EMAIL = "sample@example.test"
MANUAL = "альфа"
RAW = "Почта: " + EMAIL + " " + MANUAL

def paste(raw):
    return {"text": raw, "sha256": fingerprint(raw.encode("utf-8")), "format": ".paste", "path": ""}

def make_file(path, raw):
    if path.suffix == ".docx":
        doc = Document()
        doc.add_paragraph(raw)
        doc.save(path)
    elif path.suffix == ".xlsx":
        wb = Workbook()
        wb.active.append([raw])
        wb.save(path)
        wb.close()
    elif path.suffix == ".pdf":
        write_local_pdf([raw], path)
    elif path.suffix == ".csv":
        import csv
        with path.open("w", encoding="utf-8-sig", newline="") as out:
            csv.writer(out, delimiter=";").writerows([["field", "value"], ["contact", raw]])
    else:
        path.write_text(raw, encoding="utf-8")

class FullCycle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_all_formats_and_encrypted_archive(self):
        for suffix in (".paste", ".txt", ".md", ".csv", ".docx", ".xlsx", ".pdf"):
            with self.subTest(suffix=suffix), tempfile.TemporaryDirectory() as folder, contextlib.ExitStack() as stack:
                for name in ("socket.socket.connect", "socket.socket.connect_ex",
                             "socket.create_connection", "socket.getaddrinfo",
                             "socket.socket.send", "socket.socket.sendall", "socket.socket.sendto"):
                    stack.enter_context(patch(name, side_effect=AssertionError("network")))
                root = Path(folder)
                engine = ScopedDocsMaskedProbe()
                store = PortableStore(root / "vault", "synthetic-password")
                key = store.add_project("Синтетика")
                src = root / ("source" + suffix)
                original = None
                if suffix == ".paste":
                    source = paste(RAW)
                else:
                    make_file(src, RAW)
                    original = src.read_bytes()
                    source = load_document(src)
                project = store.current().copy()
                project.update(source=source, analysis=engine.scan(key, source))
                project = set_decision(project, {"kind": "manual:selection", "value": MANUAL}, "mask")
                effective, _ = effective_analysis(project)
                tokens = [e["token"] for e in effective["entities"]]
                self.assertEqual(len(tokens), 2)
                manual = next(e["token"] for e in effective["entities"] if e.get("manual"))
                self.assertGreater(len(manual), 40)
                delivery = prepare_masked(project, engine)
                self.assertFalse(delivery.external_allowed)
                self.assertFalse(delivery.eligible)
                self.assertNotIn(EMAIL, delivery.text)
                self.assertNotIn(MANUAL, delivery.text)
                out = root / ("mask" + (".txt" if suffix == ".paste" else suffix))
                messages = []
                save_local_delivery(project, engine, out, store.root, restored=False, warnings_out=messages)
                visible = load_document(out, answer=True)["text"]
                for token in tokens:
                    self.assertIn(token, visible)
                self.assertNotIn(EMAIL, visible)
                self.assertNotIn(MANUAL, visible)
                self.assertNotIn(WARNING_MARKER, visible)
                self.assertTrue(any(x.startswith(WARNING_MARKER) for x in messages))
                reply = paste(" | ".join(tokens))
                result = engine.restore(key, effective, reply["text"])
                self.assertTrue(result["substitutions_ok"])
                project.update(answer=reply, restoration=result)
                store.mutate(lambda state: state["projects"].__setitem__(0, project))
                archive = root / "backup.pii"
                store.backup(archive)
                self.assertNotIn(EMAIL.encode(), archive.read_bytes())
                reopened = PortableStore(root / "vault", "synthetic-password")
                self.assertEqual(reopened.current(), store.current())
                migrated = PortableStore(root / "migrated", "another-synthetic-password")
                migrated.restore_backup(archive, archive_password="synthetic-password")
                current = migrated.current()
                self.assertEqual(effective_analysis(current)[0]["masked"], effective["masked"])
                restored = root / "restored.txt"
                save_local_delivery(current, engine, restored, migrated.root, restored=True)
                text = restored.read_text(encoding="utf-8")
                self.assertIn(EMAIL, text)
                self.assertIn(MANUAL, text)
                for token in tokens:
                    self.assertNotIn(token, text)
                if original is not None:
                    self.assertEqual(src.read_bytes(), original)

    def test_foreign_project_token_cannot_restore_another_value(self):
        engine = ScopedDocsMaskedProbe()
        a = engine.scan("synthetic-a", paste("Почта: sample@example.test"))
        b = engine.scan("synthetic-b", paste("Почта: different@example.test"))
        token = a["entities"][0]["token"]
        result = engine.restore("synthetic-b", b, token)
        self.assertFalse(result["substitutions_ok"])
        self.assertFalse(result["export_allowed"])
        self.assertTrue(result["unknown_tokens"])
        self.assertNotIn("different@example.test", result["restored"])
        with self.assertRaises(EngineIssue):
            engine.restore("synthetic-b", a, token)

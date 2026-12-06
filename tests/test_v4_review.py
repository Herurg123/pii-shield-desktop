"""Подсветка и намеренно небезопасный черновик на синтетических данных."""
import copy
import unittest

from pii_shield_windows.engine import EngineIssue, PublicDocsMaskedProbe, fingerprint
from pii_shield_windows.review import DRAFT_WARNING, checked_unverified_draft, inspect_masked


class DiagnosticTests(unittest.TestCase):
    def test_email_left_in_text_is_located(self):
        text = "Осталась почта: test@example.test"
        issues = inspect_masked(text)
        self.assertTrue(any(text[x["position"]:x["position"]+x["length"]]==x["value"] for x in issues))
        self.assertTrue(any(x["kind"] == "EMAIL" for x in issues))

    def test_card_like_invalid_checksum_gets_flagged(self):
        text = "Имеет кредитную карту 2200 0011 1178 1325 выпущенную банком."
        issues = inspect_masked(text)
        # Новый движок распознаёт контекстную карту сразу как CARD,
        # а старый GUI помечал её только card-like:unchecked.
        self.assertTrue(any(
            "2200 0011 1178 1325" in x["value"] and
            x["kind"] in {"CARD", "card-like:unchecked"}
            for x in issues
        ))

    def test_card_like_without_context_also_flagged_by_new_paranoid_guard(self):
        # Наш engine main шире предыдущего и отмечает любое 16-значное
        # число в карточном формате, даже без слова «карта».
        text = "Артикул 2200 0011 1178 1325"
        issues = inspect_masked(text)
        self.assertTrue(any(x["kind"] == "card-like:unchecked" for x in issues))

    def test_draft_banner_is_clear(self):
        self.assertIn("НЕПРОВЕРЕННЫЙ", DRAFT_WARNING)
        self.assertIn("НЕ ПЕРЕДАВАТЬ", DRAFT_WARNING)
    def test_contextual_card_now_auto_masked_but_production_export_blocked(self):
        raw = "Почта: test@example.test; кредитную карту 2200 0011 1178 1325."
        source = {"text":raw, "sha256":fingerprint(raw.encode("utf-8")), "format":".paste","path":""}
        engine = PublicDocsMaskedProbe()
        analysis = engine.scan("test-card", source)
        self.assertIn("#CARD_1#", analysis["masked"])
        self.assertNotIn("2200 0011 1178 1325", analysis["masked"])
        self.assertFalse(analysis["export_allowed"])
        self.assertFalse(engine.production_export)


class UnverifiedDraftTests(unittest.TestCase):
    def setUp(self):
        self.engine = PublicDocsMaskedProbe()
        raw = "Почта test@example.test, код 2200 0011 1178 1325."
        source = {"text": raw, "sha256":fingerprint(raw.encode("utf-8")),
                  "format":".paste", "path":""}
        self.project = {"id":"test", "source":source,
                        "analysis":self.engine.scan("test",source)}

    def test_unverified_draft_warns_and_retains_text(self):
        masked, issues = checked_unverified_draft(self.project,self.engine)
        self.assertTrue(issues)
        self.assertTrue(any(x["kind"]=="card-like:unchecked" for x in issues))
        self.assertIn("2200 0011 1178 1325", masked)

    def test_cross_project_is_refused(self):
        item=copy.deepcopy(self.project)
        item["id"]="other"
        with self.assertRaises(EngineIssue):
            checked_unverified_draft(item,self.engine)

    def test_modified_cached_masked_text_is_refused(self):
        item=copy.deepcopy(self.project)
        item["analysis"]["masked"]="подмена"
        with self.assertRaises(EngineIssue):
            checked_unverified_draft(item,self.engine)

    def test_missing_docx_file_cannot_be_exported_as_unsafe_draft(self):
        item=copy.deepcopy(self.project)
        item["source"]["format"]=".docx"
        item["analysis"]["format"]=".docx"
        with self.assertRaises(EngineIssue):
            checked_unverified_draft(item,self.engine)

    def test_docx_can_produce_only_explicitly_unverified_text_draft(self):
        import tempfile
        from pathlib import Path
        from docx import Document
        from pii_shield_windows.engine import load_document
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "synthetic.docx"
            doc = Document()
            doc.add_paragraph("Контакт: synthetic@example.test, код 2200 0011 1178 1325.")
            doc.save(path)
            source = load_document(path)
            analysis = self.engine.scan("docx-project", source)
            project = {"id":"docx-project","source":source,"analysis":analysis}
            draft, issues = checked_unverified_draft(project, self.engine)
            self.assertIn("2200 0011 1178 1325", draft)
            self.assertTrue(any(i["kind"]=="card-like:unchecked" for i in issues))
            self.assertFalse(analysis["export_allowed"])

    def test_pdf_can_produce_only_explicitly_unverified_text_draft(self):
        import tempfile
        from pathlib import Path
        import fitz
        from pii_shield_windows.engine import load_document
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "synthetic.pdf"
            doc = fitz.open()
            page = doc.new_page()
            page.insert_text((72,72), "contact: synthetic@example.test code 2200 0011 1178 1325")
            doc.save(path)
            doc.close()
            source = load_document(path)
            analysis = self.engine.scan("pdf-project", source)
            project = {"id":"pdf-project","source":source,"analysis":analysis}
            draft, issues = checked_unverified_draft(project, self.engine)
            self.assertTrue(draft)
            self.assertTrue(issues)
            self.assertFalse(analysis["export_allowed"])


if __name__ == "__main__":
    unittest.main()

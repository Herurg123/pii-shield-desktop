"""19.11h: сквозная синтетическая проверка выдачи сложной таблицы."""
import tempfile
import unittest
from pathlib import Path
from bs4 import BeautifulSoup
from docx import Document
from PySide6.QtWidgets import QApplication
from pii_shield_windows.engine import ScopedDocsMaskedProbe,load_document
from pii_shield_windows.manual_review import effective_analysis,set_decision
from pii_shield_windows.pdf_layout import checked_pdf_html
from pii_shield_windows.pdf_formatted import write_formatted_html,FALLBACK_WARNING
from pii_shield_windows.format_views import conversion_markdown,MD_LAYOUT_WARNING
from pii_shield_windows.delivery import save_local_delivery
from pii_shield_windows.clipboard_views import restored_clipboard
from pii_shield_windows.rich_clipboard import _render
from test_v19_014_complex_cells import fixture

EMAIL="sample@example.test"
NOTE="Full width"


class FinalLayout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=QApplication.instance() or QApplication([])

    def test_mask_and_restore_with_long_manual_token(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            engine=ScopedDocsMaskedProbe()
            src=root/"synthetic.pdf"
            fixture(src,EMAIL)
            source=load_document(src)
            p={"id":"p","source":source,"analysis":engine.scan("p",source)}
            email_token=next(e["token"] for e in p["analysis"]["entities"] if e["label"]=="EMAIL")
            p=set_decision(p,{"kind":"manual:selection","value":NOTE},"mask")
            effective,_=effective_analysis(p)
            manual_token=next(e["token"] for e in effective["entities"] if e.get("manual"))
            self.assertGreater(len(manual_token),60)
            self.assertNotIn(EMAIL,checked_pdf_html(p,engine,restored=False))
            md,converted=conversion_markdown(p,engine,restored=False)
            self.assertTrue(converted)
            self.assertEqual(md.count(email_token),4)
            self.assertEqual(md.count(manual_token),1)
            tables=BeautifulSoup(_render(md),"html.parser").find_all("table")
            self.assertEqual(len(tables),2)
            cells=tables[0].find_all("tr")[2].find_all(["th","td"],recursive=False)
            self.assertEqual([x.get_text(strip=True) for x in cells],[manual_token,""])
            out=root/"masked.pdf"
            messages = []
            save_local_delivery(p,engine,out,root/"vault",restored=False,warnings_out=messages)
            self.assertNotIn(FALLBACK_WARNING,messages)
            plain=load_document(out,answer=True)["text"]
            self.assertNotIn(FALLBACK_WARNING," ".join(plain.split()))
            self.assertEqual(plain.count(manual_token),1)
            self.assertNotIn(EMAIL,plain)
            answer_path=root/"answer.pdf"
            write_formatted_html(
                "<h1>New report</h1><table><tr><th>Field</th><th>Value</th></tr>"
                "<tr><td>Mail</td><td>"+email_token+"</td></tr>"
                '<tr><td colspan="2">'+manual_token+"</td></tr>"
                "<tr><td>Again</td><td>"+email_token+"</td></tr></table>",
                answer_path,check_structure=True)
            answer=load_document(answer_path,answer=True)
            p.update(answer=answer,restoration=engine.restore("p",effective,answer["text"]))
            src.unlink()
            self.assertTrue(p["restoration"]["substitutions_ok"])
            plain,html=restored_clipboard(p,engine)
            self.assertEqual(plain.count(EMAIL),2)
            self.assertIn(NOTE,plain)
            self.assertNotIn(manual_token,plain)
            self.assertEqual(BeautifulSoup(html,"html.parser").find("td",colspan="2").get_text(),NOTE)
            for ext in (".pdf",".docx",".md"):
                out=root/("restored"+ext)
                messages = []
                save_local_delivery(p,engine,out,root/"vault",restored=True,warnings_out=messages)
                text=load_document(out,answer=True)["text"]
                self.assertEqual(text.count(EMAIL),2)
                self.assertEqual(text.count(NOTE),1)
                self.assertNotIn(email_token,text)
                self.assertNotIn(manual_token,text)
                self.assertNotIn(FALLBACK_WARNING,messages)
                self.assertNotIn("НЕПРОВЕРЕННЫЙ РЕЗУЛЬТАТ",text)
                if ext==".docx":
                    self.assertEqual(Document(out).tables[0].cell(2,0).grid_span,2)
                if ext==".md":
                    self.assertNotIn(MD_LAYOUT_WARNING,text)
                    self.assertIn(MD_LAYOUT_WARNING,messages)
                    self.assertIn("|",text)

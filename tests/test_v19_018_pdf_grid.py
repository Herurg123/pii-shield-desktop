"""19.11g: физическое объединение, многострочная ячейка, перенос страниц."""
import tempfile
import unittest
from pathlib import Path
import fitz
from bs4 import BeautifulSoup
from PySide6.QtWidgets import QApplication
from pii_shield_windows.engine import ScopedDocsMaskedProbe,load_document
from pii_shield_windows.pdf_layout import checked_pdf_html,table_geometry
from pii_shield_windows.pdf_formatted import write_formatted_html,FALLBACK_WARNING
from pii_shield_windows.delivery import save_local_delivery
from test_v19_014_complex_cells import fixture


class GridLayout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=QApplication.instance() or QApplication([])

    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.engine=ScopedDocsMaskedProbe()

    def tearDown(self):
        self.tmp.cleanup()

    def cell_values(self,path):
        tables=[]
        with fitz.open(path) as doc:
            for page in doc:
                for _,rows in table_geometry(page):
                    tables.append([[" ".join(page.get_text("text",clip=cell).split())
                                    for cell in row] for row in rows])
            self.assertFalse(doc.embfile_count())
            self.assertFalse(any(page.get_links() or page.get_image_info() for page in doc))
        return tables

    def test_restored_complex_pdf_real_merged_row(self):
        src=self.root/"source.pdf"
        fixture(src,"sample@example.test")
        source=load_document(src)
        p={"id":"p","source":source,"analysis":self.engine.scan("p",source)}
        token=p["analysis"]["entities"][0]["token"]
        answer_path=self.root/"answer.pdf"
        fixture(answer_path,token)
        answer=load_document(answer_path,answer=True)
        p.update(answer=answer,restoration=self.engine.restore("p",p["analysis"],answer["text"]))
        src.unlink()
        out=self.root/"restored.pdf"
        messages = []
        save_local_delivery(p,self.engine,out,self.root/"vault",restored=True,warnings_out=messages)
        text=load_document(out,answer=True)["text"]
        self.assertNotIn(FALLBACK_WARNING,messages)
        self.assertNotIn("НЕПРОВЕРЕННЫЙ РЕЗУЛЬТАТ",text)
        self.assertNotIn(token,text)
        self.assertEqual(self.cell_values(out),[[["First","sample@example.test"],
            ["Repeat","sample@example.test"],["Full width"],["Last","sample@example.test"]],
            [["Tail","sample@example.test"]]])

    def test_multiline_automatic_address_inside_one_cell(self):
        src=self.root/"multi.pdf"
        header="Юридический адрес"
        first="000000, г. Тестоград, ул. Синтетическая,"
        last="д. 987, офис 654"
        neighbor="Назначение: обработка материалов"
        with fitz.open() as doc:
            page=doc.new_page()
            page.draw_rect((40,40,555,145))
            page.draw_line((165,40),(165,145))
            writer=fitz.TextWriter(page.rect)
            font=fitz.Font("cjk")
            for xy,value in [((48,62),header),((180,62),first),((180,80),last),((48,170),neighbor)]:
                writer.append(xy,value,font=font,fontsize=10)
            writer.write_text(page)
            doc.save(src)
        source=load_document(src)
        self.assertIn(first+"\n"+last,source["text"])
        p={"id":"p","source":source,"analysis":self.engine.scan("p",source)}
        token=next(e["token"] for e in p["analysis"]["entities"] if e["key"]=="ADDRESS_1")
        html=checked_pdf_html(p,self.engine,restored=False)
        self.assertEqual([x.get_text() for x in BeautifulSoup(html,"html.parser").find_all("td")],
                         [header,token])
        self.assertNotIn("Синтетическая",html)
        self.assertNotIn("офис 654",html)
        self.assertIn(neighbor,html)

    def test_long_table_segments_keep_all_rows_and_long_token(self):
        token="#CUSTOM_"+("9"*39)+"#~p"+("f"*24)
        rows=[["Field","Value"]]+[[f"Row {i}",token if i%7==0 else f"Value {i}"] for i in range(1,60)]
        # Force explicit grid path with a full-width row near the middle.
        rows.insert(30,["Merged section"])
        parts=["<h1>Synthetic report</h1><table>"]
        for row in rows:
            parts.append("<tr>")
            for cell in row:
                parts.append(('<td colspan="2">' if len(row)==1 else "<td>")+cell+"</td>")
            parts.append("</tr>")
        parts.append("</table>")
        html="".join(parts)
        out=self.root/"long.pdf"
        write_formatted_html(html,out,check_structure=True)
        actual=self.cell_values(out)
        self.assertGreater(len(actual),1)
        self.assertEqual([row for table in actual for row in table],rows)
        text=load_document(out,answer=True)["text"]
        self.assertEqual(text.count(token),8)

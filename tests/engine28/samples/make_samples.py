# -*- coding: utf-8 -*-
"""Синтетические материалы Stage 28. Не содержат исходных документов.

Контакты используют зарезервированный домен .invalid и невозможный код
телефона 000. Числовые заполнители с нулевым префиксом не представляют
реальные реквизиты. Имена, населённый пункт и улица составлены для теста.
"""
import csv
import json
from pathlib import Path


NAMES = ("Тестов Иван Иванович", "Примерова Мария Сергеевна", "Образцов Пётр Петрович")
EMAILS = ("first@example.invalid", "second@example.invalid", "third@example.invalid")
PHONES = ("+7 (000) 000-00-01", "+7 (000) 000-00-02", "+7 (000) 000-00-03")
INNS = ("000000000001", "000000000002", "000000000003")
ADDRESS = "000000, г. Тестоград, ул. Примерная, д. 1, кв. 2"
PASSPORT = "00 00 000001"


def create_samples(root):
    import docx
    import fitz
    import openpyxl
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn

    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    text = (f"СЛУЖЕБНАЯ ЗАПИСКА № ТЕСТ-1\n\n"
            f"Кому: {NAMES[2]}\nОт: {NAMES[1]}\n\n"
            f"Сотрудник: {NAMES[0]}, паспорт {PASSPORT}, ИНН {INNS[0]}.\n"
            f"Адрес: {ADDRESS}.\nТелефон: {PHONES[0]}, почта: {EMAILS[0]}.\n")
    (root / "zapiska.txt").write_text(text, encoding="utf-8")
    (root / "zapiska.md").write_text("# Служебная записка\n\n" + text, encoding="utf-8")
    rows = [["ФИО", "Должность", "Телефон", "Email", "ИНН", "Адрес"]]
    for i, job in enumerate(("инженер", "кадровик", "директор")):
        rows.append([NAMES[i], job, PHONES[i], EMAILS[i], INNS[i], ADDRESS])
    with (root / "sotrudniki.csv").open("w", encoding="utf-8", newline="") as fh:
        csv.writer(fh).writerows(rows)
    (root / "zayavka.json").write_text(json.dumps({
        "id": "TEST-1", "client": {"name": NAMES[0], "phone": PHONES[0],
        "email": EMAILS[0], "passport": PASSPORT}, "comment": ADDRESS,
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Сотрудники"
    for row in rows:
        ws.append(row)
    wb.save(root / "sotrudniki.xlsx")
    wb.close()

    doc = docx.Document()
    doc.add_heading("Служебная записка № ТЕСТ-1", level=1)
    p = doc.add_paragraph("Сотрудник: ")
    p.add_run(NAMES[0]).bold = True
    p.add_run(", паспорт ")
    p.add_run(PASSPORT).italic = True
    p.add_run(f", тел. {PHONES[0]}, e-mail {EMAILS[0]}.")
    doc.add_paragraph(f"Согласовано: {NAMES[2]}, ООО «Тестовая организация», ИНН {INNS[0]}.")
    table = doc.add_table(rows=1, cols=3)
    table.style = "Table Grid"
    for cell, value in zip(table.rows[0].cells, ("ФИО", "Телефон", "Адрес")):
        cell.text = value
    for cell, value in zip(table.add_row().cells, (NAMES[1], PHONES[1], ADDRESS)):
        cell.text = value
    doc.sections[0].footer.paragraphs[0].text = f"Подготовила {NAMES[1]}, тестовый отдел"
    doc.save(root / "zapiska.docx")

    with fitz.open() as pdf:
        page = pdf.new_page()
        for y, line in enumerate(("Synthetic document", "Test employee", PHONES[0], EMAILS[0], INNS[0]), 3):
            page.insert_text((60, y * 22), line, fontsize=11)
        pdf.save(root / "zapiska.pdf")

    structured = docx.Document()
    structured.add_heading("Синтетический договор", level=1)
    structured.add_paragraph(f"Заказчик: {NAMES[0]}, {EMAILS[0]}.")
    hidden = structured.add_paragraph(f"Исполнитель: {NAMES[1]}, {EMAILS[1]}, {ADDRESS}.")
    body = structured.element.body
    sdt = OxmlElement("w:sdt")
    sdt.append(OxmlElement("w:sdtPr"))
    content = OxmlElement("w:sdtContent")
    body.remove(hidden._p)
    content.append(hidden._p)
    sdt.append(content)
    sect = body.find(qn("w:sectPr"))
    body.insert(list(body).index(sect) if sect is not None else len(body), sdt)
    structured.save(root / "structured.docx")
    (root / "pismo.html").write_text(
        f"<html><head><meta charset='utf-8'><title>Тест</title></head><body>"
        f"<h1>Уведомление</h1><p>Сотрудник <b>{NAMES[0]}</b>, {ADDRESS}. "
        f"Телефон {PHONES[0]}.</p><script>var x='{EMAILS[0]}'</script></body></html>",
        encoding="utf-8")


if __name__ == "__main__":
    create_samples(Path(__file__).parent)

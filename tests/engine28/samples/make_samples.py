# -*- coding: utf-8 -*-
"""Синтетические материалы Stage 28. Не содержат исходных документов.

Контакты используют зарезервированный домен .invalid и невозможный код
телефона 000. Нулевые коды и префиксы реквизитов выбраны для теста, а не
взяты из реестров. ФИО, адреса, организация и дата рождения составлены
искусственно; совпадение отдельных строк с реальными данными случайно.
"""
import csv
import json
from pathlib import Path


NAMES = ("Тестов Иван Иванович", "Примерова Мария Сергеевна", "Образцов Иван Петрович")
EMAILS = ("first@example.invalid", "second@example.invalid", "third@example.invalid")
PHONES = ("+7 (000) 000-00-01", "8 000 000-00-02", "+7 000 000-00-03")
INNS = ("000000000001", "000000000184", "000000000001")
ADDRESSES = ("000000, г. Тестоград, ул. Примерная, д. 1, кв. 2",
             "г. Примерск, ул. Макетная, д. 3, кв. 4",
             "г. Тестоград, пр-т Тестовый, д. 5, оф. 6")
ADDRESS = ADDRESSES[0]
PASSPORT = "00 00 000001"
BIRTHDATE = "02.02.1990"
SNILS = "000-000-001 01"
ACCOUNT = "00000000000000000001"
BIK = "000000001"
PLATE = "А000АА000"
HANDLE = "@test_fixture_01"
ORG = "ООО «Тестовая организация»"
HIDDEN_INN = "0000000018"
HIDDEN_ADDRESS = "000003, г. Примерск, ул. Большая Тестовая, д. 36, лит. А, пом. 12"


def create_samples(root):
    import docx
    import fitz
    import openpyxl
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn

    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    text = (f"СЛУЖЕБНАЯ ЗАПИСКА № 91-Т от 04.04.2024\n\n"
            f"Кому: Генеральному директору {ORG} Образцову Ивану Петровичу\n"
            "От: начальника отдела кадров Примеровой Марии Сергеевны\n\n"
            f"Прошу оформить приём на работу Тестова Ивана Ивановича, {BIRTHDATE} г.р.,\n"
            f"паспорт {PASSPORT} выдан тестовым отделом, СНИЛС {SNILS},\n"
            f"ИНН {INNS[0]}, зарегистрирован: {ADDRESS}.\n"
            f"Контакты: {PHONES[0]}, {EMAILS[0]}, telegram {HANDLE}.\n"
            f"Реквизиты для перечисления зарплаты: счёт {ACCOUNT}, БИК {BIK}.\n"
            f"Служебный автомобиль {PLATE} закрепить за Тестовым.\n\n"
            "Образцов подтвердил согласование устно. Примерова М.С. подготовит приказ.\n")
    (root / "zapiska.txt").write_text(text, encoding="utf-8")
    (root / "zapiska.md").write_text("# Служебная записка\n\n" + text, encoding="utf-8")
    rows = [["ФИО", "Должность", "Телефон", "Email", "ИНН", "Адрес"]]
    for i, job in enumerate(("инженер", "кадровик", "директор")):
        phone = "+7 000 000-00-01" if i == 0 else PHONES[i]
        rows.append([NAMES[i], job, phone, EMAILS[i], INNS[i], ADDRESSES[i]])
    with (root / "sotrudniki.csv").open("w", encoding="utf-8", newline="") as fh:
        csv.writer(fh).writerows(rows)
    (root / "zayavka.json").write_text(json.dumps({
        "id": 9001, "client": {"name": NAMES[0], "phone": "+7 000 000-00-01",
        "email": EMAILS[0], "passport": PASSPORT},
        "comment": f"Перезвонить Тестову после 18:00, адрес доставки — {ADDRESS}",
        "amount": 15000,
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Сотрудники"
    for row in rows:
        ws.append(row)
    wb.save(root / "sotrudniki.xlsx")
    wb.close()

    doc = docx.Document()
    doc.add_heading("Служебная записка № 91-Т", level=1)
    p = doc.add_paragraph("Прошу оформить приём на работу ")
    p.add_run("Тестова Ивана Ивановича").bold = True
    p.add_run(f", {BIRTHDATE} г.р., паспорт ")
    p.add_run(PASSPORT).italic = True
    p.add_run(f", тел. {PHONES[0]}, e-mail {EMAILS[0]}.")
    doc.add_paragraph(f"Согласовано: {NAMES[2]}, {ORG}, ИНН {INNS[0]}.")
    table = doc.add_table(rows=1, cols=3)
    table.style = "Table Grid"
    for cell, value in zip(table.rows[0].cells, ("ФИО", "Телефон", "Адрес")):
        cell.text = value
    for cell, value in zip(table.add_row().cells, (NAMES[1], PHONES[1], ADDRESS)):
        cell.text = value
    doc.sections[0].footer.paragraphs[0].text = "Подготовила Примерова М.С., доб. 9001"
    doc.save(root / "zapiska.docx")

    with fitz.open() as pdf:
        page = pdf.new_page()
        page.insert_text((60, 80), "Sluzhebnaya zapiska (synthetic)", fontsize=14)
        for y, line in enumerate((f"Testov Ivan Ivanovich, tel. {PHONES[0]}",
                                  f"email: {EMAILS[0]}, INN {INNS[0]}",
                                  "Adres: 000000, Testograd, Primernaya 1-2")):
            page.insert_text((60, 120 + y * 22), line, fontsize=11)
        pdf.save(root / "zapiska.pdf")

    structured = docx.Document()
    structured.add_heading("Синтетический договор № 7", level=1)
    structured.add_paragraph("Заказчик: Макетов Олег Игоревич, тел. +7 (000) 000-00-04, fourth@example.invalid.")
    hidden = structured.add_paragraph(f"Исполнитель: {NAMES[1]}, {EMAILS[1]}, ИНН {HIDDEN_INN}, адрес: {HIDDEN_ADDRESS}.")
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
        f"<h1>Уведомление</h1><p>Уважаемый <b>{NAMES[0]}</b>, ваш заказ доставят по адресу: {ADDRESS}. "
        f"Телефон курьера +7 000 000-00-01.</p>"
        f"<script>var x='не трогать {EMAILS[0]}'</script></body></html>",
        encoding="utf-8")


if __name__ == "__main__":
    create_samples(Path(__file__).parent)

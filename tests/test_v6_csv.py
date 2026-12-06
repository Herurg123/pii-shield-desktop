"""CSV в UTF-8: сохранение структуры строк и отказ от неподдерживаемых кодировок."""
import tempfile
import unittest
from pathlib import Path
from pii_shield_windows.engine import EngineIssue, PublicDocsMaskedProbe, load_document
from pii_shield_windows.export_guard import checked_test_text


class CSVTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.folder = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_csv_utf8_with_bom(self):
        path = self.folder / "тест.csv"
        content = "имя;почта\r\nТестовый;example@example.test\r\n"
        path.write_bytes(content.encode("utf-8-sig"))
        source = load_document(path)
        self.assertEqual(source["format"], ".csv")
        self.assertEqual(source["text"], content)
        engine = PublicDocsMaskedProbe()
        analysis = engine.scan("csv-synthetic", source)
        self.assertIn("#EMAIL_1#", analysis["masked"])
        project = {"id":"csv-synthetic","source":source,"analysis":analysis}
        text = checked_test_text(project,engine)
        self.assertIn("\r\n",text)
        self.assertIn(";",text)

    def test_excel_cp1251_csv_opened_without_rewriting_source(self):
        # Только синтетические данные. Реальный пользовательский файл в GitHub НЕ переносится.
        from pii_shield_windows.engine import fingerprint
        path = self.folder / "Русский Excel.csv"
        original = (
            'ФИО;Адрес;Примечание\r\n'
            '"Макетова Мария";"г. Тестоград";"В значении есть, запятая"\r\n'
            '"Образцов Иван";"г. Макетоград";"Телефон +7 000 111 22 33"\r\n'
        )
        data = original.encode("cp1251")
        path.write_bytes(data)
        source = load_document(path)
        self.assertEqual(source["text"], original)
        self.assertEqual(source["encoding"], "Windows-1251")
        self.assertEqual(source["sha256"], fingerprint(data))
        self.assertEqual(path.read_bytes(), data)
        self.assertEqual(source["text"].count("\r\n"), 3)
        self.assertIn(';"г. Тестоград";', source["text"])

    def test_cp1251_csv_can_be_scanned_and_exported_as_utf8_text(self):
        path = self.folder / "test-cp1251.csv"
        data = "Поле;Значение\r\nЭл. почта;test@example.test\r\n".encode("cp1251")
        path.write_bytes(data)
        source = load_document(path)
        engine = PublicDocsMaskedProbe()
        result = engine.scan("ru-csv", source)
        project = {"id":"ru-csv","source":source,"analysis":result}
        sanitized = checked_test_text(project,engine)
        self.assertIn("#EMAIL_1#",sanitized)
        self.assertIn(";",sanitized)
        self.assertIn("\r\n",sanitized)

    def test_unknown_binary_encoding_is_rejected(self):
        path = self.folder / "binary.csv"
        path.write_bytes(b"\x00\xff\xfe\x01\x02")
        with self.assertRaises(EngineIssue):
            load_document(path)

    def test_txt_keeps_utf8_only_contract(self):
        path = self.folder / "cp1251.txt"
        path.write_bytes("Только тест".encode("cp1251"))
        with self.assertRaises(EngineIssue):
            load_document(path)



if __name__ == "__main__":
    unittest.main()

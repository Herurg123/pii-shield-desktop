"""Ссылки сущностей, включая несколько исходных написаний."""
import unittest

from pii_shield_windows.entity_links import linked_rows
from pii_shield_windows.text_coordinates import qt_code_unit_offset, qt_text_span


class LinkTests(unittest.TestCase):
    def test_one_entity_many_variants_maps_to_one_pseudonym(self):
        analysis = {
            "entities": [{"key": "ORG_1", "label": "ORG", "value": "ООО «Пример»",
                          "token": "#ORG_1#", "count": 2}],
            "vault": {"entities": {"ORG_1": {
                "variants": ['ООО «Пример»', 'ООО "ПРИМЕР"']
            }}},
        }
        source, masked = linked_rows(analysis)
        self.assertEqual(len(source), 2)
        self.assertEqual(len(masked), 1)
        self.assertEqual({x[1] for x in source}, {"ORG_1"})
        self.assertEqual(masked[0][1], "ORG_1")
        self.assertIn("ООО", source[0][0])
        self.assertIn("ООО", source[1][0])

    def test_distinct_entity_keys_never_falsely_merge(self):
        analysis = {
            "entities": [
                {"key":"ORG_1","label":"ORG","value":"ООО «Пример»","token":"#ORG_1#","count":1},
                {"key":"ORG_2","label":"ORG","value":'ООО "ПРИМЕР"',"token":"#ORG_2#","count":1},
            ],
            "vault": {"entities": {}},
        }
        source, masked = linked_rows(analysis)
        self.assertEqual(len(source), 2)
        self.assertEqual(len(masked), 2)
        self.assertEqual(source[0][1], "ORG_1")
        self.assertEqual(source[1][1], "ORG_2")

    def test_offsets_use_utf16_units_not_python_codepoints(self):
        text = "Тест 🎯 и 00650324"
        p = text.index("00650324")
        a, b = qt_text_span(text, p, len("00650324"))
        self.assertEqual(a, p + 1)
        self.assertEqual(b - a, len("00650324"))

    def test_offsets_reject_invalid_ranges(self):
        with self.assertRaises(ValueError):
            qt_code_unit_offset("АБВ", 4)
        with self.assertRaises(ValueError):
            qt_text_span("АБВ", 2, 5)


if __name__ == "__main__":
    unittest.main()

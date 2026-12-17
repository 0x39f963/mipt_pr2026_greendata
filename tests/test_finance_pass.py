"""Контрастные проверки дополнительного прохода на вымышленных строках."""

import unittest

from experiments.finance_pass import supplement
from pii.contracts import Span
from pii.rules import RuleDetector


class FinancePassTests(unittest.TestCase):
    def check(self, text, expected, **options):
        found = supplement(text, [], **options)
        self.assertEqual([(s.type, text[s.start:s.end]) for s in found], expected)

    def test_annotated_form(self):
        self.check("БИК банка | 040 001 234 | основной", [("БИК", "040 001 234")])
        self.check("ОГРН: 1 23 45 6789012 7", [("ОГРН", "1 23 45 6789012 7")])

    def test_pair_requires_valid_second_field(self):
        for swift in ["ABCDRU11", "ABCDRU11XXX"]:
            self.check(f"БИК / SWIFT: 040001234 / {swift}", [("БИК", "040001234")])
        for text in ["БИК / SWIFT: 040001234/2", "БИК / SWIFT: 040001234 / ABCD",
                     "БИК/SWIFT: 040001234 / ABCDRU11/2", "ИНН/КПП банка: 1234567894 /",
                     "ИНН / КПП: 1234567894/2", "ИНН/КПП: 1234567894/0034567890"]:
            with self.subTest(text=text):
                self.check(text, [])
                self.assertEqual(supplement(text, RuleDetector().detect(text)), [])

    def test_inline_caption_cannot_override_column(self):
        for header in ["Код товара | ОГРН", "ОГРН | Код товара", "Артикул | Код товара"]:
            text = header + "\nИНН: 1234567894 | нет"
            with self.subTest(header=header):
                self.check(text, [])
                self.assertEqual(supplement(text, RuleDetector().detect(text)), [])
        self.check("ИНН | ОГРН\nИНН: 1234567894 | нет", [("ИНН_ЮЛ", "1234567894")])
        self.check("Код товара | ОГРН\nнет | ОГРН: 1234567890127", [("ОГРН", "1234567890127")])

    def test_sentence_stops_caption(self):
        for text in ["Укажите свой ИНН. 1234567894 - номер заказа.",
                     "Проверьте БИК. 040001234 - код партии.",
                     "Проверьте ОГРН. 1234567890127 - номер товара."]:
            with self.subTest(text=text):
                self.check(text, [])
        self.check("ИНН: 1234567894. Номер заказа.", [("ИНН_ЮЛ", "1234567894")])

    def test_tax_role_in_alias(self):
        aliases = {"ИНН": ["ИНН (ФЛ)", "ИНН (ЮЛ) предприятия"]}
        self.check("ИНН (фл): 1234567894", [], aliases=aliases)
        self.check("ИНН (ФЛ): 123456789047", [("ИНН_ФЛ", "123456789047")], aliases=aliases)
        self.check("ИНН (ЮЛ) предприятия: 123456789047", [], aliases=aliases)
        self.check("ИНН (ЮЛ) предприятия: 1234567894", [("ИНН_ЮЛ", "1234567894")], aliases=aliases)
        self.check("ИНН (ФЛ) | БИК\nИНН: 1234567894 | нет", [], aliases=aliases)
        self.check("ИНН (ФЛ) | БИК\nИНН: 123456789047 | нет", [("ИНН_ФЛ", "123456789047")],
                   aliases=aliases)

    def test_numbered_columns_and_missing_value(self):
        self.check("1. БИК | 2. ОГРН\n040001234 | 1234567890127",
                   [("БИК", "040001234"), ("ОГРН", "1234567890127")])
        self.check("Наименование | БИК\nООО Север | уточняется\nООО Юг | 040001234",
                   [("БИК", "040001234")])
        self.check("Наименование;БИК\nСклад | магазин;040001234", [("БИК", "040001234")])
        for heading in ["Склад | Номер партии", "1. Название | 2. Артикул", "Отдел | Код"]:
            self.check(f"Наименование | БИК\n{heading}\nООО Юг | 040001234", [])

    def test_mixed_header_replaces_finance_column(self):
        for field, value in [("БИК", "040 001 234"), ("ИНН", "1234567894"),
                             ("ОГРН", "1234567890127")]:
            with self.subTest(field=field):
                self.check(f"Название | {field}\nСклад 2 | Артикул\nА | {value}", [])
        self.check("Название | БИК\nСклад 2 | ИНН\nА | 1234567894",
                   [("ИНН_ЮЛ", "1234567894")])
        self.check("Название | БИК\nСклад 2;Артикул\nА;040 001 234", [])

    def test_repeated_number_across_markdown_tables(self):
        value = "040 001 234"
        text = ("| 📎 | | БИК |\r\n| --- | --- | --- |\r\n"
                f"| Склад 2 | | {value} |\r\n| Склад 3 | | Артикул |\r\n"
                f"| А | | {value} |\r\n")
        start = text.index(value)
        self.assertEqual([(s.type, s.start, s.end) for s in supplement(text, [])],
                         [("БИК", start, start + len(value))])

    def test_number_in_name_does_not_end_table(self):
        self.check("Название | БИК\nСклад 2 | нет\nСклад 3 | 040001234\n"
                   "Артикул | 040001235\nСклад 4 | 040001236",
                   [("БИК", "040001234"), ("БИК", "040001235"), ("БИК", "040001236")])

    def test_unknown_column_with_numbered_neighbor(self):
        for name in ["Код позиции", "Код"]:
            with self.subTest(name=name):
                self.check(f"Название | БИК\nСклад 2 | {name}\nБолт | 040001234", [])

    def test_tax_column_moves_to_first_position(self):
        self.check("Название | БИК\nИНН | Позиция 1\n1234567894 | 040001234",
                   [("ИНН_ЮЛ", "1234567894")])

    def test_numeric_rows_keep_financial_columns(self):
        self.check("Название | БИК\nСклад 2 | уточняется\nСклад 3 | \n"
                   "ИНН | 040001234\nЦех 4 | БИК: 040001235\nА | 040001236",
                   [("БИК", "040001234"), ("БИК", "040001235"), ("БИК", "040001236")])
        self.check("ИНН | БИК\n1234567894 | нет\n | 040001234",
                   [("ИНН_ЮЛ", "1234567894"), ("БИК", "040001234")])

    def test_tax_pair(self):
        for caption in ["ИНН/КПП", "ИНН / КПП банка", "ИНН банка / КПП"]:
            for sep in ["/", " / "]:
                with self.subTest(caption=caption, sep=sep):
                    text = f"{caption}: 1234567894{sep}003456789"
                    self.check(text, [("ИНН_ЮЛ", "1234567894")])

    def test_tax_pair_in_table(self):
        self.check("Код | ИНН / КПП банка | Статус\n"
                   "1234567894 | 1234567894 / 003456789 | основной\n"
                   "1234567894 | | пусто",
                   [("ИНН_ЮЛ", "1234567894")])

    def test_original_indices(self):
        text = "📑\r\nНомер заявки\tИНН / КПП банка\tБИК\r\n"
        text += "1234567894\t1234567894/003456789\t040\u00a0001\u202f234\r\n"
        spans = supplement(text, [])
        start = text.rindex("1234567894")
        self.assertEqual([(s.type, s.start, s.end) for s in spans],
                         [("ИНН_ЮЛ", start, start + 10), ("БИК", text.index("040"), len(text) - 2)])

    def test_cells_do_not_shift(self):
        for text in ["БИК банка | | 040001234", "Код товара | ОГРН\n1234567890127 | пусто",
                     "БИК | Комментарий | Номер\n | | 040001234",
                     "ИНН | Код товара\n | 1234567894", "БИК | Компания\n040001234",
                     "Код товара | БИК\n040001234 |", "Код товара | Артикул\nБИК | 040001234",
                     "БИК | Код товара\n\n040001234 | 040001234",
                     "ОГРН | Код\nАртикул | Сумма\n1234567890127 | 0"]:
            with self.subTest(text=text):
                self.check(text, [])

    def test_markdown_header_and_rows(self):
        self.check("| Код товара | ОГРН |\n| --- | --- |\n"
                   "| 1234567890127 | 1234567890127 |\n| 0 | 5000000000039 |",
                   [("ОГРН", "1234567890127"), ("ОГРН", "5000000000039")])

    def test_require_caption_and_checksum(self):
        for text in ["ООО «Тест». Складской номер: 1234567890127",
                     "ОГРН: 1234567890128", "ИНН/КПП: 1234567895/003456789",
                     "ИНН ФЛ: 1234567894", "ИНН ЮЛ: 123456789047",
                     "ИНН: 123456789048", "КПП / ИНН: 1234567894",
                     "ИНН: 0000000000", "БИК: 000000000", "Артикул: 040001234"]:
            with self.subTest(text=text):
                self.check(text, [])

    def test_never_take_first_digits_of_longer_identifier(self):
        for prefix in ["ИНН: 1234567894", "ОГРН: 1234567890127", "БИК: 040001234"]:
            for tail in ["X", "1", "-12", " 001", ".9", "/2", " / 2", "_", "+7", ",8"]:
                with self.subTest(prefix=prefix, tail=tail):
                    self.check(prefix + tail, [])

    def test_previous_spans_have_priority(self):
        text = "БИК: 040001234, ОГРН: 1234567890127"
        for left, right in [(4, 6), (5, 14), (8, 10), (13, 15)]:
            old = [Span(left, right, "БАНК", 0.7)]
            self.assertEqual([s.type for s in supplement(text, old)], ["ОГРН"])
            self.assertEqual(len(old), 1)
        self.assertEqual(len(supplement(text, [Span(0, 5, "БАНК", 0.7)])), 2)
        with self.assertRaises(ValueError):
            supplement(text, [Span(0, len(text) + 1, "БАНК", 0.8)])
        with self.assertRaises(ValueError):
            Span(-1, 5, "БАНК", 0.8)
        existing = RuleDetector().detect(text)
        self.assertTrue(existing)
        self.assertEqual(supplement(text, existing + supplement(text, existing)), [])

    def test_scope(self):
        text = "ИНН: 1234567894, ИНН ФЛ: 123456789047; БИК: 040001234"
        both = [("ИНН_ЮЛ", "1234567894"), ("ИНН_ФЛ", "123456789047")]
        self.check(text, both, types={"ИНН"})
        self.check(text, both[1:], types={"ИНН_ФЛ"})
        self.check(text, [], types=set())
        with self.assertRaises(ValueError):
            supplement(text, [], types={"КПП"})

    def test_literal_alias_is_local(self):
        aliases = {"БИК": ["Код (банк)"]}
        self.check("Код (банк): 040001234", [("БИК", "040001234")], aliases=aliases)
        self.check("Код (банк): 040001234", [])
        self.check("Код банк: 040001234", [], aliases=aliases)
        with self.assertRaises(ValueError):
            supplement("", [], aliases={"БИК": ["код|банк"]})


if __name__ == "__main__":
    unittest.main()

import unittest

from experiments.team_salary import apply
from pii.contracts import Span


class TeamSalaryTests(unittest.TestCase):
    def test_unit_in_header_and_original_offsets(self):
        text = "💼 Цена | Оклад, руб.\r\n200 | 200\r\n500 | 85\u202f000,50  "
        result = apply(text, [])
        self.assertEqual([(s.type, s.start, text[s.start:s.end]) for s in result],
                         [("ЗАРПЛАТА", text.rindex("200"), "200"),
                          ("ЗАРПЛАТА", text.index("85"), "85\u202f000,50")])
        self.assertEqual(apply(text, result), result)

    def test_preserves_price_and_partial_overlap(self):
        text = "Цена | Оклад (руб.)\n500 | 200\n700 | 85 000"
        price = Span(text.index("500"), text.index("500") + 3, "ЗАРПЛАТА", 0.9)
        token = Span(text.index("85"), text.index("85") + 2, "ТОКЕН", 0.9)
        found = [token, price]
        first, added, last = apply(text, found)
        self.assertEqual([first, last], [price, token])
        self.assertEqual(text[added.start:added.end], "200")
        self.assertEqual(found, [token, price])

    def test_requires_unit_and_whole_value(self):
        for header, value in (("Оклад", "85000 руб."), ("Рост оклада, руб.", "500"),
                              ("Оклад, руб.", "85000 и премия"), ("Оклад, руб.", "12.08.2026")):
            with self.subTest(header=header, value=value):
                self.assertEqual(apply(f"Код | {header}\nА | {value}", []), [])

    def test_empty_cell_keeps_header_but_blank_line_ends_table(self):
        text = "Код | Оклад, руб.\nА |\nБ | 50000\n\nВ | 800"
        self.assertEqual([text[s.start:s.end] for s in apply(text, [])], ["50000"])

    def test_year_in_repeated_header(self):
        text = ("Код | Оклад, руб.\nОтдел А | 90000\n2026 | Цена\nТовар | 500\n"
                "Оклад, руб. | 2027\n75000 | Отдел Б")
        self.assertEqual([text[s.start:s.end] for s in apply(text, [])], ["90000", "75000"])

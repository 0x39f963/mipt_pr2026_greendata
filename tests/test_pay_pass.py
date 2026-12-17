"""Небольшие вымышленные проверки для двух независимых режимов."""

import unittest

from experiments.pay_pass import apply_table, apply_text
from pii.contracts import Span
from pii.rules import RuleDetector


def bounds(text, value, start=0):
    i = text.index(value, start)
    return i, i + len(value)


def salaries(spans):
    return [(s.start, s.end) for s in spans if s.type == "ЗАРПЛАТА"]


class PayTextTests(unittest.TestCase):
    def test_extra_words_and_period(self):
        value = "85\u202f000,50 руб./мес."
        text = f"💼 Оклад сотрудника за январь составляет {value}."
        self.assertEqual(salaries(apply_text(text, [])), [bounds(text, value)])

    def test_period_does_not_include_a_new_sentence(self):
        for unit, following in [("руб.", "В год"), ("р.", "За месяц"), ("руб.", "В час")]:
            amount = "85 000 " + unit
            text = f"Оклад: {amount} {following} компания тратит 10 млн."
            self.assertEqual(salaries(apply_text(text, [])), [bounds(text, amount)])
        text = "Оклад: 85 000 руб. в месяц"
        self.assertEqual(salaries(apply_text(text, [])), [bounds(text, "85 000 руб. в месяц")])

    def test_other_payments_and_negation(self):
        for text in ("Штраф за задержку зарплаты составляет 15 000 руб.",
                     "Задолженность по окладу составляет 40 000 руб.",
                     "Премия от оклада составляет 20 000 руб.",
                     "Не указан его оклад: 85 000 руб."):
            with self.subTest(text=text):
                self.assertEqual(apply_text(text, []), [])

    def test_reject_offsets_for_another_document(self):
        span = Span(0, 500, "ТОКЕН", 0.9)
        for method in (apply_text, apply_table):
            with self.assertRaises(ValueError):
                method("Короткий текст", [span])

    def test_multiple_numbers(self):
        text = "Цена 12 000 руб., оклад установлен в размере 55 000 руб. Бонус 900 руб."
        self.assertEqual(salaries(apply_text(text, [])), [bounds(text, "55 000 руб.")])

    def test_text_barriers(self):
        for prefix in ("Оклад не указан. Цена:", "Не оклад:", "Оклад не составляет",
                       "Оклад 12 месяцев назад", "Оклад 100 руб. и цена",
                       "При отсутствии зарплаты:", "Прибавка к окладу составляет",
                       "Цена без учета оклада:", "Не оплачивается оклад",
                       "Оклад |", "Оклад\n", "Оклад" + " " * 100, "Рост оклада составляет"):
            with self.subTest(prefix=prefix):
                text = prefix + " 85 000 руб."
                self.assertNotIn(bounds(text, "85 000 руб."), salaries(apply_text(text, [])))

    def test_salary_increase_is_not_the_salary(self):
        self.assertEqual(apply_text("Увеличение оклада составляет 500 руб.", []), [])

    def test_without_currency(self):
        for value in ("200", "12.04.2027", "123456789", "10 %"):
            self.assertEqual(apply_text("Оклад: " + value, []), [])

    def test_does_not_change_existing_or_duplicate(self):
        text = "Оклад составляет 85 000 руб."
        prior = Span(*bounds(text, "85 000"), "ТОКЕН", 0.88, "format")
        existing = [prior]
        self.assertEqual(apply_text(text, existing), [prior])
        self.assertEqual(existing, [prior])
        once = apply_text(text, [])
        self.assertEqual(apply_text(text, once), once)

    def test_custom_condition_gets_original_coordinates(self):
        value = "85\u00a0000 руб."
        text = f"💼 12 000 руб.\r\n{value} в счет оклада"
        self.assertEqual(apply_text(text, []), [])

        def right_label(original, start, end):
            self.assertEqual(original, text)
            return original[end:].startswith(" в счет оклада")

        result = apply_text(text, [], accept=right_label)
        self.assertEqual(salaries(result), [bounds(text, value)])


class PayTableTests(unittest.TestCase):
    def test_existing_extra_price_and_swapped_headers(self):
        data = "\n85 000 руб. | 12 000 руб.\n90 000 руб. | 14 000 руб."
        for header, expected in [("Цена | Оклад", ["12 000 руб.", "14 000 руб."]),
                                 ("Оклад | Цена", ["85 000 руб.", "90 000 руб."])]:
            text = header + data
            existing = RuleDetector().detect(text)
            result = apply_table(text, existing)
            self.assertEqual(salaries(result), [bounds(text, v) for v in expected])
            self.assertEqual(apply_table(text, result), result)

    def test_repeated_value_and_origin(self):
        text = "Вводная строка 😺\r\n| Цена | Оклад, тыс. руб. |\r\n|---|---|\r\n| 200 | 200 |"
        price = Span(*bounds(text, "200"), "ЗАРПЛАТА", 0.97, "check")
        result = apply_table(text, [price])
        self.assertEqual(salaries(result), [bounds(text, "200", price.end)])
        self.assertEqual(text[result[0].start:result[0].end], "200")

    def test_empty_cells_and_reset(self):
        text = ("Роль\tОклад (рублей в месяц)\tЦена\r\n"
                "А\t\t777\r\nБ\t200\t\r\nсломанная строка\r\nВ\t888\t999")
        self.assertEqual(salaries(apply_table(text, [])), [bounds(text, "200")])

    def test_no_crossing_field(self):
        text = "Склад;Оклад, руб.;Цена\n1;200;85 000 руб."
        occupied = Span(*bounds(text, "200"), "ТОКЕН", 0.97, "format")
        other = Span(*bounds(text, "85 000 руб."), "ТОКЕН", 0.97, "format")
        self.assertEqual(apply_table(text, [occupied, other]), [occupied, other])

    def test_no_guess_for_unreliable_structure(self):
        for text in ("Код | Оклад\nДеталь | 200",
                     "Код | Оклад, руб.\nДеталь | 18.04.2001",
                     "Код | Оклад, руб.\nА | 200 | 300\nБ | 400",
                     "Код | Оклад, руб.\nА;200",
                     "Код | Оклад (руб.\nА | 200",
                     "Код | Оклад, руб.\nВид | Цена\nА | 200"):
            with self.subTest(text=text):
                self.assertEqual(apply_table(text, []), [])

    def test_no_removal_if_partial_or_uncertain(self):
        for header in ("Цена | Оклад", "Сумма | Оклад", "Цена | Количество"):
            text = header + "\n85 000 руб. | 200 руб."
            value = "85 000" if header == "Цена | Оклад" else "85 000 руб."
            prior = Span(*bounds(text, value), "ЗАРПЛАТА", 0.9, "model")
            self.assertIn(prior, apply_table(text, [prior]))

    def test_blocked_salary_cannot_cancel_a_prior_answer(self):
        text = "Цена | Оклад\n200 руб. | 300 руб."
        prior = Span(*bounds(text, "200 руб."), "ЗАРПЛАТА", 0.97, "check")
        token = Span(*bounds(text, "300"), "ТОКЕН", 0.9, "format")
        self.assertEqual(apply_table(text, [prior, token]), [prior, token])

    def test_new_header_with_year_clears_previous_columns(self):
        text = "Цена | Оклад\nЦена 2026 | Стоимость 2026\n200 руб. | 300 руб."
        self.assertEqual(apply_table(text, []), [])

    def test_no_removal_if_salary_column_is_empty(self):
        text = "Цена | Оклад\n85 000 руб. | "
        prior = Span(*bounds(text, "85 000 руб."), "ЗАРПЛАТА", 0.9, "model")
        self.assertEqual(apply_table(text, [prior]), [prior])

    def test_pending_amount_keeps_column_roles(self):
        text = ("Сотрудник | Оклад, руб. | Цена\n"
                "А | уточняется | нет\nБ | 120 000 | 500")
        self.assertEqual(salaries(apply_table(text, [])), [bounds(text, "120 000")])

    def test_no_partial_price_deletion(self):
        text = "Цена | Оклад\n85 000 руб. (с НДС) | 200 руб."
        prior = Span(*bounds(text, "85 000 руб."), "ЗАРПЛАТА", 0.9, "model")
        self.assertIn(prior, apply_table(text, [prior]))

    def test_custom_header_units(self):
        for title, marker in [("Оклад (руб)", "salary"), ("Оклад (т.р.)", "salary"),
                              ("Начислено в условных единицах", "salary_unit")]:
            with self.subTest(title=title):
                text = f"Код | {title}\nВ | 200"
                result = apply_table(text, [], role=lambda h: marker if h == title else None)
                self.assertEqual(salaries(result), [bounds(text, "200")])

    def test_custom_header_rule(self):
        text = "Код | Начислено, руб.\nВ | 200"
        self.assertEqual(apply_table(text, []), [])
        result = apply_table(text, [], role=lambda h: "salary" if h == "Начислено, руб." else None)
        self.assertEqual(salaries(result), [bounds(text, "200")])


if __name__ == "__main__":
    unittest.main()

import unittest

from experiments.number_pass import windows, confirm, supplement_numbers
from pii.contracts import Span
from pii.rules.finance import inn, snils


def sample(n):
    # Контрольные последовательности для тестов получаем вычислением, вне исходных наборов.
    check = snils if n == 11 else inn
    return next(str(x) for x in range(10**(n-1) + 234500, 10**(n-1) + 237000)
                if check(list(map(int, str(x)))))


class NumberTest(unittest.TestCase):
    def test_windows(self):
        for n, kind in [(10, "ИНН_ЮЛ"), (11, "СНИЛС"), (12, "ИНН_ФЛ")]:
            digits = sample(n)
            text = "Справка 📎\r\n" + digits
            w, = windows([text], [[]], radius=4)
            self.assertEqual(text[w.start:w.end], digits)
            self.assertEqual(w.kind, kind)
            self.assertEqual(w.text, digits)
            for prefix in ["Код товара: ", "Заявка № ", "id=", "7" * 5, "АБ"]:
                self.assertFalse(list(windows([prefix+digits], [[]])))
            self.assertFalse(list(windows([text], [[Span(w.start, w.end, kind, .95)]])))

    def test_order_before_semicolon(self):
        for prefix in ["Заказ;", "Заказ (склад) ; ", "order_id; ", "Код товара;"]:
            with self.subTest(prefix=prefix):
                self.assertEqual(list(windows([prefix + "1234567894"], [[]])), [])

    def test_tax_number_after_order_keeps_its_position(self):
        # Пропущенный заказ не расходует лимит окон для следующего поля.
        for size, kind in [(10, "ИНН_ЮЛ"), (12, "ИНН_ФЛ")]:
            digits = sample(size)
            text = f"📎\r\nЗаказ;{digits};ИНН;{digits}"
            w, = windows([text], [[]], limit=1)
            self.assertEqual((w.kind, w.start, w.end), (kind, text.rindex(digits), len(text)))

    def test_order_applies_only_to_adjacent_cell(self):
        for sep in [";", "|", "\t"]:
            with self.subTest(sep=sep):
                for gap in [sep + sep, sep + " " + sep, sep + "\r\n"]:
                    text = "Заказ" + gap + "1234567894"
                    w, = windows([text], [[]])
                    self.assertEqual((w.start, w.end), (len(text) - 10, len(text)))
                self.assertEqual(list(windows(["Заказ" + sep + " № 1234567894"], [[]])), [])

    def test_contiguous(self):
        digits = sample(10)
        w, = windows([digits], [[]])
        offsets = [(0, 0), (0, 4), (4, 10), (0, 0)]
        labels = [("O", 1), ("B-INN", .99), ("I-INN", .80), ("O", 1)]
        self.assertEqual(confirm(w, offsets, labels, .70).confidence, .80)
        self.assertIsNone(confirm(w, offsets, labels, .90))
        self.assertIsNone(confirm(w, offsets[:2], labels, .70))
        self.assertIsNone(confirm(w, [(0, 0), (0, 4), (5, 10)], labels, .70))
        self.assertIsNone(confirm(w, offsets, [("O", 1)]*4, .70))

    def test_limited(self):
        text = ", ".join([sample(10)]*6)
        self.assertEqual(len(list(windows([text], [[]]))), 4)
        self.assertEqual(len(list(windows(["0000000000"], [[]]))), 0)

    def test_unrelated_numbers(self):
        n = sample(10)
        for value in [f"+7 {n}", f"12 {n} 001", f"{n},50 руб.", f"abc/{n}/7",
                      f"order_id={n}", f"Код товара|{n}", f"Тел. {n}", f"Заказ (склад): {n}",
                      f"АРТИКУЛ: {n}", f"Мобильный: +{sample(11)}", f"Код\u00a0товара | {n}"]:
            with self.subTest(value=value):
                self.assertEqual(list(windows([value], [[]])), [])

    def test_supplement(self):
        class Model:
            batch_size = 3

            def tokenizer(self, rows, **options):
                return {"input_ids": [[0, 1, 2, 3] for _ in rows],
                        "offset_mapping": [[(0, 0), (0, 4), (4, 10), (0, 0)] for _ in rows]}

            def _predict(self, rows):
                return [[("O", 1), ("B-INN", .9), ("I-INN", .84), ("O", 1), ("O", 1)]
                        for _ in rows]

        n = sample(10)
        found, count = supplement_numbers(Model(), [n, "id="+n], [[], []], limit=1)
        self.assertEqual(count, 1)
        self.assertEqual(found, [[Span(0, 10, "ИНН_ЮЛ", .84, "rubert:crop")], []])
        w, = windows([n], [[]])
        with self.assertRaises(ValueError):
            confirm(w, [(0, 10)], [], .7)
        self.assertIsNone(confirm(w, [(0, 10)], [("I-INN", .95)], .7))

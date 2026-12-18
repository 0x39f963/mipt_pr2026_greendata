"""Проверка контекста на вымышленных строках без загрузки моделей."""

import unittest
from unittest.mock import Mock

from experiments.role_fields import pin_votes, propose
from pii.contracts import Span


def values(text, mode="window"):
    return [(s.type, text[s.start:s.end]) for s in propose(text, [], mode)]


class RolesTest(unittest.TestCase):
    def test_window_edges(self):
        for n in (19, 20):
            gap = " ещё" * n
            self.assertEqual(values(f"Visa{gap} 10/31"), [("КАРТА_СРОК", "10/31")] if n == 19 else [])
            self.assertEqual(values(f"58000 ₽{gap} доход"), [("ЗАРПЛАТА", "58000 ₽")] if n == 19 else [])
        self.assertEqual(values("Карта" + " " * 400 + "10/31"), [])
        self.assertEqual(values("10/31 и 12000 ₽"), [])
        self.assertEqual(values("Оклад 12345"), [])

    def test_offsets_and_occupied(self):
        text = "🙂 Оклад 42\u202f000 руб./мес. Срок карты 09/29"
        for mode in ("window", "bound"):
            with self.subTest(mode=mode):
                self.assertEqual(values(text, mode), [("ЗАРПЛАТА", "42\u202f000 руб./мес."), ("КАРТА_СРОК", "09/29")])
                start = text.index("000")
                prior = Span(start, start+3, "ТОКЕН", .8)
                existing = [prior]
                additions = propose(text, existing, mode)
                self.assertEqual(existing, [prior])
                self.assertEqual([s.type for s in additions], ["КАРТА_СРОК"])
                self.assertEqual(propose(text, existing + additions, mode), [])
        with self.assertRaises(ValueError):
            propose(text, [], "typo")

    def test_bound_roles(self):
        self.assertEqual(values("А: Срок действия карты?\nБ: 7/2032", "bound"), [("КАРТА_СРОК", "7/2032")])
        self.assertEqual(values("37000 — это оклад", "bound"), [("ЗАРПЛАТА", "37000")])
        self.assertEqual(values("Оклад 43000 или 48000", "bound"), [("ЗАРПЛАТА", "43000")])
        for n in (20, 21):
            text = "Срок карты " + "вот " * n + "11/31"
            self.assertEqual(values(text, "bound"), [("КАРТА_СРОК", "11/31")] if n == 20 else [])

    def test_bound_rejects(self):
        for text in (
            "А: Срок карты?\nА: 09/30", "Срок карты? Отмена. 09/30",
            "Карта клиента 09/30", "Срок карты 65000 09/30", "Пример оклада 78000",
            "Оклад сотрудника. Цена 32000", "Оклад? Новый клиент: 66000",
            "Оклад? Индекс 123456", "Оклад? Код подразделения 123456",
            "Не оклад: 32000", "85000 рублей оклад", "Срок карты 14/31",
        ):
            with self.subTest(text=text):
                self.assertEqual(propose(text, [], "bound"), [])


    def test_window_boundaries_and_other_roles(self):
        for mode in ("window", "bound"):
            for text in ("Доставка 500 руб.", "Export 04/26", "Срок договора 05/26",
                         "Срок картриджа 04/26", "Зарплатная карта 1234", "Оклад 45000 руб. отменён",
                         "Срок полиса 01/29", "Не указан оклад: 85 000 руб.",
                         "Срок карты? Отмена. 09/30", "Налог с оклада 1000 руб.",
                         "Оклад? Индекс 345678", "Оклад? Цена 75000 руб.", "Оклад 26000 — цена",
                         "Зарплата 100%", "Оклад, доб. 105", "Оклад в 2027 году",
                         "Оклад за 2026 год пока не установлен", "Премия к окладу 5000 руб."):
                with self.subTest(mode=mode, text=text):
                    self.assertEqual(values(text, mode), [])
            self.assertEqual(values("З/п 50 000 руб.", mode), [("ЗАРПЛАТА", "50 000 руб.")])

    def test_bound_units_and_year(self):
        for value in ("85 тыс. руб./мес.", "1,5 млн рублей в год", "70 тысяч рублей", "45000"):
            self.assertEqual(values("Оклад " + value, "bound"), [("ЗАРПЛАТА", value)])
        self.assertEqual(values("Оклад 45000\nруб.", "bound"), [("ЗАРПЛАТА", "45000")])
        self.assertEqual(values("Оклад 2026", "bound"), [])
        text = "21000 — оклад 48000 руб."
        self.assertEqual([text[s.start:s.end] for s in propose(text, [Span(0, 5, "ТОКЕН", .8)], "bound")],
                         ["48000 руб."])


class PinVotesTest(unittest.TestCase):
    def test_windows_and_confidence(self):
        nym = Mock()
        self.assertEqual(pin_votes(["пинг", "spindle", ""], nym), [[], [], []])
        nym.detect.assert_not_called()
        text = " " * 100 + "ПИН 1-2 34" + " " * 100
        vote = Span(104, 110, "КАРТА_PIN", .9, "nym")
        nym.detect.return_value = [[Span(104, 110, "КАРТА_PIN", .6, "nym"), vote]]
        self.assertEqual(pin_votes(["", text, ""], nym), [[], [vote], []])
        nym.detect.assert_called_once_with([text], [[(4, 199)]], {"PIN": "КАРТА_PIN"})

    def test_strict_pin_filter(self):
        texts = ["ПИН 5678 " + hint for hint in ("телефона", "симки", "для входа", "карты")]
        vote = Span(4, 8, "КАРТА_PIN", .9, "nym")
        nym = Mock()
        nym.detect.return_value = [[vote] for _ in texts]
        self.assertEqual(pin_votes(texts, nym, strict=False), [[vote] for _ in texts])
        self.assertEqual(pin_votes(texts, nym), [[], [], [], [vote]])
        self.assertEqual(pin_votes(texts, nym, strict=True), [[], [], [], [vote]])

    def test_limit_and_missing_model(self):
        with self.assertRaises(ValueError):
            pin_votes(["PIN"], None)
        nym = Mock()
        nym.detect.return_value = [[]]
        pin_votes([("PIN " + " " * 200) * 12], nym)
        self.assertEqual(len(nym.detect.call_args.args[1][0]), 4)

    def test_pin_cannot_cross_lines_or_other_roles(self):
        for text in ("ПИН\n5678", "ПИН 5678 для доставки", "ПИН указан, CVV 5678", "ПИН 5678 9",
                     "ПИН не помню. Код 5678", "PIN карты? Отмена. 5678"):
            nym = Mock()
            a = text.index("5678")
            nym.detect.return_value = [[Span(a, a+4, "КАРТА_PIN", .9, "nym")]]
            self.assertEqual(pin_votes([text], nym), [[]])

    def test_pin_filters(self):
        texts = ["PIN " + t for t in ("1111 sms", "1234567", "123", "1111 симка SIM",
                                         "12A4", "1111 подъезда", " " * 51 + "1111", "1111")]
        nym = Mock()
        votes = []
        for t in texts:
            value = t.split()[1]
            a = t.index(value)
            votes.append([Span(a, a+len(value), "КАРТА_PIN", .9, "nym")])
        nym.detect.return_value = votes
        self.assertEqual(pin_votes(texts, nym), [[] for _ in texts[:-1]] + votes[-1:])


if __name__ == "__main__":
    unittest.main()

"""Только синтетика. Контракт списков проверяем по типу и исходным границам."""

import unittest

from experiments.inn_caption import additions
from experiments.finance_pass import supplement
from pii.contracts import Span
from pii.rules.finance import snils


def keys(spans):
    return [(s.start, s.end, s.type) for s in spans]


class CaptionTests(unittest.TestCase):
    def test_pairing_and_repeated_values(self):
        text = "📎 ИНН по анкете: 1234567894\r\nИНН: 123456789047. Поле: 1234567894"
        a = text.index("1234567894")
        b = text.index("123456789047")
        c = text.rindex("1234567894")
        same = Span(b, b + 12, "ИНН_ФЛ", .74)
        extra = Span(c, c + 10, "ИНН_ЮЛ", .85)
        result = additions(text, [], [extra, same, same])
        first = (a, a + 10, "ИНН_ЮЛ")
        self.assertEqual(set(result), {"caption", "bert", "union", "agree"})
        self.assertEqual(keys(result["caption"]), [first, *keys([same])])
        self.assertEqual(result["bert"], [same, extra])
        self.assertEqual(keys(result["union"]), [first, *keys([same, extra])])
        self.assertEqual(result["agree"], [same])

    def test_exact_left_context(self):
        long_name = "идентификационный номер налогоплательщика"
        for label in ["инН", "INN", long_name]:
            limit = min(50, 72 - len(label))
            for gap in (limit, limit + 1):
                with self.subTest(label=label, gap=gap):
                    text = label + " " * gap + "1234567894"
                    self.assertEqual(len(additions(text, [], [])["caption"]), int(gap == limit))
        for sep in ".;|!?\n\r\t5":
            with self.subTest(sep=sep):
                self.assertFalse(additions("ИНН " + sep + " поле 1234567894", [], [])["caption"])
        self.assertFalse(additions("НЕИНН: 1234567894", [], [])["caption"])

    def test_existing_and_wrong_confirmation(self):
        text = "ИНН: 1234567894"
        correct = Span(5, 15, "ИНН_ЮЛ", .8)
        prior = [Span(6, 8, "БАНК", .9)]
        self.assertFalse(any(additions(text, prior, [correct]).values()))
        self.assertEqual(keys(prior), [(6, 8, "БАНК")])
        wrong = [Span(5, 15, "ИНН_ФЛ", .8), Span(6, 15, "ИНН_ЮЛ", .8)]
        result = additions(text, [], wrong)
        self.assertFalse(result["bert"])
        self.assertFalse(result["agree"])
        self.assertEqual(keys(result["union"]), keys([correct]))

    def test_filter_before_caption(self):
        for text in ["ИНН: 1234567895", "ИНН Заказ;1234567894", "ИНН: 1234 567894"]:
            self.assertFalse(any(additions(text, [], []).values()))
        number = next(str(x) for x in range(10000234500, 10000237000) if snils(list(map(int, str(x)))))
        text = "ИНН: " + number
        self.assertFalse(any(additions(text, [], [Span(5, 16, "СНИЛС", .8)]).values()))
        self.assertEqual(len(additions(("ИНН: 1234567894\n" * 5), [], [])["caption"]), 4)

    def test_bank_and_caption_are_distinct(self):
        wide = "ИНН по данным выписки составляет 1234567894"
        self.assertEqual(supplement(wide, []), [])
        self.assertEqual(len(additions(wide, [], [])["caption"]), 1)
        table = "Компания | ИНН\nА | 1234567894"
        self.assertEqual(len(supplement(table, [])), 1)
        self.assertFalse(additions(table, [], [])["caption"])


if __name__ == "__main__":
    unittest.main()

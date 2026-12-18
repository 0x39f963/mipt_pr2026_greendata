"""Только синтетические поля. Сравниваем координаты и типы."""

import unittest

from experiments.captions import fit, propose


def sample(i, kind="КАРТА_CVV"):
    text = f"Пробный шифр: {120 + i}"
    return text, [(len(text) - 3, len(text), kind)], str(i % 2)


def rows(n=5):
    return [sample(i) for i in range(n)]


class TestSignatures(unittest.TestCase):
    def test_support(self):
        self.assertFalse(fit(rows(4)))
        self.assertFalse(fit([(t, g, "a") for t, g, _ in rows()]))
        self.assertFalse(fit([(t, g, ("a", f)) for t, g, f in rows()]))
        self.assertFalse(fit([(t, g, (f, "a")) for t, g, f in rows()]))
        self.assertTrue(fit(rows()))

    def test_sources(self):
        self.assertTrue(fit(rows()))
        self.assertFalse(fit(rows(), require_sources=True))
        single = [(t, g, ("a", family)) for t, g, family in rows()]
        self.assertFalse(fit(single, require_sources=True))
        dual = [(t, g, ("source" + family, family)) for t, g, family in rows()]
        self.assertTrue(fit(dual, require_sources=True))
        self.assertFalse(fit(dual[:4] + rows()[4:], require_sources=True))

    def test_tax_checksums(self):
        for kind, number in [("ИНН_ЮЛ", "1234567894"), ("ИНН_ФЛ", "123456789047")]:
            model = {("шифр",): kind}
            text = "Шифр: " + number
            self.assertEqual(propose(text, [], model), [(6, len(text), kind)])
            self.assertFalse(propose(text[:-1] + "0", [], model))

    def test_no_suffix_fallback(self):
        model = {("шифр",): "КАРТА_CVV", ("полный", "шифр"): "ОГРН"}
        self.assertFalse(propose("Не шифр: 452", [], model))
        self.assertFalse(propose("Другой шифр: 452", [], model))
        self.assertFalse(propose("Полный шифр: 452", [], model))
        self.assertFalse(propose("Полный шифр: 452", [(0, 6, "ИМЯ")], model))

    def test_signed_numbers_and_swift(self):
        for kind, valid, invalid in [
            ("ОГРН", "1000000000000", "1000000000001"),
            ("СНИЛС", "10000000009", "10000000008"),
            ("КАРТА_PAN", "4111111111111111", "4111111111111112"),
            ("IBAN", "DE89370400440532013000", "DE88370400440532013000"),
            ("SWIFT", "TESTDE00", "testde00"), ("SWIFT", "TESTDE00", "TESTZZ00"),
        ]:
            with self.subTest(kind=kind, invalid=invalid):
                model = {("шифр",): kind}
                self.assertEqual(propose("Шифр: " + valid, [], model), [(6, 6+len(valid), kind)])
                self.assertFalse(propose("Шифр: " + invalid, [], model))

    def test_device_code(self):
        for kind, digits in (("КАРТА_PIN", "1234"), ("КАРТА_CVV", "456")):
            model = {("шифр",): kind}
            for field in ("Телефон.\nШифр: ", "SMS. Шифр: ", "Симка. Шифр: "):
                self.assertFalse(propose(field + digits, [], model))

    def test_duplicates(self):
        self.assertFalse(fit(rows(4) * 5))
        train = [(t, g, "a") for t, g, _ in rows()]
        copies = train + [(train[0][0], train[0][1], "b")]
        self.assertFalse(fit(copies))
        self.assertFalse(fit(copies[::-1]))
        self.assertFalse(fit(rows() * 5 + [("Пробный шифр:", [], "a")]))
        self.assertFalse(fit(rows() + [(train[0][0], [], "b")]))
        self.assertFalse(fit(rows(19) + [sample(7, "КАРТА_PIN")]))

    def test_denominator(self):
        for bad in [("Пробный шифр:", [], "c"), ("Пробный шифр=тест", [], "c"),
                    sample(70, "КАРТА_PIN"), ("Пробный шифр: 9876", [(14, 17, "КАРТА_CVV")], "c")]:
            self.assertFalse(fit(rows(18) + [bad]))
            self.assertTrue(fit(rows(19) + [bad]))

    def test_no_state(self):
        fit(rows())
        self.assertFalse(fit([]))

    def test_right_stop(self):
        model = fit(rows())
        text = "💡\r\nПРОБНЫЙ ШИФР=768; шифр: 452."
        start = text.index("768")
        last = text.index("452")
        first = (start, start + 3, "КАРТА_CVV")
        second = (last, last + 3, "КАРТА_CVV")
        self.assertEqual(propose(text, [], model), [first, second])
        self.assertEqual(propose(text, [(start - 1, start + 1, "ЛОГИН")], model), [second])
        self.assertFalse(propose("шифр: 1234567", [], model))

    def test_free_text(self):
        train = []
        for i in range(5):
            text = f"{i}. Сектор: добыча руды"
            train.append((text, [(text.index("добыча"), len(text), "ОТРАСЛЬ")], str(i % 2)))
        model = fit(train)
        for text in ["Сектор: цветная металлургия, пункт: иной",
                     "Сектор: «цветная металлургия»\r\nДругое",
                     "Сектор: цветная металлургия. Другое"]:
            start = text.index("цветная")
            end = start + len("цветная металлургия")
            self.assertEqual(propose(text, [], model), [(start, end, "ОТРАСЛЬ")])
        self.assertFalse(propose("Сектор: рыбалка номер: 134", [], model))
        self.assertFalse(propose("Сектор:\nрыбалка", [], model))


if __name__ == "__main__":
    unittest.main()

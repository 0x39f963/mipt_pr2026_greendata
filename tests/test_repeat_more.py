"""Искусственные значения. В проверках сравниваются только координаты и типы."""

import unittest

from experiments.repeat import propose


def span(text, value, kind, last=False):
    start = text.rindex(value) if last else text.index(value)
    return start, start + len(value), kind


class RepeatTest(unittest.TestCase):
    def test_positive(self):
        for label, value, kind in [
            ("Логин", "test_user17", "ЛОГИН"),
            ("Пароль", "Veter#2024x", "ПАРОЛЬ"),
            ("Токен", "abcDEFgh5678vwxyz", "ТОКЕН"),
            ("БИК", "044512345", "БИК"),
            ("SWIFT", "ZZZZRU2X", "SWIFT"),
            ("ИНН", "1123456789", "ИНН_ЮЛ"),
        ]:
            with self.subTest(kind=kind):
                text = f"🔹 {label}: {value} … ввожу {value}, не пускает"
                original = [span(text, value, kind)]
                self.assertEqual(propose(text, original), [span(text, value, kind, last=True)])
                self.assertEqual(original, [span(text, value, kind)])

    def test_multiple_and_earlier(self):
        value, kind = "pilot_user83", "ЛОГИН"
        text = f"{value}. Логин: {value}. Ещё раз {value}."
        start = text.index(value, 1)
        existing = [(start, start + len(value), kind)]
        new = propose(text, existing)
        self.assertEqual(new, [span(text, value, kind), span(text, value, kind, last=True)])
        self.assertEqual(propose(text, existing + new), [])

    def test_short_or_ambiguous(self):
        for label, value, kind in [
            ("CVV", "123", "КАРТА_CVV"), ("PIN", "1234", "КАРТА_PIN"),
            ("Срок", "12/30", "КАРТА_СРОК"), ("Логин", "a_b", "ЛОГИН"),
            ("Пароль", "1234567890", "ПАРОЛЬ"), ("БИК", "000000000", "БИК"),
            ("Дата рождения", "15.07.1998", "ДАТА_РОЖДЕНИЯ"),
        ]:
            text = f"{label}: {value}. Повтор {value}."
            self.assertEqual(propose(text, [span(text, value, kind)]), [])

    def test_no_basis(self):
        text = "Слово pilot_user83. Ещё pilot_user83."
        self.assertEqual(propose(text, [span(text, "pilot_user83", "ЛОГИН")]), [])
        self.assertEqual(propose(text, []), [])

    def test_occupied(self):
        value = "pilot_user83"
        text = f"Логин: {value}. Ещё {value}."
        existing = [span(text, value, "ЛОГИН"), (text.rindex(value)+2, len(text), "URL")]
        self.assertEqual(propose(text, existing), [])

    def test_conflict(self):
        value = "pilot_user83"
        text = f"Логин: {value}. Ещё {value}. Пароль: {value}"
        source = span(text, value, "ЛОГИН")
        self.assertEqual(propose(text, [source, span(text, value, "ПАРОЛЬ", last=True)]), [])
        self.assertEqual(propose(text, [source]), [])

    def test_partial_or_different_role(self):
        value = "pilot_user83"
        for i, template in enumerate([
            "prefix{}", "{}suffix", "{}@test.invalid", "{}.txt", "dir/{}", "{}", "x-{}",
            "Заказ № {}", "Артикул {}", "Пароль: {}", "{} — код заказа", "session={}",
        ]):
            with self.subTest(index=i):
                tail = template.format(value.upper() if template == "{}" else value)
                text = f"Логин: {value}. {tail}"
                self.assertEqual(propose(text, [span(text, value, "ЛОГИН")]), [])


if __name__ == "__main__":
    unittest.main()

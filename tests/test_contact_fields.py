"""Вымышленные примеры, включая отрицательные пары."""
import unittest

from experiments.contact_fields import apply


class FormatsTest(unittest.TestCase):
    def test_phones(self):
        for value in ("+1 000 000 0000", "+71 00 0000 0000", "+71 000 00000000"):
            for key in ("Тел.: ", "☎ Телефон клиента: ", "Позвоните мне по номеру "):
                text = key + value + ", далее паспорт"
                self.assertEqual(apply(text, []), [(len(key), len(key)+len(value), "ТЕЛЕФОН")])

    def test_codes(self):
        for value in ("083", "0001", "8 0 7", "0 0 3 7", "Три ноль два", "четыре три одна две"):
            for key in ("💳 CVV: ", "CVC2 на обороте карты — ", "код безопасности карты: "):
                text = key + value.replace(" ", "\u202f") + "."
                self.assertEqual(apply(text, []), [(len(key), len(text)-1, "КАРТА_CVV")])

    def test_negatives(self):
        for text in (
            "паспорт +71 00 0000 0000", "Телефон. Номер заказа +71 00 0000 0000",
            "телефон: +71 00 0000 0000 8888888", "телефон +71 00\n0000 0000",
            "телефон\n+71 00 0000 0000", "код безопасности: 123",
            "CVV нет, паспорт: 1234 000000", "CVV: 2026-01-01", "CVV 01/2026",
            "карта: 1234 0000 0000 0000", "CVV: 1234 000000", "CVV: 123 из SMS",
            "CVV: OTP 123", "CVV | 123", "CVV\n123", "CVV: один два три четыре пять",
            "CVC: 1 2 3 четыре", "CVV: три 1 2 3", "CVC 1 2 3 4 5", "CVV 123.45",
            "CVV: ПИН карты 0000", "CVV: номер паспорта 1234", "CVV: 123шт",
            "CVV 2025 г.", "CVV: 123 из приложения", "CVV: 123 (SMS)", "CVV: 123-abc",
            "CVV 2026 год", "CVV: 123 декабря", "Карта, код безопасности 123 из приложения",
            "Карта. Код безопасности 333", "карта; код безопасности: 333",
        ):
            with self.subTest(text=text):
                self.assertEqual(apply(text, []), [])

    def test_preserve_and_repeat(self):
        text = "Телефон +71 000 00000000; CVV: два три ноль"
        existing = [(9, 24, "КАРТА_PAN")]
        result = apply(text, existing)
        self.assertEqual(result, [(9, 24, "КАРТА_PAN"), (text.index("два"), len(text), "КАРТА_CVV")])
        self.assertEqual(existing, [(9, 24, "КАРТА_PAN")])
        self.assertEqual(apply(text, result), result)


if __name__ == "__main__":
    unittest.main()

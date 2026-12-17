"""Вымышленные контрасты для переноса проверки роли на логины."""

import unittest

from experiments.login_context import supplement, windows
from pii.contracts import Span


def proposal(text, name, kind="ЛОГИН", score=0.9):
    a = text.index(name)
    return Span(a, a + len(name), kind, score, "synthetic")


class LoginTest(unittest.TestCase):
    def test_direct(self):
        for prefix, name, suffix in (
            ("💬 Логин для входа — «", "выдумка_42", "»."),
            ("My username is ", "orbit.fable_9", "."),
            ('"login": "', "lunar_fable", '"'),
            ("username: ", "login-abc", ""),
            ("Signed in as ", "orbit-fable", "!"),
            ("Имя пользователя в системе: ", "Вымысел", "."),
            ("Вошла под именем ", "лиса_47", ""),
        ):
            text = prefix + name + suffix
            with self.subTest(prefix=prefix):
                direct = supplement(text, [], mode="rule")
                self.assertEqual([(s.type, text[s.start:s.end]) for s in direct], [("ЛОГИН", name)])
                self.assertEqual(supplement(text, []), direct)
                self.assertFalse(supplement(text, [], mode="model"))
                self.assertEqual(len(supplement(text, [], [proposal(text, name)], mode="model")), 1)

    def test_contrast(self):
        name = "fable_42"
        text = "Аккаунт: " + name
        p = proposal(text, name)
        self.assertEqual(windows(text, []), [(0, len(text))])
        self.assertEqual(len(supplement(text, [], mode="format")), 1)
        self.assertFalse(supplement(text, [], [p], mode="rule"))
        self.assertFalse(supplement(text, []))
        for mode in ("model", "combined"):
            self.assertEqual(len(supplement(text, [], [p, p], mode=mode)), 1)
            for bad in (proposal(text, name, "EMAIL"), proposal(text, name[1:]),
                        proposal(text, name, score=0.49)):
                self.assertFalse(supplement(text, [], [bad], mode=mode))
        self.assertFalse(supplement("Логин: Вымысел", [], mode="format"))

    def test_no_field_transfer(self):
        for prefix in ("Артикул ", "SKU ", "Логин: артикул ", "login: email=",
                       "login\n", "user | ", "user; ", "user\t", "login, item: ",
                       "example username: ", "товар user: ", "account: SKU: ",
                       "user.id=", "?username=", "&username=", "https://example.invalid/user=", "поле «логин»: "):
            text = prefix + "fable_42"
            with self.subTest(prefix=prefix):
                self.assertFalse(windows(text, []))
                self.assertFalse(supplement(text, [], [proposal(text, "fable_42")]))

    def test_email_and_boundary(self):
        for value in ("fable_42@example.invalid", "fable_42+tag@example.invalid",
                      '"fable_42"@example.invalid', "fable_42 @example.invalid",
                      "fable_42/abc", "fable_42=abc", "fable_42..x",
                      '"fable_42', "«fable_42”", "«fable_42 next»", "fable_42" * 9):
            text = "username: " + value
            with self.subTest(value=value):
                self.assertFalse(windows(text, []))
                self.assertFalse(supplement(text, [], [proposal(text, "fable_42")]))

    def test_generic_and_technical(self):
        for value in ("failed", "disabled", "is", "null", "не указан", "пользователь",
                      "пример", "not provided", "код_товара", "sku-AB123", "art-234",
                      "password", "SKU-921", "ART-234", "order_42", "config.json", "1234"):
            text = "Login: " + value
            with self.subTest(value=value):
                self.assertFalse(windows(text, []))
                self.assertFalse(supplement(text, [], [proposal(text, value)]))

    def test_existing_and_offsets(self):
        text = "Логин: выдумка_42, username is orbit.fable_9."
        old = [proposal(text, "думка", "EMAIL")]
        result = supplement(text, old)
        self.assertEqual([(s.start, s.end) for s in result],
                         [(text.index("orbit"), len(text) - 1)])
        self.assertFalse(windows(text, old + result))
        self.assertEqual(len(old), 1)

    def test_limit(self):
        part = "Profile. User: fable_42." + " " * 300
        text = part * 7
        cuts = windows(text, [])
        self.assertEqual(len(cuts), 4)
        for a, b in cuts:
            self.assertTrue(0 <= a < b <= len(text) and b - a <= 256)
            self.assertIn("User: fable_42", text[a:b])
        offset = part.index("fable")
        proposals = [Span(i + offset, i + offset + 8, "ЛОГИН", 0.8)
                     for i in range(0, len(text), len(part))]
        self.assertEqual(len(supplement(text, [], proposals)), 4)

    def test_unknown(self):
        with self.assertRaises(ValueError):
            supplement("", [], mode="unknown")

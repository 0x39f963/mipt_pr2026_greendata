"""Пароль-фраза и лишние логины и пароли. Синтетические строки."""
import unittest

from pii.contracts import Span
from pii.role_filters import filter_access, passphrases


def span(text, value, kind, nth=0):
    a = -1
    for _ in range(nth + 1):
        a = text.index(value, a + 1)
    return Span(a, a + len(value), kind, .9, "context")


def values(text, spans, kind):
    return [text[s.start:s.end] for s in spans if s.type == kind]


class PassphraseTest(unittest.TestCase):
    def phrases(self, text):
        return [text[a:b] for a, b in passphrases(text)]

    def test_after_label_and_separator(self):
        self.assertEqual(self.phrases("password = Тихий берег 4821"), ["Тихий берег 4821"])
        self.assertEqual(self.phrases("Пароль от портала: Синий кот 2024."), ["Синий кот 2024"])
        self.assertEqual(self.phrases("Пароль архива «Белый снег 685»"), ["Белый снег 685"])
        self.assertEqual(self.phrases("Временный пароль для архива:\nКрасный мост 7712\nДалее"), ["Красный мост 7712"])

    def test_message_without_label(self):
        self.assertEqual(self.phrases("Сбросили доступ. Вот новый: Зелёный лес 3301"), ["Зелёный лес 3301"])
        self.assertEqual(self.phrases("Держи доступ:\nТёплый ветер 905\n— Спасибо"), ["Тёплый ветер 905"])

    def test_not_a_phrase(self):
        self.assertEqual(self.phrases("Пароль: Смените его 2026"), [])
        self.assertEqual(self.phrases("пароль: qwerty123"), [])
        # Сумма или номер после фразы: значение не кончается на числе.
        self.assertEqual(self.phrases("Доступ к вакансии: Зарплата от 120 000 руб."), [])
        self.assertEqual(self.phrases("Восстановить доступ.\nКарта мир 4276 **** 1234"), [])
        # Без слова о доступе рядом форма ничего не значит.
        self.assertEqual(self.phrases("Адрес склада:\nЛенина дом 12"), [])

    def test_phrase_replaces_first_word(self):
        text = "Пароль: Тихий берег 4821, логин ivanov"
        out = filter_access(text, [span(text, "Тихий", "ПАРОЛЬ"), span(text, "Тихий", "ИМЯ"),
                                   span(text, "ivanov", "ЛОГИН")])
        self.assertEqual(values(text, out, "ПАРОЛЬ"), ["Тихий берег 4821"])
        self.assertEqual(values(text, out, "ИМЯ"), [])
        self.assertEqual(values(text, out, "ЛОГИН"), ["ivanov"])
        self.assertEqual(filter_access(text, out), out)


class AccessJunkTest(unittest.TestCase):
    def test_login_fragment_dropped(self):
        text = "Пользователь administrator вошёл; user_id = 5; getUser(x)"
        for value, nth in (("istrator", 0), ("user", 0), ("getUser", 0)):
            with self.subTest(value=value):
                self.assertEqual(filter_access(text, [span(text, value, "ЛОГИН", nth)]), [])

    def test_login_kept(self):
        text = "Логин: ivanov.pp, вход user@host"
        for value in ("ivanov.pp", "user"):
            with self.subTest(value=value):
                kept = [span(text, value, "ЛОГИН")]
                self.assertEqual(filter_access(text, kept), kept)

    def test_password_junk_dropped(self):
        text = "Мы выехали Москва утром; cfg.items[0]; secret_key=; x,abc"
        for value in ("Москва", "cfg.items[", "secret_key=", ",abc"):
            with self.subTest(value=value):
                self.assertEqual(filter_access(text, [span(text, value, "ПАРОЛЬ")]), [])

    def test_password_kept(self):
        text = "Пароль: Солнышко; pwd Kq7#mz9! и дальше"
        for value in ("Солнышко", "Kq7#mz9!"):
            with self.subTest(value=value):
                kept = [span(text, value, "ПАРОЛЬ")]
                self.assertEqual(filter_access(text, kept), kept)


if __name__ == "__main__":
    unittest.main()

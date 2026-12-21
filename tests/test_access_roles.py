"""Пароль-фраза и лишние логины и пароли. Синтетические строки."""
import os
import unittest
from unittest.mock import patch

from pii.contracts import Span
from pii.role_filters import filter_access, passphrases


def span(text, value, kind, nth=0, source="context"):
    a = -1
    for _ in range(nth + 1):
        a = text.index(value, a + 1)
    return Span(a, a + len(value), kind, .9, source)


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
        # Замечания критика: «новый», «секретарь», «Passport», суммы оплаты.
        for text in ("Новый адрес:\nЛенина дом 123", "Секретарь: Иванов доб 123",
                     "Passport: Valid until 2030", "Доступ к вакансии: Оклад от 90000 руб.",
                     "Доступ к вакансии: Зарплата от 120\u00a0000 руб.",
                     "Новый договор: Оклад составил 90000 руб.", "Пароль: Оклад составил 90000"):
            with self.subTest(text=text):
                self.assertEqual(self.phrases(text), [])

    def test_ocr_spaces(self):
        self.assertEqual(self.phrases("Пароль: Синий  кот 2024"), ["Синий  кот 2024"])
        self.assertEqual(self.phrases("Пароль:\u00a0Синий\u00a0кот\u00a02024"), ["Синий\u00a0кот\u00a02024"])

    def test_phrase_replaces_first_word(self):
        text = "Пароль: Тихий берег 4821, логин ivanov"
        out = filter_access(text, [span(text, "Тихий", "ПАРОЛЬ"), span(text, "Тихий", "ИМЯ"),
                                   span(text, "ivanov", "ЛОГИН")])
        self.assertEqual(values(text, out, "ПАРОЛЬ"), ["Тихий берег 4821"])
        self.assertEqual(values(text, out, "ИМЯ"), [])
        self.assertEqual(values(text, out, "ЛОГИН"), ["ivanov"])
        self.assertEqual(filter_access(text, out), out)

    def test_longer_label_password_kept(self):
        for text, value in (("Пароль: «Blue sky 1234#Ab»", "Blue sky 1234#Ab"),
                            ("Пароль: «Тихий берег 4821!»", "Тихий берег 4821!")):
            with self.subTest(text=text):
                kept = [span(text, value, "ПАРОЛЬ", source="label")]
                self.assertEqual(filter_access(text, kept), kept)

    def test_phrase_does_not_cover_other_types(self):
        text = "Пароль: Тихий берег 4821"
        other = [span(text, "4821", "ДОМ_КВАРТИРА")]
        self.assertEqual(filter_access(text, other), other)
        strong = [span(text, "Тихий", "ИМЯ", source="label")]
        self.assertEqual(filter_access(text, strong), strong)

    def test_instruction_first_word_dropped(self):
        text = "Пароль: Смените его 2026"
        self.assertEqual(filter_access(text, [span(text, "Смените", "ПАРОЛЬ")]), [])

    def test_salary_survives_upgraded(self):
        """Фильтр один раз в конце: правило зарплаты успевает занять сумму, ложного пароля нет."""
        from pii.rules import RuleDetector
        from pii.text_pipeline import TextPipeline
        from experiments.upgrade import Upgraded

        class Empty:
            batch_size, threshold = 2, .95

            def detect(self, _):
                return []

        guard = Empty()
        guard.detector = Empty()
        with patch.dict(os.environ, {"PII_NYM": "", "PII_CONTEXT": ""}):
            base = TextPipeline([RuleDetector(), Empty(), guard], final_access=False)
        text = "Новый договор: Оклад составил 90000 руб."
        found, = Upgraded(base, ("pay",)).detect_many([text])
        self.assertIn("ЗАРПЛАТА", [s.type for s in found])
        self.assertNotIn("ПАРОЛЬ", [s.type for s in found])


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
        for text, value in (("Мы выехали Москва утром", "Москва"), ("cfg.items[0]", "cfg.items["),
                            ("api_key= x", "api_key="), ("x,abc", ",abc")):
            with self.subTest(value=value):
                self.assertEqual(filter_access(text, [span(text, value, "ПАРОЛЬ")]), [])

    def test_password_kept(self):
        text = "Пароль: Солнышко; pwd Kq7#mz9! и дальше"
        for value in ("Солнышко", "Kq7#mz9!"):
            with self.subTest(value=value):
                kept = [span(text, value, "ПАРОЛЬ")]
                self.assertEqual(filter_access(text, kept), kept)

    def test_label_values_kept(self):
        """Подписанные значения из разбора формы не трогаем, даже похожие на мусор."""
        for text, value in (('Password: "Qx7="', "Qx7="), ("Пароль: «,Qx7»", ",Qx7"),
                            ("Sunrise (пароль)", "Sunrise"), ("Canyon — password", "Canyon")):
            with self.subTest(text=text):
                kept = [span(text, value, "ПАРОЛЬ", source="label")]
                self.assertEqual(filter_access(text, kept), kept)
        for text, value in (("Логин: ivanov(админ)", "ivanov"), ("Логин: ivanov[активен]", "ivanov")):
            with self.subTest(text=text):
                kept = [span(text, value, "ЛОГИН", source="label")]
                self.assertEqual(filter_access(text, kept), kept)

    def test_table_header_far_above(self):
        text = "Username;Password\nalpha;Winter\nbravo;Canyon\ncharlie;Endless\ndelta;Tulips\necho;Sunset"
        spans = [span(text, v, "ПАРОЛЬ") for v in ("Winter", "Canyon", "Endless", "Tulips", "Sunset")]
        self.assertEqual(filter_access(text, spans), spans)

    def test_context_words(self):
        for text, value, kind in (("Пapоль: Лето", "Лето", "ПАРОЛЬ"), ("Credentials: user / Orchid", "Orchid", "ПАРОЛЬ"),
                                  ("Логинivanov", "ivanov", "ЛОГИН")):
            with self.subTest(text=text):
                kept = [span(text, value, kind)]
                self.assertEqual(filter_access(text, kept), kept)


if __name__ == "__main__":
    unittest.main()

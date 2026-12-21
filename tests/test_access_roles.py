"""Пароль-фраза «Слово слово 1234» в последнем шаге. Синтетические строки."""
import os
import unittest
from unittest.mock import patch

from pii.contracts import Span
from pii.role_filters import filter_access, passphrases


def span(text, value, kind, source="context"):
    a = text.index(value)
    return Span(a, a + len(value), kind, .9, source)


def values(text, spans, kind):
    return [text[s.start:s.end] for s in spans if s.type == kind]


class Empty:
    batch_size, threshold = 2, .95

    def detect(self, _):
        return []


def upgraded():
    """Настоящие правила, шаг pay и принятая цепочка PII_B34_ALL, модели пустые."""
    from experiments.accepted_chain import resolve_accepted_rules
    from experiments.upgrade import Upgraded
    from pii.rules import RuleDetector
    from pii.text_pipeline import TextPipeline

    guard = Empty()
    guard.detector = Empty()
    with patch.dict(os.environ, {"PII_NYM": "", "PII_CONTEXT": ""}):
        base = TextPipeline([RuleDetector(), Empty(), guard])
    base.final_access = False
    engine = Upgraded(base, ("pay",))
    engine.accepted_rules = resolve_accepted_rules("release", ("release",), {"PII_B34_ALL": "1"})[0]
    return engine


class PassphraseTest(unittest.TestCase):
    def phrases(self, text, spans=()):
        return [text[a:b] for (a, b), _ in passphrases(text, spans)]

    def test_after_label_and_separator(self):
        self.assertEqual(self.phrases("password = Тихий берег 4821"), ["Тихий берег 4821"])
        self.assertEqual(self.phrases("DB_PASS=Тихий берег 4821"), ["Тихий берег 4821"])
        self.assertEqual(self.phrases("Пароль от портала: Синий кот 2024."), ["Синий кот 2024"])
        self.assertEqual(self.phrases("Пароль архива «Белый снег 685»"), ["Белый снег 685"])
        self.assertEqual(self.phrases("Временный пароль для архива:\nКрасный мост 7712\nДалее"), ["Красный мост 7712"])

    def test_message_without_label(self):
        self.assertEqual(self.phrases("Сбросили доступ. Вот новый: Зелёный лес 3301"), ["Зелёный лес 3301"])
        self.assertEqual(self.phrases("Держи доступ:\nТёплый ветер 905\n— Спасибо"), ["Тёплый ветер 905"])
        self.assertEqual(self.phrases("Пароль пришлю ниже, не пересылай.\nТёплый ветер 905"), ["Тёплый ветер 905"])

    def test_ocr_spaces(self):
        self.assertEqual(self.phrases("Пароль: Синий  кот 2024"), ["Синий  кот 2024"])
        self.assertEqual(self.phrases("Пароль:\u00a0Синий\u00a0кот\u00a02024"), ["Синий\u00a0кот\u00a02024"])

    def test_not_a_phrase(self):
        for text in (
            "Пароль: Смените его 2026", "Пароль: «Смените его 2026»", "пароль: qwerty123",
            "Адрес склада:\nЛенина дом 12", "Восстановить доступ.\nКарта мир 4276 **** 1234",
            # Первое ревью.
            "Новый адрес:\nЛенина дом 123", "Секретарь: Иванов доб 123", "Passport: Valid until 2030",
            "Доступ к вакансии: Оклад от 90000 руб.", "Доступ к вакансии: Зарплата от 120\u00a0000 руб.",
            "Новый договор: Оклад составил 90000 руб.", "Пароль: Оклад составил 90000",
            # Второе ревью.
            "Вот новый адрес: Ленина дом 123", "Парламент: Закон номер 123", "Boarding pass: Valid until 2030",
            "ПропускPASS: Valid until 2030", "Пароль: Qx123\nАдрес: Ленина дом 123",
            "Password: Qx123\nAddress: Baker street 221", "Новое значение: Ленина дом 123",
            "Новый пароль: Qx123\nГород: Казань офис 123",
            # Третье ревью.
            "Пароль: Qx123; Адрес: Ленина дом 123", "Password: Qx123  Address: Baker street 221",
            "Парольная политика: Смена каждые 180 дней", "Password: Blue sky 1234 USD",
            "Пароль выдал Иванов доб 123",
        ):
            with self.subTest(text=text):
                self.assertEqual(self.phrases(text), [])

    def test_first_word_replaced(self):
        text = "Пароль: Тихий берег 4821, логин ivanov"
        for source in ("label", "context", "r4:password_label"):
            with self.subTest(source=source):
                out = filter_access(text, [span(text, "Тихий", "ПАРОЛЬ", source), span(text, "ivanov", "ЛОГИН")])
                self.assertEqual(values(text, out, "ПАРОЛЬ"), ["Тихий берег 4821"])
                self.assertEqual(values(text, out, "ЛОГИН"), ["ivanov"])
                self.assertEqual(filter_access(text, out), out)
        out = filter_access(text, [span(text, "Тихий", "ИМЯ", "nym")])
        self.assertEqual(values(text, out, "ПАРОЛЬ"), ["Тихий берег 4821"])
        self.assertEqual(values(text, out, "ИМЯ"), [])

    def test_other_overlaps_keep_original(self):
        text = "Пароль: Тихий берег 4821"
        for kept in ([span(text, "4821", "ДОМ_КВАРТИРА")], [span(text, "Тихий", "ИМЯ", "label")],
                     [span(text, "Тихий", "ГОРОД", "context")], [span(text, "Тихий", "УЛИЦА", "context")],
                     [span(text, "Тихий", "ЛОГИН", "context")], [span(text, "Тихий берег 4821", "ПАРОЛЬ", "tc3:x")]):
            with self.subTest(kept=kept):
                self.assertEqual(filter_access(text, kept), kept)

    def test_confirmed_password_bounds_kept(self):
        for text, value in (("Пароль: «Blue sky 1234#Ab»", "Blue sky 1234#Ab"),
                            ("Пароль: «Тихий берег 4821!»", "Тихий берег 4821!"),
                            ("Сброс пароля:\nВаш пароль 1234#Ab", "1234#Ab"),
                            ("Credentials:\nYour password 1234#Ab", "1234#Ab"),
                            ("Credentials:\nYour password 1234!", "1234!"),
                            ("Пароль: «Смените его 2026»", "Смените его 2026")):
            with self.subTest(text=text):
                kept = [span(text, value, "ПАРОЛЬ", "label")]
                self.assertEqual(filter_access(text, kept), kept)
                kept = [span(text, value, "ПАРОЛЬ", "context")]
                self.assertEqual(filter_access(text, kept), kept)

    def test_expiry_words_keep_password(self):
        for text, value in (("Пароль: Лето действует 365 дней", "Лето"), ("Пароль: Лето до 2027 года", "Лето"),
                            ("Password: Orchid expires 2027", "Orchid"), ("Password: Orchid до 2027 года", "Orchid"),
                            ("Пароль: Лето\u00a0действует\u00a0365 дней", "Лето")):
            with self.subTest(text=text):
                kept = [span(text, value, "ПАРОЛЬ", "label")]
                self.assertEqual(filter_access(text, kept), kept)

    def test_part_of_first_word_kept(self):
        text = "Пароль: Летом тепло 1234"
        kept = [span(text, "Лето", "ПАРОЛЬ", "label")]
        self.assertEqual(filter_access(text, kept), kept)

    def test_surname_with_extension_kept(self):
        text = "Пароль выдал Иванов доб 123"
        kept = [span(text, "Иванов", "ФАМИЛИЯ", "nym")]
        self.assertEqual(filter_access(text, kept), kept)

    def test_no_shape_filters(self):
        """Обрывки, мусор и чужие источники не удаляются: фильтры по форме убраны из правки."""
        cases = (("Логин: ivanov(админ)", "ivanov", "ЛОГИН", "r4:login_label"),
                 ("Username: alice[active]", "alice", "ЛОГИН", "r4:login_label"),
                 ("Логин: ivanovПароль: Лето", "ivanov", "ЛОГИН", "r4:login_label"),
                 ('dbpass="Qx7wDFe4="', "Qx7wDFe4=", "ПАРОЛЬ", "tc3:tc3_password_fn"),
                 ("proxyUser: ivanov.pp(admin)", "ivanov.pp", "ЛОГИН", "tc3:tc3_login_fn"),
                 ("Лoгинivanov", "ivanov", "ЛОГИН", "context"), ("Pаssword: Orchid", "Orchid", "ПАРОЛЬ", "context"),
                 ("Пapоль: Qx7=", "Qx7=", "ПАРОЛЬ", "context"), ("Sign in with alice / Orchid", "Orchid", "ПАРОЛЬ", "context"),
                 ("Username;Password\n" + "alice;Winter\n" * 17 + "bob;Orchid", "Orchid", "ПАРОЛЬ", "context"))
        for text, value, kind, source in cases:
            with self.subTest(text=text[:30]):
                kept = [span(text, value, kind, source)]
                self.assertEqual(filter_access(text, kept), kept)

    def test_page_city_kept(self):
        text = "Новый пароль: Qx123\nГород: Казань офис 123"
        kept = [span(text, "Казань", "ГОРОД", "context")]
        self.assertEqual(filter_access(text, kept), kept)


class ChainTest(unittest.TestCase):
    """Фильтр один раз в конце Upgraded, после принятых правил и правила зарплаты."""

    def test_salary_and_rule_sources(self):
        engine = upgraded()
        cases = (("Новый договор: Оклад составил 90000 руб.", "ЗАРПЛАТА", None),
                 ("Логин: ivanov(админ)", "ЛОГИН", "ivanov"), ("Логин: ivanov[активен]", "ЛОГИН", "ivanov"),
                 ("Username: alice[active]", "ЛОГИН", "alice"))
        texts = [t for t, _, _ in cases]
        with patch.dict(os.environ, {"PII_B34_ALL": "1"}):
            plain = engine.detect_many(texts)
        for (text, kind, value), found in zip(cases, plain):
            with self.subTest(text=text):
                self.assertIn(kind, [s.type for s in found])
                if value:
                    self.assertIn(value, values(text, found, kind))
                self.assertNotIn("ПАРОЛЬ", [s.type for s in found])

    def test_expiry_in_chain(self):
        texts = ["Пароль: Лето действует 365 дней", "Пароль: Лето до 2027 года", "Password: Orchid expires 2027",
                 "Password: Orchid до 2027 года"]
        for text, found in zip(texts, upgraded().detect_many(texts)):
            with self.subTest(text=text):
                self.assertEqual(values(text, found, "ПАРОЛЬ"), [text.split()[1]])

    def test_neighbour_fields_in_chain(self):
        cases = (("Пароль: Qx123; Адрес: Ленина дом 123", "Ленина дом 123"),
                 ("Password: Qx123  Address: Baker street 221", "Baker street 221"),
                 ("Парольная политика: Смена каждые 180 дней", "Смена каждые 180"),
                 ("Password: Blue sky 1234 USD", "Blue sky 1234"))
        found = upgraded().detect_many([t for t, _ in cases])
        for (text, wrong), spans in zip(cases, found):
            with self.subTest(text=text):
                self.assertNotIn(wrong, values(text, spans, "ПАРОЛЬ"))

    def test_phrase_in_chain(self):
        text = "Пароль от портала: Тихий берег 4821"
        found, = upgraded().detect_many([text])
        self.assertEqual(values(text, found, "ПАРОЛЬ"), ["Тихий берег 4821"])


if __name__ == "__main__":
    unittest.main()

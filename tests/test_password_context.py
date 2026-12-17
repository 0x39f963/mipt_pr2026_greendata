"""Только искусственные строки и исходные координаты."""

import unittest

from experiments.password_context import supplement, windows
from pii.contracts import Span

FAKE = "Макет7_X"
KIND = "ПАРОЛЬ"


def candidate(text, score=0.81):
    a = text.index(FAKE)
    return Span(a, a+len(FAKE), KIND, score)


class PasswordContextTest(unittest.TestCase):
    def test_bilingual(self):
        for prefix, suffix in (("🌐 Пароль для входа — «", "»."), ("Пароль от почты: ", "."),
                               ("Your password for the portal is ", "."), ("Passphrase = '", "'"),
                               ("Password was ", "")):
            text = prefix + FAKE + suffix
            target = candidate(text)
            for mode in ("format", "rule", "combined"):
                spans = supplement(text, [], mode=mode)
                self.assertEqual([(s.start, s.end, s.type) for s in spans],
                                 [(target.start, target.end, KIND)])
            self.assertFalse(supplement(text, [], mode="model"))

    def test_role_pairs(self):
        for prefix in ("Шаблон пароля: ", "Пример. Введите пароль: ", "Фильм Пароль: ",
                       "Игра Пароль: ", "Example password: ", "Movie title Password: ",
                       "Choose a password: ", "OTP password: ", "Password: login=",
                       "Password:\n", "Пароль | Артикул: ", "Password policy: ",
                       "Password: user id ", "Password reset link: ", "Пароль: \t"):
            text = prefix + FAKE
            for mode in ("model", "combined", "rule"):
                self.assertEqual(supplement(text, [], [candidate(text)], mode=mode), [])

    def test_placeholders_and_instructions(self):
        for text in ("password: {sample8}", "пароль: ***a42", "password: NULL",
                     "password: ${USER_1}", "пароль: скрыт", "password: required",
                     "password: 8chars", "пароль: 12-символов", "password: placeholder_1",
                     "Password must be 8 characters", "Пароль: минимум 8 знаков",
                     "password: 'fake42", "Password: <user42>"):
            self.assertFalse(windows(text, []))
        self.assertTrue(supplement("Example password: " + FAKE, [], mode="format"))

    def test_right_context_blocks_every_mode(self):
        for prefix, suffix in (("Пароль: ", " из SMS"), ("Пароль: ", " из смс"),
                               ("password: ", " via SMS"), ("Пароль: ", " (одноразовый)"),
                               ("Пароль: ", " (пример)"), ("Пароль: «", "» из смс"),
                               ('password: "', '" (example)'), ("pwd: '", "' via SMS"),
                               ("Пароль: ", "(пример)"), ("Пароль: ", " (из SMS)"),
                               ("Пароль: ", " из SMS: доставлен"),
                               ("Пароль: ", " (одноразовый пароль)")):
            text = prefix + FAKE + suffix
            self.assertFalse(windows(text, []))
            for mode in ("format", "rule", "model", "combined"):
                self.assertFalse(supplement(text, [], [candidate(text)], mode=mode))

    def test_right_context_stops_at_next_field(self):
        for suffix in (". Затем пришло SMS.", "; одноразовый код отправлен",
                       " SMS: доставлено", " SMS-код: удалён", ", пример в справке", "\nиз смс", " | OTP: удалён"):
            text = "Пароль: " + FAKE + suffix
            vote = candidate(text)
            for mode in ("format", "rule", "model", "combined"):
                found, = supplement(text, [], [vote], mode=mode)
                self.assertEqual((found.start, found.end), (vote.start, vote.end))

    def test_model(self):
        text = "Password " + FAKE
        s = candidate(text)
        self.assertFalse(supplement(text, [], [s], mode="rule"))
        self.assertFalse(supplement(text, []))
        for mode in ("model", "combined"):
            result = supplement(text, [], [s, s], mode=mode)
            self.assertEqual([x.confidence for x in result], [s.confidence])
            for wrong in (candidate(text, 0.49), Span(s.start, s.end-1, KIND, 1),
                          Span(s.start, s.end, "ЛОГИН", 1)):
                self.assertFalse(supplement(text, [], [wrong], mode=mode))

    def test_overlap(self):
        text = "Пароль: " + FAKE + "; Password is " + FAKE
        first, second = supplement(text, [])
        self.assertLessEqual(first.end, second.start)
        existing = [Span(first.end-1, first.end+1, "ЛОГИН", 1)]
        self.assertEqual(supplement(text, existing, [first]), [second])
        self.assertEqual(len(existing), 1)
        self.assertFalse(windows(text, [first, second]))

    def test_limits(self):
        text = ("Password " + FAKE + ". " + "x"*300 + " ") * 7
        regions = windows(text, [])
        self.assertEqual(len(regions), 4)
        self.assertTrue(all(0 <= a < b <= len(text) and b-a <= 256 for a,b in regions))
        all_hits = supplement(text, [], mode="format")
        self.assertEqual(len(supplement(text, [], all_hits, mode="model")), 4)
        with self.assertRaises(ValueError):
            supplement("", [], mode="wrong")

    def test_brackets(self):
        for opening, closing in (("(", ")"), ("[", "]"), ("", "")):
            for token in (FAKE, FAKE + "(x)"):
                prefix = opening + "пароль для входа: "
                text = prefix + token + closing
                found = supplement(text, [])
                self.assertEqual([(s.start,s.end) for s in found], [(len(prefix),len(prefix)+len(token))])

        for text in ("Пароль: " + FAKE + ")", "(Пароль: " + FAKE + "(x)", "(Пароль: " + FAKE + "))",
                     "(Пароль: " + FAKE + ")()"):
            self.assertEqual([s.end for s in supplement(text, [])], [len(text)])

    def test_compound_names(self):
        for text in ("passphrase-sha256", "/api/v1/passphrase-hash256/check", "Схема: паролем-тест1"):
            self.assertFalse(windows(text, []))
            self.assertFalse(supplement(text, [], mode="format"))

    def test_typographic_separators(self):
        for sep in (":\u00a0", " − ", " - ", "\u202f—\u202f"):
            prefix = "🌐 Пароль для входа" + sep
            text = prefix + FAKE
            self.assertEqual([(s.start, s.end) for s in supplement(text, [])], [(len(prefix), len(text))])

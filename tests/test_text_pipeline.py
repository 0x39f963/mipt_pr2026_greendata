"""Интеграция дополнительных детекторов без модели и данных заказчика."""
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from experiments import card_context, international_context, login_context, password_context
from pii.contracts import Span
from pii.text_pipeline import TextPipeline, supplement


class Empty:
    batch_size = 2
    threshold = .95

    def detect(self, _):
        return []


class PipelineTest(unittest.TestCase):
    def setUp(self):
        config = patch.dict(os.environ, {"PII_NYM": "", "PII_CONTEXT": ""})
        config.start()
        self.addCleanup(config.stop)
        self.guard = Empty()
        self.guard.detector = Empty()
        self.engine = TextPipeline([Empty(), Empty(), self.guard])

    def test_empty_batch_and_order(self):
        self.assertEqual(self.engine.detect_many([]), [])
        self.assertEqual(self.engine.detect_many([" ", "слово"]), [[], []])
        self.assertEqual(self.guard.detector.threshold, .95)
        self.assertEqual(self.engine.guard.threshold, .85)

    def test_access_votes_only_from_own_window(self):
        text = "x " * 100 + "Аккаунт: fable_42. Password Макет7_X." + " x" * 100
        username, = login_context.windows(text, [])
        password, = password_context.windows(text, [])
        self.assertNotEqual(username, password)

        # Оба значения целиком видны из каждого окна. Меняем только источник ответа.
        def observations(swap):
            def detect(texts, windows, mapping):
                votes = []
                for label, value, origin in (
                    ("USERNAME", "fable_42", password if swap else username),
                    ("PASSWORD", "Макет7_X", username if swap else password),
                ):
                    start = text.index(value)
                    if label in mapping and origin in windows[0]:
                        votes.append(Span(start, start + len(value), mapping[label], .9, "nym"))
                return [votes]

            self.engine.nym = SimpleNamespace(detect=detect)
            found, = self.engine.detect_many([text])
            return [s.type for s in found]

        self.assertEqual(observations(False), ["ЛОГИН", "ПАРОЛЬ"])
        self.assertEqual(observations(True), [])

    def test_payment_votes_only_from_own_window(self):
        text = "x " * 100 + "123 (CVV). Банк TESTDEXX." + " x" * 100
        card, = card_context.windows(text, [])
        bank, = international_context.windows(text, [])
        self.assertNotEqual(card, bank)
        # Оба значения лежат в пересечении. Одной проверки границ недостаточно.
        for value in ("123", "TESTDEXX"):
            start = text.index(value)
            self.assertTrue(max(card[0], bank[0]) <= start < start + len(value) <= min(card[1], bank[1]))

        mappings = {}

        def observations(swap):
            def detect(texts, windows, mapping):
                votes = []
                for window in windows[0]:
                    mappings[window] = set(mapping)
                for label, value, origin in (
                    ("CVV", "123", bank if swap else card),
                    ("SWIFT_BIC", "TESTDEXX", card if swap else bank),
                ):
                    if label in mapping and origin in windows[0]:
                        start = text.index(value)
                        votes.append(Span(start, start + len(value), mapping[label], .9, "nym"))
                return [votes]

            self.engine.nym = SimpleNamespace(detect=detect)
            found, = self.engine.detect_many([text])
            return [s.type for s in found]

        self.assertEqual(observations(False), ["КАРТА_CVV", "SWIFT"])
        self.assertEqual(observations(True), [])
        self.assertEqual(mappings[card], {"CVV", "CREDIT_DEBIT_CARD"})
        self.assertEqual(mappings[bank], {"IBAN", "SWIFT_BIC"})

    def test_priority(self):
        occupied = Span(0, 4, "ЛОГИН", .9)
        competing = Span(1, 3, "ПАРОЛЬ", 1.)
        self.assertEqual(supplement("abcd", [occupied], [occupied], [competing], [], []), [occupied])

    def test_context_only_adds_free_fields(self):
        self.engine.context = SimpleNamespace()
        answer = [(0, 1, "ЗАРПЛАТА", .99), (1, 2, "КАРТА_СРОК", .99),
                  (2, 3, "БАНК", .8), (3, 4, "ЛОГИН", .799), (4, 5, "ПАРОЛЬ", .95)]
        occupied = Span(4, 5, "ГОРОД", .5)
        with patch("experiments.r18_context.scored", return_value=answer):
            self.assertEqual(self.engine._context("abcde", [occupied]),
                             [Span(2, 3, "БАНК", .8, "context"), occupied])

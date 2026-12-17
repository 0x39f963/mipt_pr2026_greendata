import unittest
from experiments.cascade import compare
from pii.contracts import Span
from pii.rules import RuleDetector


class FakeDetector:
    threshold = .95
    batch_size = 4

    @property
    def detector(self):
        return self

    def detect_many(self, texts):
        return [[] for _ in texts]


class CompareTest(unittest.TestCase):
    def test_isolation(self):
        text = "Оклад составляет 80 000 руб."
        ds = RuleDetector(), FakeDetector(), FakeDetector()
        variants = compare([text], ds).variants
        self.assertEqual(variants["base"], [[]])
        self.assertEqual(variants["pay_text"][0][0].type, "ЗАРПЛАТА")
        self.assertEqual(variants["combined"], [[]])
        self.assertEqual(ds[-1].threshold, .95)

    def test_failure(self):
        class Broken(FakeDetector):
            def detect_many(self, texts):
                if self.threshold != .95:
                    raise RuntimeError("Ошибка кандидата")
                return super().detect_many(texts)

        ds = RuleDetector(), FakeDetector(), Broken()
        with self.assertRaises(RuntimeError):
            compare(["строка"], ds)
        self.assertEqual(ds[-1].threshold, .95)

    def test_length(self):
        class Empty(FakeDetector):
            def detect_many(self, texts):
                return []
        with self.assertRaises(ValueError):
            compare(["текст"], (RuleDetector(), Empty(), FakeDetector()))

    def test_late_candidate(self):
        class Industry(FakeDetector):
            def detect_many(self, texts):
                if self.threshold == .95:
                    return [[]]
                return [[Span(9, 18, "ОТРАСЛЬ", .90, "gliner")]]

        out = compare(["Отрасль: логистика"], (RuleDetector(), FakeDetector(), Industry()))
        self.assertEqual(out.counters["industry_accepted"], 1)
        self.assertEqual(len(out.variants["combined"][0]), 1)

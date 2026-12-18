"""Проверки на вымышленных примерах. Большие веса для них не нужны."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

import numpy as np

from experiments import candidate, industry, upgrade
from pii.contracts import Span


class CandidateTest(unittest.TestCase):
    def test_only_overrule_another_label(self):
        value = "0000 0000 0000 0000"
        for label, reject in (("Заказ № ", True), ("Invoice: ", True), ("Банковская карта ", False),
                              ("", False), ("Карта, счет: ", False)):
            text = label + value
            span = Span(len(label), len(text), "КАРТА_PAN", .9)
            with self.subTest(label=label):
                self.assertEqual(candidate.number_conflict(text, span), reject)
                self.assertEqual(upgrade.combine(text, [span], ["number_check"]), [] if reject else [span])
        self.assertFalse(candidate.number_conflict("Счет 0", Span(5, 6, "СЧЕТ", .9)))

    def test_votes(self):
        for prefix, suffix, keep in (("PIN карты ", "", True), ("PIN телефона ", "", False),
                                     ("PIN доставки ", "", False), ("PIN ", "5", False)):
            with self.subTest(prefix=prefix):
                vote = Span(len(prefix), len(prefix) + 4, "КАРТА_PIN", .95)
                self.assertEqual(candidate.pin_allowed(prefix + "0000" + suffix, vote), keep)

    def test_nym_label(self):
        cfg = SimpleNamespace(label2id={"B-PIN": 1}, id2label={1: "B-PIN"})
        model = SimpleNamespace(model=SimpleNamespace(config=cfg))
        candidate.validate_nym(model)
        cfg.id2label[1] = "B-CVV"
        with self.assertRaises(ValueError):
            candidate.validate_nym(model)

    def test_industry_features(self):
        span = Span(9, 12, "ОТРАСЛЬ", .82)
        a = industry.features("Профиль: лес. Далее", span, [])
        b = industry.features("Профиль: газ. Далее", span, [])
        self.assertEqual(a, b)
        self.assertNotEqual(a, industry.features("Учебник: лес. Далее", span, []))

    def test_free_fragments_and_threshold(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "industry.npz"
            guard = SimpleNamespace(threshold=.85)
            for bias, expect in ((8.0, True), (-8.0, False), (np.inf, None)):
                np.savez(path, weights=np.zeros((1, 2**15)), bias=[bias], mode="near", threshold=.8, version=1)
                if expect is None:
                    with self.assertRaises(ValueError):
                        industry.Industry(guard, path)
                    continue
                detector = industry.Industry(guard, path)
                self.assertEqual(guard.threshold, .85)
                self.assertEqual(detector.guard.threshold, .4)
                s = Span(0, 3, "ОТРАСЛЬ", .82)
                self.assertEqual(detector.accepted("лес", [], [s]), [s] if expect else [])
                self.assertEqual(detector.accepted("лес", [s], [s]), [])

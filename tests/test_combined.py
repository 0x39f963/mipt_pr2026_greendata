"""Сборка вариантов на вымышленных полях, без чтения рабочих материалов."""
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from experiments import upgrade as u
from pii.contracts import Span


class CombinedTest(unittest.TestCase):
    def test_priority(self):
        text = "Срок карты 12/30"
        a = text.index("12")
        original = [Span(a, len(text), "КАРТА_СРОК", .91, "existing")]
        extra = [Span(a, len(text), "ЗАРПЛАТА", .99, "model")]
        self.assertEqual(u.combine(text, original, ("context_extra", "window"),
                                   proposals={"context_extra": extra}), original)

    def test_bank_registry(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            file = root / "banks.jsonl"
            file.write_text(json.dumps(dict(short="Демобанк", name="Тестовый Демобанк",
                                            variants=["Демобанк"])), encoding="utf-8")
            reg = u.bank_roles.load(file)
            text = "Банк получателя: Демобанк"
            result = u.combine(text, [], ("bank",), registry=reg)
            self.assertEqual([(text[s.start:s.end], s.type) for s in result],
                             [("Демобанк", "БАНК")])
            self.assertEqual(u.combine("Магазин Демобанк", [], ("bank",), registry=reg), [])

    def test_no_model_or_stage_ambiguity(self):
        with self.assertRaises(ValueError):
            u.combine("", [], ["nonexistent"])
        with patch.dict("os.environ", {"PII_PROFILE": "bad"}):
            with self.assertRaises(ValueError):
                u.build([], Path("."))

    def test_claimed_contacts_and_city(self):
        text = "Место рождения: г. Листоград. Телефон: +00 222 333 4444"
        a = text.index("Листоград")
        base = [Span(a, a+len("Листоград"), "ГОРОД", .88, "rubert")]
        result = u.combine(text, base, ("passport", "contacts"))
        self.assertEqual([s.type for s in result], ["МЕСТО_РОЖДЕНИЯ", "ТЕЛЕФОН"])
        self.assertEqual(base[0].type, "ГОРОД")

    def test_bad_batch(self):
        model = Mock()
        model.detect_many.return_value = [[]]
        with self.assertRaises(ValueError):
            u.Upgraded(model, ()).detect_many(["a", "b"])

    def test_expanded_dialogue_bad_checksum_length(self):
        for size in (9, 11, 13):
            self.assertEqual(u.combine("Оператор: ИНН?\nКлиент: " + "1"*size, [],
                                       ("dialogue",)), [])

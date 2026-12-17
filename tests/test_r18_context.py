"""Проверки на вымышленных строках без файлов набора."""
from pathlib import Path
import sys
import unittest

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from experiments import r18_context as ctx


class FakeModel:
    classes_ = np.array(["O", "ПОЛЕ", "ЗАРПЛАТА", "КАРТА_СРОК"])

    def decision_function(self, matrix):
        return np.array([[8 if j == i else -8 for j in range(4)] for i in (1, 1, 0, 2, 3)])


class ContextTest(unittest.TestCase):
    def test_two_classes(self):
        row = ("А Б", [(0, 1, "ИМЯ"), (2, 3, "ФАМИЛИЯ")])
        model = ctx.fit([row] * 10)
        self.assertEqual(ctx.proposals(model, row[0]), row[1])

    def test_reproducible(self):
        text = "Метка: Ёж-77\nШар"
        rows = list(ctx.vectors(text))
        self.assertEqual(rows, list(ctx.vectors(text)))
        self.assertEqual([text[a:b] for (a, b), _ in rows], ["Метка", ":", "Ёж", "-", "77", "Шар"])
        self.assertIn("h=метка", rows[2][1])
        self.assertNotIn("h=метка", rows[-1][1])
        first = ctx.matrix(v for _, v in rows)
        second = ctx.matrix(v for _, v in ctx.vectors(text))
        self.assertEqual(first.shape, (6, 2**18))
        self.assertEqual((first != second).nnz, 0)

    def test_masked_center_and_visible_neighbors(self):
        left, right = "Знак: Луна круг", "Знак: Река круг"
        original = list(ctx.vectors(left))
        masked = list(ctx.vectors(left, True))
        other = list(ctx.vectors(right, True))
        self.assertNotEqual(original[2], list(ctx.vectors(right))[2])
        self.assertEqual(masked[2], other[2])
        self.assertFalse(any("луна" in item or item.startswith(("pr=", "su=", "w="))
                             for item in masked[2][1]))
        self.assertIn("h=знак", masked[2][1])
        self.assertIn("1/круг", masked[2][1])
        self.assertIn("-1/луна", masked[3][1])

    def test_segments_then_threshold(self):
        text = "А Б\nВ    Г"
        winners = [((0, 1), "X", .7), ((2, 3), "X", .9),
                   ((4, 5), "X", .8), ((9, 10), "X", .7999)]
        spans = list(ctx.segments(text, winners))
        self.assertEqual(len(spans), 3)
        self.assertEqual(ctx.select(spans, False), [(0, 3, "X"), (4, 5, "X")])

    def test_raw_and_restricted(self):
        model = FakeModel()
        text = "А Б В Г Д"
        expected = [(0, 3, "ПОЛЕ"), (6, 7, "ЗАРПЛАТА"), (8, 9, "КАРТА_СРОК")]
        self.assertEqual(ctx.proposals(model, text), expected)
        self.assertEqual(ctx.proposals(model, text, True), expected[:1])
        self.assertEqual(ctx.proposals(model, "  "), [])


if __name__ == "__main__":
    unittest.main()

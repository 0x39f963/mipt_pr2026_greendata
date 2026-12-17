"""Малые проверки границ Nym без загрузки весов."""
import unittest
from pii.ner.nym import decode, ACCESS


class NymTest(unittest.TestCase):
    def test_join_and_trim(self):
        row = list(decode(" test_1 ", [(0, 3), (3, 8)], ["B-USERNAME", "I-USERNAME"],
                          [.8, .6], ACCESS))
        self.assertEqual([(s.start, s.end, s.type) for s in row], [(1, 7, "ЛОГИН")])
        self.assertAlmostEqual(row[0].confidence, .7)

    def test_break_at_ignored_token(self):
        row = list(decode("A B C D", [(0, 1), (2, 3), (4, 5), (6, 7)],
                          ["B-PASSWORD", "O", "I-PASSWORD", "B-USERNAME"],
                          [.8, .9, .8, .2], ACCESS))
        self.assertEqual([(s.start, s.end) for s in row], [(0, 1), (4, 5)])

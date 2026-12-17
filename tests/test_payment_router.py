"""Контроль координат и конфликтов на вымышленных коротких документах."""
import unittest
from experiments.payment_router import ambiguous_regions, compare
from pii.contracts import Span


class RouterTest(unittest.TestCase):
    def test_agreement_and_threshold(self):
        text = '🔎 ABCEGB01'
        s = Span(2, len(text), 'SWIFT', .51)
        before = compare(text, [], [s], [], [])
        self.assertEqual(before['nym_full'], [s])
        self.assertEqual([f.type for f in before['shape_and_nym']], ['SWIFT'])
        for bad in [Span(2, len(text), 'SWIFT', .49), Span(2, len(text), 'БАНК', .7),
                    Span(1, len(text), 'SWIFT', 1.)]:
            self.assertFalse(compare(text, [], [bad], [], [])['shape_and_nym'])

    def test_foreign_occupied(self):
        text = 'SWIFT: TSTMGB03'
        found = [Span(7, len(text), 'БАНК', .2)]
        for values in compare(text, found, [Span(7, len(text), 'SWIFT', 1)], [], []).values():
            self.assertEqual(values, found)
        self.assertEqual(ambiguous_regions(text, found), [])

    def test_bank_and_window(self):
        text = 'БИК: 040001234\nSWIFT: TSTMGB03'
        v = compare(text, [], [], [], [])
        self.assertEqual([s.type for s in v['all_checks']], ['БИК', 'SWIFT'])
        self.assertEqual([s.type for s in v['bank_or_bert']], ['БИК'])
        self.assertEqual([s.type for s in v['role_window']], ['SWIFT'])
        self.assertFalse(v['D0'])

    def test_overlap_never_replaces_base(self):
        text = 'ИНН: 1234567894'
        found = [Span(6, 8, 'БАНК', .3)]
        other = Span(5, len(text), 'ИНН_ЮЛ', .9)
        self.assertEqual(compare(text, found, [], [], [other])['all_checks'], found)
        v = compare(text, [], [], [], [other])
        self.assertEqual(len(v['bank_or_bert']), 1)
        self.assertEqual(v['bank_or_bert'], v['bank'])

    def test_bounds(self):
        with self.assertRaises(ValueError):
            compare('x', [], [], [Span(0,2,'БАНК',1)], [])
        with self.assertRaises(ValueError):
            compare('xy',[Span(1,2,'БАНК',1),Span(0,1,'БАНК',1)], [], [], [])

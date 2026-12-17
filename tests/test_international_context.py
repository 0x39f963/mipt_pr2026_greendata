"""Парные проверки на искусственных значениях и точных интервалах."""

import unittest

from experiments.international_context import supplement, windows
from pii.contracts import Span


def span(text, code, kind="SWIFT"):
    start = text.index(code)
    return Span(start, start + len(code), kind, 0.95)


def values(text, **kwargs):
    return [(s.type, text[s.start:s.end]) for s in supplement(text, [], **kwargs)]


class InternationalTest(unittest.TestCase):
    def test_roles(self):
        for code in ("TSTMGB7Y", "LORMDEAB123"):
            for label in ("BIC", "Свифт", "SWIFT/BIC", "SWIFT code"):
                self.assertEqual(values(f"{label}: {code}"), [("SWIFT", code)])
            for label in ("Артикул", "Product code", "Bank order reference"):
                text = f"{label}: {code}"
                self.assertEqual(values(text, mode="country"), [("SWIFT", code)])
                self.assertEqual(values(text, proposals=[span(text, code)]), [])
                self.assertFalse(windows(text, []))

    def test_shape(self):
        self.assertEqual(values("SWIFT: TSTMZZ7Y", mode="format"), [("SWIFT", "TSTMZZ7Y")])
        self.assertFalse(values("SWIFT: TSTMZZ7Y", mode="country"))
        for code in ("123456789", "TSTMGB7Yя", "аTSTMGB7Y", "TSTMGB7Y00", "TSTMGB7Y1234"):
            self.assertFalse(values("BIC: " + code, mode="format"))

    def test_field_boundaries(self):
        code = "TSTMGB7Y"
        for prefix in ("SWIFT:\r\n ", "банк: ", "bank code: "):
            self.assertEqual(values(prefix + code), [("SWIFT", code)])
        for prefix in ("SWIFT | ", "SWIFT\t", "SWIFT\n", "bank: | SKU:\n", "bank; ", "BIC:\n\n"):
            self.assertFalse(values(prefix + code, proposals=[span(prefix + code, code)]))

    def test_nym(self):
        text = "🌐 Bank of Somewhere (TSTMGB7Y)"
        full = span(text, "TSTMGB7Y")
        self.assertEqual(windows(text, []), [(0, len(text))])
        self.assertFalse(values(text, proposals=[full], mode="rule"))
        self.assertFalse(values(text, proposals=[span(text, "TSTMGB7")]))
        self.assertFalse(values(text, proposals=[span(text, "TSTMGB7Y", "IBAN")]))
        self.assertEqual(values(text, proposals=[full]), [("SWIFT", "TSTMGB7Y")])
        self.assertFalse(windows(text, [full]))

    def test_cap(self):
        text = ("Bank of Somewhere TSTMGB7Y" + "." * 300) * 7
        self.assertEqual(len(windows(text, [])), 4)
        self.assertTrue(all(0 <= a < b <= len(text) and b-a <= 211 for a, b in windows(text, [])))

    def test_iban(self):
        for code in ("DE89370400440532013000", "de89 3704 0044 0532 0130 00", "DE89-3704-0044-0532-0130-00"):
            self.assertEqual(values("IBAN: " + code + " next"), [("IBAN", code)])
            self.assertFalse(values("SKU: " + code))
        for code in ("DE88370400440532013000", "DE8937040044053201300"):
            text = "IBAN: " + code
            self.assertTrue(values(text, mode="format"))
            self.assertFalse(values(text, mode="checksum"))
            self.assertFalse(values(text, proposals=[span(text, code, "IBAN")]))

    def test_intersection(self):
        text = "SWIFT: TSTMGB7Y | IBAN: DE89370400440532013000"
        a, b = supplement(text, [])
        self.assertLessEqual(a.end, b.start)
        existing = [Span(a.end - 1, a.end + 1, "БИК", 1)]
        self.assertEqual(supplement(text, existing), [b])
        self.assertEqual(len(existing), 1)
        self.assertEqual(supplement(text, [Span(a.end, b.start, "БИК", 1)]), [a, b])

    def test_unknown_mode(self):
        with self.assertRaises(ValueError):
            supplement("", [], mode="no")

    def test_printed_lengths(self):
        for mode in ("format", "country"):
            for n in (12, 14, 15, 16, 34, 35, 36):
                compact = "DE09" + "1" * (n-4)
                printed = " ".join(compact[i:i+4] for i in range(0, n, 4))
                for code in (compact, printed):
                    expected = [("IBAN", code)] if 15 <= n <= 34 else []
                    self.assertEqual(values(code, mode=mode), expected)

    def test_tail_boundary(self):
        code = "BE27 0000 0000 0001"
        self.assertEqual(values("банк: " + code + " 2026"), [("IBAN", code)])
        compact = code.replace(" ", "")
        self.assertEqual(values("IBAN: " + compact + " 2026"), [("IBAN", compact)])
        dashed = code.replace(" ", "-")
        self.assertEqual(values("IBAN: " + dashed + "-ref"), [("IBAN", dashed)])
        for suffix in ("-1234", " 1234", " AB12", "2026", " 2026 1234"):
            self.assertFalse(values("IBAN: " + code + suffix))
        self.assertFalse(values("IBAN: BE28 0000 0000 0001 2026"))
        self.assertEqual(values(code + " next", mode="format"), [("IBAN", code + " next")])

    def test_model_confidence(self):
        text = "Bank of Somewhere (MOCKDE21)"
        code = span(text, "MOCKDE21")
        for score in (0.0, 0.49, 0.5, 0.84):
            proposal = Span(code.start, code.end, "SWIFT", score)
            found = supplement(text, [], [proposal])
            self.assertEqual([s.confidence for s in found], [score] if score >= 0.5 else [])

    def test_swift_scope(self):
        for code in ("MOCKDE0O", "MOCKDE1O", "MOCKDE21"):
            self.assertEqual(values("SWIFT: " + code), [("SWIFT", code)])
        self.assertFalse(values("BIC: M0CKDE21", mode="format"))
        self.assertFalse(values("SWIFT/BIC\nMOCKDE21\nАртикул | MOCKDE21"))

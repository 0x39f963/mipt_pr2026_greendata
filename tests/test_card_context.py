"""Искусственные контрасты для выборочной проверки карточных полей."""

import unittest

from experiments.card_context import supplement, windows
from pii.contracts import Span

PAN, CODE, TERM = "КАРТА_PAN", "КАРТА_CVV", "КАРТА_СРОК"


def candidate(text, value, kind, score=0.9):
    a = text.index(value)
    return Span(a, a + len(value), kind, score, "test")


class CardContextTest(unittest.TestCase):
    def test_checksum(self):
        valid = "4111 1111 1111 1111"
        invalid = valid[:-1] + "2"
        self.assertEqual([s.type for s in supplement(valid, [], mode="format")], [PAN])
        self.assertFalse(supplement("PAN: " + invalid, [], mode="format"))
        self.assertEqual([s.type for s in supplement("PAN: " + invalid, [], mode="rule")], [PAN])
        for value in valid, invalid:
            text = "Order number: " + value
            self.assertFalse(supplement(text, [], [candidate(text, value, PAN)]))

    def test_explicit(self):
        text = '💳 "card_number": "4111\u00a01111 1111 1112", CVV2 is 019, срок карты до 03/2029.'
        found = supplement(text, [], mode="rule")
        self.assertEqual([(s.type, text[s.start:s.end]) for s in found],
                         [(PAN, "4111\u00a01111 1111 1112"), (CODE, "019"), (TERM, "03/2029")])
        self.assertFalse(windows(text, []))

    def test_isolation(self):
        for prefix in ("Артикул ", "Комната ", "Заказ ", "CVV: номер заказа ",
                       "CVV\n", "CVC | ", "CVV;", "CVC\t", "Карта\nКод безопасности ",
                       "card; security code ", "card | security code ", "card. security code "):
            with self.subTest(prefix=prefix):
                text = prefix + "321"
                proposal = candidate(text, "321", CODE)
                self.assertFalse(windows(text, []))
                for mode in ("format", "rule", "combined"):
                    self.assertFalse(supplement(text, [], [proposal], mode=mode))

    def test_dates(self):
        for text in ("CVV: 2027-01-03", "CVV: 321/09", "срок карты 21.04.2029",
                     "card expiry 01/02/2029", "card expiry 13/28", "срок договора 04/29",
                     "карта, дата платежа 04/29", "CVV: 321-789", "карта 1234567890123456-7890"):
            with self.subTest(text=text):
                self.assertFalse(supplement(text, []))

    def test_model_confirmation(self):
        for text, value, kind in (("карта, код безопасности 532", "532", CODE),
                                  ("Visa expiry 12/30", "12/30", TERM),
                                  ("credit card ending in 4111111111111112", "4111111111111112", PAN)):
            with self.subTest(kind=kind):
                span = candidate(text, value, kind)
                self.assertEqual(windows(text, []), [(0, len(text))])
                self.assertFalse(supplement(text, [], [span], mode="rule"))
                self.assertFalse(supplement(text, [], [candidate(text, value, kind, 0.49)]))
                self.assertFalse(supplement(text, [], [candidate(text, value[1:], kind)]))
                self.assertFalse(supplement(text, [], [candidate(text, value, "ИНН_ЮЛ")]))
                self.assertEqual([s.type for s in supplement(text, [], [span, span])], [kind])

    def test_reverse_label(self):
        text = "539 (CVV)"
        self.assertEqual(windows(text, []), [(0, len(text))])
        self.assertFalse(supplement(text, []))
        self.assertEqual(supplement(text, [], [candidate(text, "539", CODE)])[0].type, CODE)
        pan = "4111 1111 1111 1111 (CVV)"
        end = pan.index(" (CVV)")
        self.assertFalse(supplement(pan, [], [Span(end - 4, end, CODE, 1.0)]))
        for bad in ("Room 539 (CVV)", "539\n(CVV)", "539 | CVV", "CVV: 539 867"):
            self.assertFalse(supplement(bad, []))
            self.assertFalse(windows(bad, []))

    def test_pan_context(self):
        number = "4111111111111112"
        text = number + " is my credit card"
        self.assertEqual(windows(text, []), [(0, len(text))])
        self.assertEqual(supplement(text, [], [candidate(text, number, PAN)])[0].type, PAN)
        for bad in ("card order number " + number, number + "; card", "card\n" + number):
            self.assertFalse(windows(bad, []))

    def test_conflict(self):
        text = "card security code: 123, CVC: 567"
        taken = [candidate(text, "23", "ИНН_ЮЛ")]
        self.assertFalse(windows(text, taken))
        found = supplement(text, taken, [candidate(text, "123", CODE)])
        self.assertEqual([text[s.start:s.end] for s in found], ["567"])
        self.assertEqual(len(taken), 1)

    def test_limit(self):
        text = ("Visa expiry 01/30, security code 321" + " " * 300) * 7
        cuts = windows(text, [])
        self.assertEqual(len(cuts), 4)
        for a, b in cuts:
            self.assertTrue(0 <= a < b <= len(text) and b - a <= 256)
            self.assertIn("Visa expiry 01/30", text[a:b])

    def test_unknown_mode(self):
        with self.assertRaises(ValueError):
            supplement("", [], mode="invalid")

    def test_non_payment_context(self):
        cases = (
            ("ID card num: ", "1234567890123", "", PAN),
            ("ID card no. ", "1234567890123", "", PAN),
            ("ID card expiry is ", "05/2029", "", TERM),
            ("SIM card is ", "8970101000000000001", "", PAN),
            ("card verification code: ", "4821", " from SMS", CODE),
            ("OTP card security code: ", "4821", "", CODE),
            ("код безопасности карты: ", "4821", " из SMS", CODE),
            ("card, security code ", "409", " (room 101)", CODE),
            ("paid by card, tracking ", "4000 0000 0000 0001", "", PAN),
            ("card, сертификат действует до ", "04/29", "", TERM),
        )
        for before, value, after, kind in cases:
            text = before + value + after
            with self.subTest(text=text):
                self.assertFalse(windows(text, []))
                self.assertFalse(supplement(text, [], [candidate(text, value, kind)]))
                self.assertFalse(supplement(text, [], mode="rule"))
                self.assertFalse(supplement(text, [], mode="format"))

    def test_mask_and_unusual_separators(self):
        for before, value, after in (
            ("PAN: ****", "1234567890123", ""),
            ("PAN: ", "1234567890123", "****"),
            ("****", "4000000000006", ""),
            ("карта: ", "01.02.2026 - 15.03.2026", ""),
            ("card: ", "1234.5678.9012.3456", ""),
            ("card: ", "4111–1111–1111–1112", ""),
        ):
            text = before + value + after
            with self.subTest(text=text):
                self.assertFalse(windows(text, []))
                for mode in ("format", "rule", "combined"):
                    self.assertFalse(supplement(text, [], [candidate(text, value, PAN)], mode=mode))

    def test_local_exclusions(self):
        for before, value, after, kind in (
            ("ID: 123, credit card num: ", "4111111111111112", ", order #45", PAN),
            ("SIM card; card expiry is ", "05/2029", "", TERM),
            ("OTP 4242, card security code: ", "4821", "; SMS", CODE),
            ("card: ", "4111–1111–1111–1111", "", PAN),
        ):
            text = before + value + after
            with self.subTest(text=text):
                self.assertEqual([(s.type, text[s.start:s.end]) for s in supplement(text, [])],
                                 [(kind, value)])

    def test_full_proposals_respect_windows(self):
        part = "Visa expiry 01/30" + " " * 300
        text = part * 6
        proposals = [Span(i * len(part) + 12, i * len(part) + 17, TERM, 0.9) for i in range(6)]
        self.assertEqual([s.start for s in supplement(text, [], proposals)],
                         [s.start for s in proposals[:4]])

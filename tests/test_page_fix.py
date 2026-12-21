"""Тесты правок готового ответа на страницах под PII_PAGE_FIX."""

from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from pii import pipeline
from pii.contracts import Glyph, Page, Span
from pii.pages import retype
from pii.rules.finance import luhn, ogrn

# Искусственные числа: у первого верны и сумма ОГРН, и сумма Луна; у второго сумма ОГРН неверна.
VALID = next(str(n) for n in range(1000000000000, 1000000100000)
             if ogrn([int(c) for c in str(n)]) and luhn([int(c) for c in str(n)]))
WRONG = next(str(n) for n in range(1000000000000, 1000000100000)
             if not ogrn([int(c) for c in str(n)]) and luhn([int(c) for c in str(n)]))


def _pan(text: str, value: str, source: str = "format") -> Span:
    start = text.index(value)
    return Span(start, start + len(value), "КАРТА_PAN", 0.6, source)


def _page(text: str) -> Page:
    glyphs = [Glyph((i * 5.0, 10.0, i * 5.0 + 4.0, 22.0), 0, 0, "ocr") for i in range(len(text))]
    return Page(0, 5 * len(text) + 10, 40, text, glyphs)


class Fixed:
    def __init__(self, spans):
        self.spans = spans

    def detect(self, text):
        return list(self.spans)


class TestRegistryNumbers(unittest.TestCase):
    def _types(self, text, span):
        return [(s.type, s.start, s.end) for s in retype.registry_numbers(text, [span])]

    def test_caption_below_or_above_turns_card_into_registry_number(self):
        for text in (f"Сведения\n{VALID}\nосновной государственный номер (ОГРН)\nНаименование",
                     f"ОГРН\n{VALID}\nБИК",
                     f"ОГРН: {VALID}"):
            span = _pan(text, VALID)
            self.assertEqual(self._types(text, span), [("ОГРН", span.start, span.end)])

    def test_grouped_digits_keep_the_whole_value(self):
        grouped = f"{VALID[0]} {VALID[1:3]} {VALID[3:5]} {VALID[5:12]} {VALID[12]}"
        text = f"ОГРН:\n{grouped}\nБИК:"
        span = _pan(text, grouped)
        self.assertEqual(self._types(text, span), [("ОГРН", span.start, span.end)])

    def test_card_stays_without_caption_checksum_or_length(self):
        far = f"ОГРН\nстрока\nещё строка\n{VALID}\nстрока\nещё строка"
        for text, value in ((f"Сведения\n{VALID}\nНаименование", VALID),
                            (f"{WRONG}\nномер (ОГРН)", WRONG),
                            (far, VALID),
                            ("4000001234567899\nномер (ОГРН)", "4000001234567899")):
            span = _pan(text, value)
            self.assertEqual(retype.registry_numbers(text, [span]), [span])

    def test_captioned_card_and_other_types_are_untouched(self):
        text = f"{VALID}\nномер (ОГРН)"
        signed = _pan(text, VALID, "label:card")
        other = Span(0, len(VALID), "СЧЕТ", 0.6, "format")
        self.assertEqual(retype.registry_numbers(text, [signed]), [signed])
        self.assertEqual(retype.registry_numbers(text, [other]), [other])


class TestPageFixFlag(unittest.TestCase):
    TEXT = f"{VALID}\nномер (ОГРН)"

    def test_off_by_default_and_pages_only(self):
        found = _pan(self.TEXT, VALID)
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PII_PAGE_FIX", None)
            self.assertFalse(retype.enabled())
            self.assertEqual(pipeline.detect_page(_page(self.TEXT), [Fixed([found])]), [found])
        with patch.dict(os.environ, {"PII_PAGE_FIX": "1"}):
            fixed = pipeline.detect_page(_page(self.TEXT), [Fixed([found])])
            self.assertEqual([(s.type, s.start, s.end) for s in fixed], [("ОГРН", found.start, found.end)])
            # Текстовый путь переключатель не затрагивает.
            self.assertEqual(pipeline.detect(self.TEXT, [Fixed([found])]), [found])


if __name__ == "__main__":
    unittest.main()

"""Уточнение типа готовой находки по подписи в соседней строке страницы."""

from __future__ import annotations

import os
import re

from pii.contracts import Span
from pii.rules.finance import ogrn

REGISTRY = re.compile(r"(?i)(?<![^\W\d_])(?:огрн|ogrn)(?![^\W\d_])")


def enabled() -> bool:
    return os.getenv("PII_PAGE_FIX") == "1"


def _around(text: str, s: Span) -> str:
    """Строка находки вместе с предыдущей и следующей: подпись в бланке бывает под значением."""
    a = text.rfind("\n", 0, s.start)
    a = text.rfind("\n", 0, max(a, 0)) + 1
    z = text.find("\n", s.end)
    z = text.find("\n", z + 1) if z >= 0 else -1
    return text[a:s.start] + " " + text[s.end:len(text) if z < 0 else z]


def registry_numbers(text: str, spans: list[Span]) -> list[Span]:
    """Тринадцать цифр с контрольной суммой ОГРН рядом с подписью «ОГРН» это ОГРН, а не номер карты.

    Текстовое правило ждёт подпись слева от значения и цифры без пробелов. На странице подпись
    стоит строкой ниже или выше, и число без подписи принимается за карту по сумме Луна.
    """
    out = []
    for s in spans:
        if s.type == "КАРТА_PAN" and s.source.split(":", 1)[0] == "format":
            digits = [int(c) for c in text[s.start:s.end] if c.isdecimal()]
            if (len(digits) == 13 and digits[0] in (1, 5) and ogrn(digits)
                    and REGISTRY.search(_around(text, s))):
                s = Span(s.start, s.end, "ОГРН", s.confidence, "check:ogrn")
        out.append(s)
    return out

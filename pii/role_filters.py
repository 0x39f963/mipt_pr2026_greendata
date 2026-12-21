"""Проверки роли и формы значения в координатах исходного текста."""
import re

from .contracts import Span

_EXPIRY = re.compile(r"(?:0[1-9]|1[0-2])[ \t]*([/.-])[ \t]*(?:\d{2}|\d{4})")
_EXPIRY_CUE = re.compile(
    r"\b(?:срок\w*|действ\w*|до|exp(?:iry|ires|iration)?|valid)\b[^\d;|\n]{0,32}$", re.I)
_OPERATION = re.compile(
    r"\b(?:операци[яиюй]|транзакци[яиюй]|списани[ея]|плат[её]ж[а]?|transaction|posting)"
    r"(?:\s+(?:по карт[еы]|от|за|date))?[\s:=|–—-]*$", re.I)


def _expiry_allowed(text: str, span: Span) -> bool:
    match = _EXPIRY.fullmatch(text[span.start:span.end])
    if not match:
        return False
    left = text[max(0, span.start - 56):span.start]
    right = text[span.end:span.end + 16]
    # Модель может отдать только первые или последние два компонента даты.
    if re.search(r"\d(?:[ \t]*[./-][ \t]*)?$", left) or re.match(r"(?:[ \t]*[./-][ \t]*)?\d", right):
        return False
    if _OPERATION.search(left) or re.match(r"\s*[-–—(]?\s*дата операции\b", right, re.I):
        return False
    return match[1] == "/" or bool(_EXPIRY_CUE.search(left))


def filter_roles(text: str, spans: list[Span]) -> list[Span]:
    return [s for s in spans if s.type != "КАРТА_СРОК" or _expiry_allowed(text, s)]

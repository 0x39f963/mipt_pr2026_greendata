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


_VIN = re.compile(r"(?<!\w)[A-HJ-NPR-Za-hj-npr-z0-9]{17}(?!\w)")


def hex_vin(value: str) -> bool:
    compact = re.sub(r"[\s‐‑–—-]", "", value)
    return compact.lower().startswith("0x") or bool(re.fullmatch(r"[0-9a-fA-F]+", compact))


def _allowed(text: str, span: Span) -> bool:
    if span.type == "КАРТА_СРОК":
        return _expiry_allowed(text, span)
    if span.type == "VIN":
        value = text[span.start:span.end]
        if hex_vin(value) or text[max(0, span.start - 2):span.start].lower() == "0x":
            return False
        if span.source.split(":", 1)[0] == "context":
            match = _VIN.match(text, span.start)
            return bool(match and match.end() == span.end and any(c.isdigit() for c in value))
    return True


def filter_roles(text: str, spans: list[Span]) -> list[Span]:
    return [s for s in spans if _allowed(text, s)]

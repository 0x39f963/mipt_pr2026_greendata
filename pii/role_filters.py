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
_SEPARATORS = re.compile(r"[^\S\r\n]|[№#‐‑–—−-]")
_LETTERS = r"[а-яА-ЯёЁa-zA-Z]"
_DOCUMENT = {
    "ОСАГО": re.compile(rf"{_LETTERS}{{3}}\d{{10}}"),
    "ПТС": re.compile(rf"(?!00)\d{{2}}{_LETTERS}{{2}}\d{{6}}|\d{{15}}"),
}
_LICENCE = re.compile(
    r"\b(?:в/?у|водительск\w* (?:удостоверени\w*|прав\w*)|права|driver(?:'s|s)? licen[cs]e)"
    r"\b(?:\s+(?:серия|номер)){0,2}[\s:№#=-]*$", re.I)


def hex_vin(value: str) -> bool:
    compact = re.sub(r"[\s‐‑–—-]", "", value)
    return compact.lower().startswith("0x") or bool(re.fullmatch(r"[0-9a-fA-F]+", compact))


_MARK = r"""[ \t:№#="'«–—-]*$"""
_MODE = re.compile(r"\b(?:chmod(?: +-R)?|permissions?|права(?: доступа| на файл)?)\b" + _MARK, re.I)
_PARCEL = re.compile(r"\b(?:код (?:для )?получения|посылк\w*|постамат\w*)\b", re.I)
_CARD = re.compile(r"\b(?:карт[аыеу]|картой|card|visa|mastercard)\b", re.I)
_REF = r"(?:[ _-]+(?:id|ref|номер|код|no\.?))?" + _MARK
_REQUEST = re.compile(r"\b(?:обращени[еяю]|заявк[аиуе]|тикет[ау]?|ticket)" + _REF, re.I)
_TRANSACTION = re.compile(r"\b(?:референс[ау]?|операци[яиюй]|transaction|reference)" + _REF, re.I)


def wrong_number_role(text: str, kind: str, start: int, end: int) -> bool:
    """Отрицательная подпись относится только к ближайшему полю."""
    if kind not in {"ВУ_СЕРИЯ", "КАРТА_PIN", "ПАСПОРТ_НОМЕР", "ОСАГО"}:
        return False
    left = text[max(0, start - 56):start]
    if kind == "ПАСПОРТ_НОМЕР":
        return bool(_REQUEST.search(left))
    if kind == "ОСАГО":
        return bool(_TRANSACTION.search(left))
    right = text[end:end+40]
    if kind == "ВУ_СЕРИЯ":
        mode = _MODE.search(left)
        if not mode or not re.fullmatch(r"[0-7]{3,4}", text[start:end]):
            return False
        # После «права» может идти полная пара серии и номера удостоверения.
        if mode[0].lower().startswith("права"):
            if re.search(r"\b(?:водительск\w*|в/?у)\s+$", left[:mode.start()], re.I):
                return False
            if re.match(r"[ ,:№-]+(?:номер\s*)?\d{6}\b", right, re.I):
                return False
        return True
    before = re.split(r"[;|.!?\n]|\d,", left)[-1]
    after = re.split(r"[,;|.!?\n]|\s+и\s+", right, 1)[0]
    nearby = before + " " + after
    return bool(_PARCEL.search(nearby) and not _CARD.search(nearby))


def _allowed(text: str, span: Span) -> bool:
    if wrong_number_role(text, span.type, span.start, span.end):
        return False
    if span.type == "КАРТА_СРОК":
        return _expiry_allowed(text, span)
    context = span.source.split(":", 1)[0] == "context"
    if span.type == "VIN":
        value = text[span.start:span.end]
        if hex_vin(value) or text[max(0, span.start - 2):span.start].lower() == "0x":
            return False
        if context:
            match = _VIN.match(text, span.start)
            return bool(match and match.end() == span.end and any(c.isdigit() for c in value))
    if span.type == "ПТС" and _LICENCE.search(text[max(0, span.start - 64):span.start]):
        return False
    if context and span.type in _DOCUMENT:
        if (span.start and text[span.start - 1].isalnum()) or text[span.end:span.end+1].isalnum():
            return False
        value = _SEPARATORS.sub("", text[span.start:span.end])
        return bool(_DOCUMENT[span.type].fullmatch(value))
    return True


def _strong(span: Span) -> bool:
    return span.source.split(":", 1)[0] in {"label", "check"}


def prefer_licence(spans: list[Span], extra=()) -> list[Span]:
    """Проверяем до выбора по весу, пока видны обе трактовки одной серии.

    ПТС с подписью или проверкой уступает только такой же сильной находке ВУ, не догадке модели.
    """
    if not any(s.type == "ПТС" for s in spans):
        return spans
    licences = [s for row in (spans, extra) for s in row if s.type in {"ВУ_СЕРИЯ", "ВУ_НОМЕР"}]
    return [s for s in spans if s.type != "ПТС" or not any(
        s.start < other.end and other.start < s.end and (_strong(other) or not _strong(s))
        for other in licences)]


def filter_roles(text: str, spans: list[Span]) -> list[Span]:
    return prefer_licence([s for s in spans if _allowed(text, s)])

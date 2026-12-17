"""Выборочная проверка карточных полей поверх неизменного ответа каскада."""

import re

from pii.contracts import Span
from pii.rules.core import NEW_SEPARATORS, NORMALIZE
from pii.rules.finance import DOTTED, EXPIRY_VALUE, MASK, MASK_AFTER, PAN, luhn

_NUMBER, _CODE, _TERM = "КАРТА_PAN", "КАРТА_CVV", "КАРТА_СРОК"
_SHORT = re.compile(r"(?<!\w)\d{3,4}(?!\w)")
_CANDIDATES = ((_NUMBER, PAN), (_CODE, _SHORT), (_TERM, EXPIRY_VALUE))
_CARD = r"card|visa|mastercard|amex|карт(?:а|ы|у|е|ой)|карточк[аиу]"
_CVV = r"cvv2?|cvc2?|card[ _-]?(?:security|verification)[ _-]?code|код безопасности карты"


def _label(body):
    # Пробел допустим внутри записи. Табуляция и перенос отделяют значения от заголовка.
    return re.compile(
        rf"""(?<!\w)(?:{body})(?: +(?:is|was|это))?[ "'«»:№#=*-]{{1,12}}\Z""", re.I
    )


_DIRECT = {
    _NUMBER: _label(rf"(?:{_CARD}|pan)(?:[ _-]?(?:number|no\.?|num|номер))?|cc[ _-]?number"),
    _CODE: _label(rf"(?:{_CVV})(?:[ _-]?(?:code|код|number|карты))?|код с оборота карты"),
    _TERM: _label(r"card[ _-]?exp(?:iry|iration|ires)?(?:[ _-]?date)?|"
                  r"срок(?: действия)? карты(?: до)?|карта (?:действует|годна) до"),
}
_WEAK = {
    _CODE: _label(r"security code|код безопасности|verification code|csc|cid"),
    _TERM: _label(r"exp(?:iry|iration|ires)?(?:[ _-]?date)?|valid thru|срок(?: действия)?|действует до"),
}
_PAYMENT = re.compile(rf"(?<!\w)(?:{_CARD}|pan|{_CVV})(?!\w)", re.I)
_OTHER = re.compile(
    r"\b(?:order|room|product|sku|invoice|account|ticket|phone|passport|policy|contract|id|reference|iban|"
    r"sim|identity|tracking|shipment|certificate|otp|sms|смс|одноразов\w*|сертификат\w*|трек\w*|"
    r"заказ\w*|комнат\w*|артикул\w*|сч[её]т\w*|договор\w*|полис\w*|пропуск\w*)\b", re.I
)


_BOUNDARY = re.compile(r"[\r\n\t;|{}!?]|\. +")
_AFTER_CODE = re.compile(r" *(?:\( *|is (?:the |my )?)(?:cvv2?|cvc2?)\b", re.I)


def _fields(text, existing, *, simple=False):
    # Замены NORMALIZE односимвольные, поэтому индексы сохраняются и при неразрывных пробелах.
    clean = text.translate(NORMALIZE)
    for kind, pattern in _CANDIDATES:
        for match in pattern.finditer(clean):
            a, b = match.span()
            if any(a < s.end and s.start < b for s in existing):
                continue
            left = clean[max(0, a - 100):a]
            right = clean[b:b + 60]
            # Не берем части дат, дробей и составных номеров.
            if re.search(r"(?<![a-zA-Z])\d *[./-] *\Z", left) or re.match(r" *[./-] *\d", right):
                continue
            # Четверка цифр может оказаться группой PAN или началом телефона.
            if kind == _CODE and re.match(r" +\d|,\d", right):
                continue
            if kind == _NUMBER:
                if MASK.search(left) or MASK_AFTER.match(right):
                    continue
                digits = [int(c) for c in match[0] if c.isdecimal()]
                if len(set(digits)) == 1 or re.search(r"\d +\Z", left):
                    continue
                if re.match(r" +\d", right) and not EXPIRY_VALUE.match(right.lstrip()):
                    continue
                # Как в D0, необычные разделители требуют подтверждения контрольной суммой.
                unusual = (DOTTED.fullmatch(match[0]) or NEW_SEPARATORS.search(text, a, b)
                           or " -" in match[0] or "- " in match[0])
                if (simple or unusual) and not luhn(digits):
                    continue
            # В контроле по формату для CVV всё равно нужна явная подпись.
            direct = _DIRECT[kind].search(left)
            # Точка внутри подписи «card no.» не обрывает связь с предшествующим ID.
            record = _BOUNDARY.split(left[:direct.start()] if direct else left)[-1]
            tail = _BOUNDARY.split(right, maxsplit=1)[0]
            # Исключаем другую роль даже при прямой подписи. Запятая отделяет соседнее поле.
            local = record.rpartition(",")[2] + " " + tail.partition(",")[0]
            if _OTHER.search(local):
                continue
            if simple:
                if kind != _CODE or direct:
                    yield a, b, kind, "format"
                continue
            if direct:
                # В синтетических данных встречается PAN с неверной контрольной цифрой.
                yield a, b, kind, "rule"
            elif kind == _CODE and _AFTER_CODE.match(right) and not _OTHER.search(record):
                if not re.search(r"\d +\Z", left):
                    yield a, b, kind, "nym"
            elif kind == _NUMBER:
                # Вокруг длинного числа допустима свободная фраза, но только в той же записи.
                context = record + " " + tail
                if _PAYMENT.search(context) and not _OTHER.search(context):
                    yield a, b, kind, "nym"
            elif _PAYMENT.search(record) and not _OTHER.search(record) and _WEAK[kind].search(record):
                yield a, b, kind, "nym"


def _cuts(fields, size):
    result = []
    for a, b, _, source in fields:
        if source != "nym" or any(lo <= a and b <= hi for lo, hi in result):
            continue
        lo = max(0, a - 112)
        result.append((lo, min(size, lo + 256)))
        if len(result) == 4:
            break
    return result


def windows(text: str, existing: list[Span]) -> list[tuple[int, int]]:
    """До четырех фрагментов по 256 символов, только для спорных полей."""
    return _cuts(_fields(text, existing), len(text))


def supplement(text: str, existing: list[Span], proposals=(), *, mode="combined") -> list[Span]:
    """Вернуть только добавки. Для подтверждения нужны точные границы в исходной строке."""
    if mode not in ("format", "rule", "combined"):
        raise ValueError("Неизвестный режим проверки карты")
    scores = {}
    if mode == "combined":
        for s in proposals:
            key = s.start, s.end, s.type
            scores[key] = max(scores.get(key, 0.0), s.confidence)
    fields = list(_fields(text, existing, simple=mode == "format"))
    # Общее предложение модели могло прийти с полной страницы или из окна другого типа.
    cuts = _cuts(fields, len(text)) if scores else []
    result = []
    for a, b, kind, source in fields:
        confidence = 1.0
        if source == "nym":
            confidence = scores.get((a, b, kind), 0.0)
            if confidence < 0.5 or not any(lo <= a and b <= hi for lo, hi in cuts):
                continue
        if not any(a < s.end and s.start < b for s in result):
            result.append(Span(a, b, kind, confidence, "card:" + source))
    return sorted(result, key=lambda s: s.start)

"""Отключаемые правки по итогам AUDIT-15. Каждая работает поверх готовых находок конвейера."""

import re

_CARD = re.compile(r"карт|card|credit|debit|visa|mastercard|maestro|amex|\bмир\b|\bpan\b|unionpay", re.I)
_POLICY = re.compile(r"полис|\bомс\b|страхов", re.I)


def pan_context(text, found):
    """Снимаем номер карты, если это полис или короткий номер без слов о карте.

    На рабочей выборке все верные номера карт 16-значные, а лишние ответы дают
    16-значные номера полисов и 13–15-значные реквизиты с подходящей суммой Луна.
    """
    out = []
    for span in found:
        if span.type == "КАРТА_PAN":
            left = text[max(0, span.start - 80):span.start]
            near = left[-60:] + text[span.end:span.end + 30]
            digits = sum(c.isdigit() for c in text[span.start:span.end])
            stars = "*" in text[span.start:span.end]
            card = _CARD.search(near)
            if not card and not stars and (digits < 16 or _POLICY.search(left)):
                continue
        out.append(span)
    return out


_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_PAIR = re.compile(r"[-+]?\d{1,3}[.,]\d{2,}\s*[,;/ ]\s*[-+]?\d{1,3}[.,]\d{2,}")
_MAC = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}")
_COOKIE = re.compile(r"[^=;\s]+=[^;\s]+")
_IBAN = re.compile(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}")


def _iban_ok(value):
    code = re.sub(r"[ \u00a0-]", "", value).upper()
    if not _IBAN.fullmatch(code):
        return False
    digits = "".join(str(int(c, 36)) for c in code[4:] + code[:4])
    return int(digits) % 97 == 1


def _format_ok(text, span):
    value = text[span.start:span.end]
    if span.type == "ГЕОЛОКАЦИЯ":
        return bool(_PAIR.fullmatch(value.strip()))
    if span.type == "IBAN":
        return _iban_ok(value)
    if span.type == "MAC":
        return bool(_MAC.fullmatch(value))
    if span.type == "COOKIE":
        return bool(_COOKIE.fullmatch(value))
    if span.type == "ТОКЕН":
        # Кусок идентификатора UUID токеном не считаем.
        return not any(m.start() <= span.start and span.end <= m.end() and m.span() != (span.start, span.end)
                       for m in _UUID.finditer(text, max(0, span.start - 36), span.end + 36))
    return True


def context_guard(text, found):
    """Проверяем формат у находок модели роли числа для типов с жестким форматом.

    На журналах заказчика модель принимала микросекунды метки времени за
    геолокацию и куски UUID за токен. Находки правил и других моделей не трогаем.
    """
    return [s for s in found if s.source != "context" or _format_ok(text, s)]


def _loose_ok(text, span):
    """Мягкая проверка: отсекаем только обрывки, форму записи не навязываем."""
    value = text[span.start:span.end]
    if span.type == "IBAN":
        code = re.sub(r"[^0-9A-Za-z]", "", value)
        return len(code) >= 14 and code[:2].isalpha()
    if span.type == "MAC":
        return len(re.sub(r"[^0-9A-Fa-f]", "", value)) >= 12 and not re.search(r"[^0-9A-Fa-f:.\- ]", value)
    return _format_ok(text, span)


def context_guard_loose(text, found):
    """То же, что context_guard, но IBAN и MAC проверяются только на длину.

    Строгая проверка сняла на знакомой выборке 25 IBAN и 53 MAC, которые модель
    находила в нестандартной записи. Ошибки на журналах заказчика короче: «KB», год, два знака.
    """
    return [s for s in found if s.source != "context" or _loose_ok(text, s)]


VARIANTS = {"pan": (pan_context,), "guard": (context_guard,), "pan_guard": (pan_context, context_guard),
            "guard2": (context_guard_loose,), "pan_guard2": (pan_context, context_guard_loose)}


def apply(text, found, variant):
    for step in VARIANTS[variant]:
        found = step(text, found)
    return found

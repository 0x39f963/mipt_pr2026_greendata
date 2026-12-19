"""Отключаемые проверки (R18) находок модели роли числа на технических текстах.

Каждый шаг трогает только находки с source == "context" и только свой тип.
Порядок и остальные находки сохраняются. Шаги применяются после pan_guard2.
"""

import re

_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+")
_L = "АВЕКМНОРСТУХABEKMHOPCTYX"
_PLATE = re.compile(
    rf"(?<![0-9A-Za-zА-Яа-яЁё])(?:[{_L}] ?\d{{3}} ?[{_L}]{{2}}|[{_L}]{{2}} ?\d{{3,4}}|\d{{4}} ?[{_L}]{{2}})"
    r" ?\d{2,3}(?: ?(?:RUS|rus))?(?![0-9A-Za-zА-Яа-яЁё])", re.I)
_PHONE = re.compile(r"(?<![\w.])\+?\d[\d ()\-.]{5,22}\d(?![\w])")
_ESP = re.compile(r"(?<![0-9A-Za-zА-Яа-яЁё])[A-Za-z]?(?:\d{3,4}-\d{6,12}|\d{8,16})(?![0-9A-Za-zА-Яа-яЁё])")


def _overlaps(pattern, text, span, check=None, window=80):
    """Находка принимается, если пересекается со значением нужного формата."""
    lo = max(0, span.start - window)
    for m in pattern.finditer(text, lo, min(len(text), span.end + window)):
        if m.start() < span.end and span.start < m.end() and (check is None or check(m.group())):
            return True
    return False


def _digits(low, high):
    return lambda value: low <= sum(c.isdigit() for c in value) <= high


def _secret(span):
    return span.source == "context" and span.type in ("ПАРОЛЬ", "ТОКЕН")


def punct(text, found):
    """Пароль или токен без единой буквы и цифры."""
    return [s for s in found if not (_secret(s) and not any(c.isalnum() for c in text[s.start:s.end]))]


def short2(text, found):
    """Пароль или токен длиной один–два знака."""
    return [s for s in found if not (_secret(s) and len(text[s.start:s.end].strip()) <= 2)]


def tok5(text, found):
    """Токен длиной до пяти знаков."""
    return [s for s in found
            if not (s.source == "context" and s.type == "ТОКЕН" and len(text[s.start:s.end].strip()) <= 5)]


def _format(kind, pattern, check=None):
    def step(text, found):
        return [s for s in found
                if not (s.source == "context" and s.type == kind and not _overlaps(pattern, text, s, check))]
    return step


email = _format("EMAIL", _EMAIL)
gosnomer = _format("ГОСНОМЕР", _PLATE)
phone = _format("ТЕЛЕФОН", _PHONE, _digits(7, 15))
esp = _format("ЭСП", _ESP)

VARIANTS = {
    "punct": (punct,), "short2": (short2,), "tok5": (tok5,),
    "email": (email,), "gosnomer": (gosnomer,), "phone": (phone,), "esp": (esp,),
    "ps": (punct, short2), "ps_tok5": (punct, short2, tok5),
    "fmt": (email, gosnomer, phone, esp),
    "all": (punct, short2, email, gosnomer, phone, esp),
    "all_tok5": (punct, short2, tok5, email, gosnomer, phone, esp),
}


def apply(text, found, variant):
    found = list(found)
    for step in VARIANTS[variant]:
        found = step(text, found)
    return found

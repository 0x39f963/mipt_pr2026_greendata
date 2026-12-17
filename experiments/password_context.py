"""Второй проход для маскирования поля ПАРОЛЬ. Возвращает только координаты."""

import re

from pii.contracts import Span
from pii.rules.core import NORMALIZE, SMS
from pii.rules.fields import EMPTY, KNOWN

_KIND = "ПАРОЛЬ"
# Разрешённые пояснения между названием поля и значением. Не пересекаем
# границу строки, колонки или другого поля даже при подтверждении модели.
_FIELD = re.compile(
    r"""(?<![\w./-])(?:пароль|паролем|password|passphrase|passwd|pwd)\b["']?"""
    r"(?: +(?:для входа|для доступа|доступа|к аккаунту|от аккаунта|от почты|"
    r"for (?:your |the )?(?:account|login|portal|email)))?"
    r"(?P<link> *(?:[:=—–]|(?<= )-|-(?= )|\b(?:is|was|будет|стал)\b) *| +)"
    r"""(?P<quote>["'«]?)(?P<value>[^\s"'«»,;|:=<>]{4,96})(?![^\s"'«»,;|])""",
    re.I,
)
_EXCLUDE = re.compile(
    r"\b(?:шаблон\w*|пример\w*|образец|введите|придумайте|измените|"
    r"одноразов\w*|смс|фильм\w*|игр[аы]|название|"
    r"template|example|sample|enter|choose|reset|one[ -]time|otp|sms|movie|title|game)\b",
    re.I,
)
_SERVICE = re.compile(
    r"(?:min|max)?[0-9]+[-_+]?(?:chars?|characters?|символ\w*|знак\w*)|"
    r"(?:placeholder|redacted|masked|пример|шаблон|x{3,})[_-]?[0-9]+", re.I,
)
_BRACKETS = {"(": ")", "[": "]"}
_QUOTES = {"«": "»", '"': '"', "'": "'"}
_NOTE = re.compile(r"(?:одноразов\w*|пример\w*|образец|шаблон\w*|one[ -]time|otp|example|sample|template)\b", re.I)
_NEXT_LABEL = re.compile(r"\w+(?:[ -]+(?:код|code))? *[:=]", re.I)


def _excluded_right(text, end):
    # Только непосредственное пояснение к значению. Не переходим в новую строку
    # или следующее поле и не считаем отдельную подпись «SMS:» частью пароля.
    tail = re.split(r"[.;!?|,\r\n\t]", text[end:end+64], maxsplit=1)[0].lstrip(" ")
    tail = tail.removeprefix("(").lstrip(" ")
    return not _NEXT_LABEL.match(tail) and bool(SMS.match(tail) or _NOTE.match(tail))


def _candidates(text, existing, *, shape_only=False):
    # NORMALIZE заменяет один символ на один, смещения сохраняются.
    text = text.translate(NORMALIZE)
    for m in _FIELD.finditer(text):
        a, b = m.span("value")
        if quote := m["quote"]:
            if text[b:b+1] != _QUOTES[quote]:
                continue
        else:
            if text[b-1] == ".":
                b -= 1
            # Убираем только внешнюю пару вокруг всего поля. Вложенные
            # скобки в самом значении должны остаться на месте.
            opening = text[m.start()-1] if m.start() else ""
            if opening in _BRACKETS and text[b-1] == _BRACKETS[opening]:
                depth = 0
                for char in text[a:b-1]:
                    depth += (char == opening) - (char == _BRACKETS[opening])
                    if depth < 0:
                        break
                if depth == 0:
                    b -= 1
        value = text[a:b]
        if len(value) < 4 or not any(c.isalpha() for c in value) or not any(c.isdigit() for c in value):
            continue
        if any(s.start < b and a < s.end for s in existing):
            continue
        # Кавычка закрывает значение, а примечание без пробела могло попасть внутрь него.
        if _excluded_right(text, b + 1 if quote else b):
            continue
        if not quote and value.endswith(")") and "(" in value and _excluded_right(text, a + value.rindex("(")):
            continue
        if not shape_only:
            left = re.split(r"[.;!?|\r\n\t]", text[max(0, m.start()-64):m.start()])[-1]
            if _EXCLUDE.search(left) or EMPTY.fullmatch(value) or KNOWN.fullmatch(value):
                continue
            if _SERVICE.fullmatch(value) or any(c in value for c in "{}[]") or re.search(r"\*{2,}|•{2,}", value):
                continue
        yield a, b, bool(m["link"].strip())


def windows(text: str, existing: list[Span]) -> list[tuple[int, int]]:
    """Общие окна для сравнения модели с правилом, включая сильные подписи."""
    result = []
    for a, b, _ in _candidates(text, existing):
        if any(start <= a and b <= end for start, end in result):
            continue
        result.append((max(0, a - 80), min(len(text), b + 80)))
        if len(result) == 4:
            break
    return result


def supplement(text: str, existing: list[Span], proposals=(), *, mode="combined") -> list[Span]:
    """Добавляем интервалы в исходной строке без изменения базовых ответов."""
    if mode not in {"format", "rule", "model", "combined"}:
        raise ValueError("Неизвестный режим проверки поля")
    scores = {}
    if mode in {"model", "combined"}:
        for s in proposals:
            if s.type == _KIND and s.confidence >= 0.5:
                key = s.start, s.end
                scores[key] = max(scores.get(key, 0), s.confidence)
    regions = windows(text, existing) if scores else []
    result = []
    for a, b, strong in _candidates(text, existing, shape_only=mode == "format"):
        if mode == "format" or (strong and mode in {"rule", "combined"}):
            source = "format" if mode == "format" else "rule"
            result.append(Span(a, b, _KIND, 1.0, "password_" + source))
        elif (a, b) in scores and any(start <= a and b <= end for start, end in regions):
            result.append(Span(a, b, _KIND, scores[a, b], "password_nym"))
    return result

"""Проверка роли логина в переписке. Возвращает только добавки к ответу каскада."""

import re

from pii.contracts import Span
from pii.rules.core import NORMALIZE
from pii.rules.fields import EMPTY, HANDLE, KNOWN

# Между подписью и значением допустимы связки, но не произвольное соседнее поле.
_STRONG = (
    r"логин(?:ом|а|у)?|имя пользователя|имя для входа|login(?:[ _-]?name)?|user[ _-]?name|"
    r"sign[ -]?in name|logged in as|signed in as|log in as|"
    r"(?:вош[её]л|вошла|войти|заш[её]л|зашла|зайти|авторизоваться) под(?: именем)?"
)
_WEAK = r"user|пользователь|account|аккаунт|уч[её]тная запись|ник(?:нейм)?|handle|nickname|alias|профиль"
_LABEL = re.compile(
    rf"(?<![\w.@/+?&-])(?:(?P<strong>{_STRONG})|{_WEAK})(?!\w)"
    r"(?: +(?:для входа|в системе|в приложении|на портале|для авторизации|for (?:the )?portal))?"
    r"""["'»”]?(?P<link> +(?:is|was|будет|это|стал|указан) +| *[:=—] *| +- +| +)""", re.I,
)
# После закрывающей кавычки тоже проверяем границу, чтобы не обрезать адрес почты.
_VALUE = re.compile(
    r"""(?P<quote>["'«“`]?)(?P<name>[^\W\d_][\w.-]{0,62}\w)"""
    r"""(?P<end>["'»”`]?)(?=$|[\s,;!?)}\]|]|\.(?![\w.@]))"""
)
_PAIRS = {"": "", '"': '"', "'": "'", "«": "»", "“": "”", "`": "`"}
_GENERIC = re.compile(
    r"not|example|пример|шаблон|is|was|for|with|and|as|the|your|my|user|login|username|name|password|email|account|"
    r"failed|failure|success|successful|invalid|unknown|missing|disabled|locked|required|"
    r"нет|не|для|под|это|мой|ваш|имя|пароль|логин|пользователь|почта|отсутствует|"
    r"указан|изменен|заблокирован|введите|забыл|ошибка|артикул|код|товар|sku|id", re.I,
)
_TECH = re.compile(
    r"(?i:(?:sku|art|item|order|product|ticket|ref|арт|артикул|заказ|код_товара|http|error|status|session|token)"
    r"(?:[_.-].*|\d.*)?|.*\.(?:json|xml|csv|txt|py|js|html|exe|pdf|log)|www\..*)|"
    r"[A-Z]{2,}[-_]\d+"
)
_OTHER = re.compile(
    r"\b(?:sku|item|product|order|tracking|ticket|артикул\w*|товар\w*|заказ\w*|"
    r"пример\w*|example|placeholder|template|шаблон\w*|поле|field|column)\b", re.I,
)


def _candidates(text, existing):
    clean = text.translate(NORMALIZE)
    last_end = 0
    for label in _LABEL.finditer(clean):
        # Часть уже найденного имени не может служить подписью второго логина.
        if label.start() < last_end or len(label[0]) > 96:
            continue
        value = _VALUE.match(clean, label.end())
        if not value or value["end"] != _PAIRS[value["quote"]]:
            continue
        a, b = value.span("name")
        name = value["name"]
        if any(a < s.end and s.start < b for s in existing):
            continue
        if any(rx.fullmatch(name) for rx in (EMPTY, KNOWN, _GENERIC, _TECH)) or ".." in name:
            continue
        before = re.split(r"[,;|.!?\r\n\t]", clean[max(0, label.start()-60):label.start()])[-1]
        if _OTHER.search(before) or re.match(r" *(?:[:=@]|\( *(?:sku|артикул)\b)", clean[value.end():value.end()+48], re.I):
            continue
        # Обычное слово в свободной фразе может быть глаголом или названием события.
        structured = bool(HANDLE.search(name))
        explicit = bool(value["quote"] or label["link"].strip())
        if structured or explicit:
            last_end = b
            yield a, b, structured, bool(label["strong"])


def _windows(candidates, size):
    cuts = []
    for a, b, _, _ in candidates:
        if any(lo <= a and b <= hi for lo, hi in cuts):
            continue
        lo = max(0, a - 96)
        cuts.append((lo, min(size, lo + 256)))
        if len(cuts) == 4:
            break
    return cuts


def windows(text: str, existing: list[Span]) -> list[tuple[int, int]]:
    """Окна для сравнения модели с правилом включают и явно подписанные значения."""
    return _windows(_candidates(text, existing), len(text))


def supplement(text: str, existing: list[Span], proposals=(), *, mode="combined") -> list[Span]:
    """Ожидаем преобразованную в ЛОГИН метку USERNAME с индексами исходной строки."""
    if mode not in {"format", "rule", "model", "combined"}:
        raise ValueError("Неизвестный режим проверки логина")
    fields = list(_candidates(text, existing))
    scores = {}
    if mode in {"model", "combined"}:
        cuts = _windows(fields, len(text))
        for s in proposals:
            if s.type == "ЛОГИН" and s.confidence >= 0.5 and any(
                lo <= s.start and s.end <= hi for lo, hi in cuts
            ):
                key = s.start, s.end
                scores[key] = max(scores.get(key, 0.0), s.confidence)
    result = []
    for a, b, structured, strong in fields:
        if mode == "format" and structured:
            result.append(Span(a, b, "ЛОГИН", 1.0, "login:format"))
        elif mode in {"rule", "combined"} and strong:
            result.append(Span(a, b, "ЛОГИН", 1.0, "login:rule"))
        elif (a, b) in scores:
            result.append(Span(a, b, "ЛОГИН", scores[a, b], "login:nym"))
    return result

"""Правило КАРТА_CVV-FN группы reserve: добирает пропущенные коды CVV/CVC банковских карт.

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети.
Существующие ответы не меняются, новые коды добавляются только на свободные места.
"""
from __future__ import annotations

from collections import defaultdict as _defaultdict, deque as _deque
from dataclasses import dataclass as _dataclass
from typing import Sequence

try:
    from pii.contracts import Span
except ImportError:  # pragma: no cover - запасной класс, если пакета pii нет
    @_dataclass(frozen=True, slots=True)
    class Span:  # type: ignore[no-redef]
        start: int
        end: int
        type: str
        confidence: float
        source: str = ""

        def __post_init__(self) -> None:
            if type(self.start) is not int or type(self.end) is not int:
                raise ValueError("границы должны быть целыми")
            if not 0 <= self.start < self.end:
                raise ValueError("пустой или отрицательный интервал")
            if isinstance(self.confidence, bool) or not 0.0 <= self.confidence <= 1.0:
                raise ValueError("уверенность вне [0, 1]")

# --- Встроенный код исходного правила ---
"""Дополнительное правило для добора пропусков типа КАРТА_CVV поверх базового правила КАРТА_CVV.

Только стандартная библиотека Python, без моделей, сети и подгонки под отдельные документы.
Существующие интервалы не изменяются и не удаляются; новые интервалы добавляются только
на свободные места с типом КАРТА_CVV (остальные 50 типов не меняются).
Интерфейс: apply(text: str, spans: list) -> list.
"""

import re

TARGET_TYPE = "КАРТА_CVV"

# Односимвольная нормализация пробелов и тире (индексы символов сохраняются 1-в-1).
_NORMALIZE = str.maketrans({
    **dict.fromkeys("\u00a0\u202f\u205f" + "".join(map(chr, range(0x2002, 0x200b))), " "),
    **dict.fromkeys("\u2011\u2013\u2212", "-"),
})

# Защитные фильтры небанковского, СМС/OTP, ПИН и отрицательного контекста.
_SMS_OTP = re.compile(
    r"(?<!\w)(?:смс|sms|otp|одноразов\w*|пуш|push|приш[е\u0451]л\s+код|отправлен\s+код|3-?d\s*secure|3ds|"
    r"подтвержден\w*\s+(?:операци\w*|вход\w*|перевод\w*|платеж\w*|телефон\w*|почт\w*|регистрац\w*|заказ\w*))(?!\w)",
    re.I,
)
_PIN_CUES = re.compile(
    r"(?<!\w)(?:пин(?:[\s_-]?код\w*)?|pin(?:[\s_-]?code)?|банкомат\w*|atm|сняти\w*\s+наличн\w*)(?!\w)",
    re.I,
)
_NON_CARD_CODE = re.compile(
    r"(?<!\w)(?:"
    r"домофон\w*|двер\w*|подъезд\w*|замк\w*|замок|сейф\w*|сим\w*|sim|esim|"
    r"постамат\w*|локер\w*|камер\w*\s+хранен\w*|бирк\w*|талон\w*|шифр\w*|ячейк\w*|сигнализац\w*|брелок\w*|"
    r"артикул\w*|sku|заказ\w*|order|договор\w*|накладн\w*|билет\w*|индекс\w*|zip|тикет\w*|ticket|"
    r"паспорт\w*|подразделени\w*|регион\w*|кв\.?|квартир\w*|офис\w*|каб\.?|"
    r"room|meeting|conference|zoom|teams|port|http|https|status|errno|pid|uid|gid|"
    r"верси\w*|сборк\w*|релиз\w*|build|release"
    r")(?!\w)",
    re.I,
)
_DOC_BACK = re.compile(
    r"(?<!\w)(?:паспорт\w*|страниц\w*|лист\w*|бланк\w*|договор\w*|документ\w*|чек\w*|квитанц\w*|"
    r"билет\w*|справк\w*|удостоверен\w*|талон\w*|бирк\w*|двер\w*|локер\w*|постамат\w*|конверт\w*)(?!\w)",
    re.I,
)
_NEG_BARRIER = re.compile(
    r"(?<!\w)(?:не\s+знаю|не\s+помню|неизвестн\w*|отсутству\w*|скрыт\w*|удален\w*|удалён\w*|"
    r"не\s+путать|а\s+не|это\s+не|"
    r"unknown|none|hidden|redacted|n/a|not\s+(?:set|provided|known))(?!\w)",
    re.I,
)
_BAD_RIGHT = re.compile(
    r"^\s*(?:год\w*|г\.|лет|мес\w*|дн\w*|руб\w*|₽|€|usd|eur|rub|%|шт\.?|"
    r"м\b|км\b|кг\b|мм\b|см\b|px|ms|kb|mb|gb|tb|hz|ghz|http|https|tcp|udp|цифр\w*|digits?)",
    re.I,
)
_LOG_LINE = re.compile(
    r"(?:^\s*\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}|"
    r"\b(?:INFO|DEBUG|WARN|WARNING|ERROR|FATAL|TRACE)\b|"
    r"\bHTTP/\d\.\d\b|"
    r"\b(?:pid|tid|uid|gid|port|status|errno|exit_code)\s*[:=])"
)

_PAN_LIKE = re.compile(r"(?<!\d)(?:\d{4}[\s\-]?){3}\d{4}(?!\d)|(?:\*{4}|x{4}|•{4})[\s\-]?\d{4}", re.I)
_EXP_LIKE = re.compile(r"(?<!\d)(?:0[1-9]|1[0-2])\s*[/.-]\s*(?:20)?\d{2}(?!\d)")

# Строгий и расширенный банковский контекст карты (без омонимичного слова "мир").
_STRICT_CARD_CONTEXT = re.compile(
    r"(?<!\w)(?:"
    r"карт(?:[аыуе]|ой|ам|ами|ах)?|карточк\w*|пластик\w*|"
    r"card|credit|debit|visa|mastercard|maestro|amex|american\s+express|unionpay|pan|"
    r"срок\w*\s+(?:действи\w*|окончани\w*)|действует\s+до|годна\s+до|exp(?:iry|iration)?|valid\s+thru|"
    r"cvv2?|cvc2?|полос\w*\s+(?:для\s+)?подпис\w*|пол[ея]\s+подпис\w*|оборот\w*\s+(?:сторон\w*|карт\w*)"
    r")(?!\w)",
    re.I,
)
_BANK_CARD_CONTEXT = re.compile(
    r"(?<!\w)(?:"
    r"карт\w*|карточк\w*|пластик\w*|банковск\w*|сбер\w*|втб|тиньк\w*|т-банк\w*|альфа-?банк\w*|газпромбанк\w*|райффайзен\w*|"
    r"card|credit|debit|visa|mastercard|maestro|amex|unionpay|pan|"
    r"срок\w*\s+(?:действи\w*|окончани\w*)|действует\s+до|годна\s+до|exp(?:iry|iration)?|valid\s+thru|"
    r"cvv2?|cvc2?|оплат\w*|плат[е\u0451]ж\w*|списани\w*|транзакц\w*|перевод\w*"
    r")(?!\w)",
    re.I,
)

# 1. Расширенные явные сокращения CVV/CVC (включая snake_case/camelCase и C.V.V.).
_EXPLICIT_CVV_EXT = re.compile(
    r"(?:(?<!\w)|(?<=_)|(?<=[a-zа-я]))(?:cvv2?|cvc2?|c\.v\.v\.?2?|c\.v\.c\.?2?)"
    r"(?:(?:_|-|\s)?(?:code|num(?:ber)?|val(?:ue)?|код\w*))?(?!\w)|"
    r"(?<!\w)(?:пвк|[цс]в[вс]2?)(?:[\s_-]?код\w*)?(?!\w)",
    re.I,
)

# 2. Оборот, задняя/тыльная сторона, реверс, полоса/поле подписи, сзади.
_BACK_EXT = re.compile(
    r"(?<!\w)(?:"
    r"(?:с|на|у|от|по)?\s*(?:оборотн\w*|обратн\w*|задн\w*|тыльн\w*)\s+(?:сторон\w*|част\w*)"
    r"(?:\s+(?:(?:этой|моей|вашей|банковской|зарплатной|кредитной|дебетовой)\s+)?(?:карт\w*|карточк\w*|пластик\w*))?|"
    r"(?:с|на)\s+(?:оборот[аеу]?|реверс[аеу]?)"
    r"(?:\s+(?:(?:этой|моей|вашей|банковской|зарплатной|кредитной|дебетовой)\s+)?(?:карт\w*|карточк\w*|пластик\w*))?|"
    r"(?:с|на)\s+(?:полос\w*|пол[ея])\s+(?:для\s+)?подпис\w*|"
    r"(?:на\s+)?полос\w*\s+сзади|"
    r"сзади(?:\s+(?:на\s+)?(?:карт\w*|карточк\w*|пластик\w*))?|"
    r"(?:on\s+the\s+|on\s+|from\s+the\s+)?(?:back|reverse|rear)(?:\s+side)?\s+of\s+(?:the\s+|your\s+|my\s+)?card|"
    r"(?:on\s+the\s+)?signature\s+(?:strip|panel)"
    r")(?!\w)",
    re.I,
)

# 3. Трехзначные/защитные подписи (включая "защитный трехзначный", "три знака").
_DIGITS_LABEL_EXT = re.compile(
    r"(?<!\w)(?:"
    r"(?:три|3|тр[е\u0451]х|3-?х)\s+(?:последни\w*\s+)?(?:цифр\w*|цыфр\w*|знак\w*)|"
    r"(?:тр[е\u0451]хзначн\w*|3-?значн\w*)\s+(?:(?:защитн\w*|проверочн\w*|секретн\w*|контрольн\w*)\s+)?(?:код\w*|числ\w*|номер\w*)|"
    r"(?:защитн\w*|проверочн\w*|секретн\w*|контрольн\w*)\s+(?:тр[е\u0451]хзначн\w*|3-?значн\w*)(?:\s+(?:код\w*|числ\w*|номер\w*))?|"
    r"(?:тр[е\u0451]хзначн\w*|3-?значн\w*)\s+(?:защитн\w*|проверочн\w*|секретн\w*|контрольн\w*)(?:\s+(?:код\w*|числ\w*|номер\w*))?|"
    r"(?:three|3)[- ]digit\s+(?:security\s+|verification\s+|card\s+)?(?:code|number|value)"
    r")(?!\w)",
    re.I,
)

# 4. Код безопасности / секретный / контрольный / подлинности / авторизации / карты (RU + EN).
_SEC_CODE_EXT = re.compile(
    r"(?<!\w)(?:"
    r"код\w*\s+(?:безопасност\w*|проверк\w*|подлинност\w*|верификац\w*|авторизац\w*)|"
    r"(?:проверочн\w*|защитн\w*|секретн\w*|контрольн\w*)\s+(?:код\w*|числ\w*)|"
    r"код\w*\s+(?:моей\s+|вашей\s+|этой\s+|банковской\s+|кредитной\s+|дебетовой\s+)?карт\w*|"
    r"(?:card\s+)?(?:security|verif\w*|validat\w*|secret|safety|auth(?:entication|orization)?|check)\s*(?:code|value|number|digits?)"
    r")(?!\w)",
    re.I,
)

# 5. Расширенные постфиксные подписи сразу справа от 3 цифр или прописного числа.
_POSTFIX_EXT = re.compile(
    r"^\s*(?:"
    # Прямой предложный постфикс ("471 с оборота карты", "295 на полосе сзади", "914 напечатано на полоске подписи")
    r"(?:(?:(?:[-–—]\s*)?(?:это|вот)\s+)?(?:напечатан\w*|указан\w*|написан\w*|расположен\w*|стоит)\s+)?"
    r"(?:(?:с|на)\s+(?:оборот[аеу]?|реверс[аеу]?|оборотн\w*\s+сторон\w*|обратн\w*\s+сторон\w*|"
    r"задн\w*\s+(?:сторон\w*|част\w*)|тыльн\w*\s+сторон\w*|полос\w*\s+(?:(?:для\s+)?подпис\w*|сзади)|пол[ея]\s+подпис\w*)|"
    r"сзади(?:\s+(?:на\s+)?(?:карт\w*|карточк\w*|пластик\w*))?)|"
    # Через тире / скобку / запятую / связку "это/вот/is/was"
    r"(?:[\(\[]\s*|[-–—]\s*(?:(?:это|вот)\s+)?|,\s*(?:(?:это|вот)\s+)?|"
    r"(?:это|вот|is(?:\s+the|\s+my|\s+your)?|was(?:\s+the|\s+my|\s+your)?)\s+)"
    r"(?:"
    r"(?:эти\s+)?(?:три|3|тр[е\u0451]х)\s+(?:последни\w*\s+)?(?:цифр\w*|цыфр\w*|знак\w*)"
    r"(?:\s+(?:с|на)\s+(?:оборот\w*|обратн\w*|задн\w*|тыльн\w*|реверс\w*|полос\w*|пол[ея]))?|"
    r"(?:тр[е\u0451]хзначн\w*|3-?значн\w*)(?:\s+(?:защитн\w*|проверочн\w*|секретн\w*|код\w*|числ\w*))?"
    r"(?:\s+(?:с|на)\s+(?:оборот\w*|обратн\w*|задн\w*|тыльн\w*|реверс\w*|полос\w*))?|"
    r"(?:защитн\w*|проверочн\w*|секретн\w*|контрольн\w*)\s+(?:код\w*|числ\w*|тр[е\u0451]хзначн\w*)"
    r"(?:\s+(?:карт\w*|(?:с|на)\s+(?:оборот\w*|обратн\w*)))?|"
    r"(?:код\w*\s+)?(?:с|на)\s+(?:оборот\w*|обратн\w*\s+сторон\w*|задн\w*\s+сторон\w*|"
    r"тыльн\w*\s+сторон\w*|реверс\w*|полос\w*\s+(?:для\s+)?подпис\w*|пол[ея]\s+подпис\w*)|"
    r"(?:card\s+)?(?:security|verification)\s*(?:code|number)|"
    r"(?:on\s+the\s+)?(?:back|reverse)(?:\s+side)?\s+of\s+(?:the\s+|my\s+|your\s+)?card"
    r")|"
    # Краткий постфикс рядом с PAN/сроком ("742 проверочный")
    r"(?:проверочн\w*|защитн\w*)(?:\s+код\w*)?"
    r")(?!\w)(?!\s*[:=]\s*[\d\"'«])",
    re.I,
)

# 6. Заголовки столбцов таблиц с разделителями ';', '\t', ','.
_TABLE_CVV_HDR = re.compile(
    r"^(?:(?:card|credit|debit)[\s_-]+)?(?:cvv2?|cvc2?|cvv/cvc|cvc/cvv|cvv2/cvc2|csc|cvn)"
    r"(?:[\s_-]?(?:code|number|num|no\.?|код))?$|"
    r"^(?:card[\s_-]?security[\s_-]?code|security[\s_-]?code|verification[\s_-]?code|"
    r"код\s+безопасности(?:\s+карты)?|код\s+с\s+оборота(?:\s+карты)?|код\s+на\s+обороте(?:\s+карты)?|"
    r"проверочный\s+код(?:\s+карты)?|три\s+цифры(?:\s+с\s+оборота)?)$",
    re.I,
)
_TABLE_CARD_HDR = re.compile(r"(?:карт|card|pan|pin|пин|срок|exp|valid|банк|bank|visa|mastercard|holder|владел)", re.I)

# Числовые и прописные кандидаты.
_NUM_CAND = re.compile(r"(?<!\w)(?<!\d[./-])(?:\d{3,4}|\d(?: \d){2,3}(?! \d))(?!\w)(?![./-]\d)")
_RU_SINGLE_DIG = {
    "ноль": 0, "нуль": 0, "один": 1, "одна": 1, "единица": 1,
    "два": 2, "две": 2, "три": 3, "четыре": 4, "пять": 5,
    "шесть": 6, "семь": 7, "восемь": 8, "девять": 9,
}
_RU_TEENS = {
    "десять": 10, "одиннадцать": 11, "двенадцать": 12, "тринадцать": 13,
    "четырнадцать": 14, "пятнадцать": 15, "шестнадцать": 16,
    "семнадцать": 17, "восемнадцать": 18, "девятнадцать": 19,
}
_RU_TENS = {
    "двадцать": 20, "тридцать": 30, "сорок": 40, "пятьдесят": 50,
    "шестьдесят": 60, "семьдесят": 70, "восемьдесят": 80, "девяносто": 90,
}
_RU_HUNDREDS = {
    "сто": 100, "двести": 200, "триста": 300, "четыреста": 400,
    "пятьсот": 500, "шестьсот": 600, "семьсот": 700, "восемьсот": 800, "девятьсот": 900,
}
_RU_NUM_ALL = set(_RU_SINGLE_DIG) | set(_RU_TEENS) | set(_RU_TENS) | set(_RU_HUNDREDS)
_RU_WORD_RE = re.compile(r"[А-Яа-я\u0401\u0451]+")


def _parse_ru_cvv_words(words: list[str]) -> bool:
    n = len(words)
    if n < 2 or n > 4:
        return False
    if 3 <= n <= 4 and all(w in _RU_SINGLE_DIG for w in words):
        return True
    if words[0] in _RU_HUNDREDS and 2 <= n <= 3:
        if n == 2:
            return words[1] in _RU_TENS or words[1] in _RU_TEENS or (words[1] in _RU_SINGLE_DIG and _RU_SINGLE_DIG[words[1]] > 0)
        if n == 3:
            return words[1] in _RU_TENS and (words[2] in _RU_SINGLE_DIG and _RU_SINGLE_DIG[words[2]] > 0)
    if words[0] in ("ноль", "нуль"):
        rest = words[1:]
        if len(rest) == 1 and (rest[0] in _RU_TENS or rest[0] in _RU_TEENS):
            return True
        if len(rest) == 2 and rest[0] in _RU_TENS and (rest[1] in _RU_SINGLE_DIG and _RU_SINGLE_DIG[rest[1]] > 0):
            return True
    return False


def _overlaps(a: int, b: int, spans: list) -> bool:
    for s in spans:
        if a < s[1] and s[0] < b:
            return True
    return False


def _has_span_between(lo: int, hi: int, spans: list, kind: str) -> bool:
    for s in spans:
        if s[2] == kind and s[0] >= lo and s[1] <= hi:
            return True
    return False


def _has_card_span(spans: list) -> bool:
    return any(s[2] in ("КАРТА_PAN", "КАРТА_СРОК", "КАРТА_PIN") for s in spans)


def _has_pan_or_exp_near(norm: str, spans: list, a: int, b: int, radius: int = 160) -> bool:
    for s in spans:
        if s[2] in ("КАРТА_PAN", "КАРТА_СРОК"):
            if s[1] >= a - radius and s[0] <= b + radius:
                return True
    win = norm[max(0, a - radius):min(len(norm), b + 80)]
    return bool(_PAN_LIKE.search(win) or _EXP_LIKE.search(win))


def _clause_left(text: str, pos: int, max_len: int = 120) -> str:
    chunk = text[max(0, pos - max_len):pos]
    return re.split(r"[\n;|!?]|\.\s+", chunk)[-1]


def _clause_right(text: str, pos: int, max_len: int = 85) -> str:
    chunk = text[pos:min(len(text), pos + max_len)]
    return re.split(r"[\n;|!?]|\.\s+", chunk)[0]


def _is_valid_num_cand(norm: str, a: int, b: int, *, allow_4digit: bool = True) -> bool:
    val = norm[a:b]
    digits = val.replace(" ", "")
    if len(digits) not in (3, 4):
        return False
    if len(digits) == 4 and not allow_4digit:
        return False
    if a >= 2 and norm[a - 1] == " " and norm[a - 2].isdigit():
        return False
    if b + 1 < len(norm) and norm[b] == " " and norm[b + 1].isdigit():
        return False
    if a > 0 and norm[a - 1] in "./-" and a >= 2 and norm[a - 2].isdigit():
        return False
    if b < len(norm) and norm[b] in "./-" and b + 1 < len(norm) and norm[b + 1].isdigit():
        return False
    if (a > 0 and norm[a - 1] == "$") or (b < len(norm) and norm[b] == "$"):
        return False
    if _BAD_RIGHT.match(norm[b:b + 24]):
        return False
    if len(digits) == 4 and 1900 <= int(digits) <= 2099:
        return False
    if len(digits) == 4:
        left45 = norm[max(0, a - 45):a]
        if re.search(r"(?:последн\w*|last|ending|оканчива\w*|заканчива\w*)", left45, re.I):
            return False
    return True


def _gap_ok(between: str, max_gap: int = 70, allow_card_digits: bool = False) -> bool:
    if len(between) > max_gap:
        return False
    if re.search(r"[\n;|!?]", between):
        return False
    if re.search(r"(?<!\bno)(?<!\bnum)\.\s+[A-ZА-Я\u0401]", between, re.I):
        return False
    if _NEG_BARRIER.search(between):
        return False
    cleaned = re.sub(r"(?<!\w)[34][\s-]*(?:digit\w*|цифр\w*|цыфр\w*|значн\w*|знак\w*)", "", between, flags=re.I)
    if allow_card_digits:
        cleaned = _PAN_LIKE.sub("", cleaned)
        cleaned = _EXP_LIKE.sub("", cleaned)
        cleaned = re.sub(r"(?:ending\s+in|last\s+4(?:\s+digits)?|оканчива\w*\s+на|\*+)\s*\d{4}", "", cleaned, flags=re.I)
    if re.search(r"\d{2,}", cleaned):
        return False
    return True


def _has_strong_cvv_cue(seg: str, *, has_strict_card: bool, allow_pin_earlier: bool = True) -> bool:
    if _SMS_OTP.search(seg):
        return False
    if not allow_pin_earlier and _PIN_CUES.search(seg):
        return False
    best_end = -1
    for pat, needs_card, check_doc in (
        (_EXPLICIT_CVV_EXT, False, False),
        (_BACK_EXT, False, True),
        (_DIGITS_LABEL_EXT, True, True),
        (_SEC_CODE_EXT, True, True),
    ):
        for m in pat.finditer(seg):
            if needs_card and not has_strict_card:
                continue
            if check_doc and (_DOC_BACK.search(seg) or _NON_CARD_CODE.search(seg)):
                continue
            if (
                pat is _BACK_EXT
                and re.search(r"сзади", m.group(0), re.I)
                and not re.search(r"оборот|обратн|задн|тыльн|реверс|полос|подпис|карт|card", m.group(0), re.I)
            ):
                if not has_strict_card:
                    continue
            best_end = max(best_end, m.end())
    if best_end < 0:
        return False
    if allow_pin_earlier and _PIN_CUES.search(seg[best_end:]):
        return False
    return True


def _match_postfix(norm: str, existing: list, a: int, b: int, *, is_spelled: bool = False) -> bool:
    """Постфиксные подписи справа от 3-значного числа или прописного числительного."""
    if not is_spelled and len(norm[a:b].replace(" ", "")) != 3:
        return False
    right = norm[b:min(len(norm), b + 80)]
    m = _POSTFIX_EXT.match(right)
    if not m:
        return False
    matched_txt = m.group(0)
    clause_l = _clause_left(norm, a, 100)
    clause_r = _clause_right(norm, b, 85)
    comma_after = clause_r.find(",", m.end())
    sub_r = clause_r if comma_after < 0 else clause_r[:comma_after]
    after_match_in_sub = sub_r[min(len(sub_r), m.end()):]
    wide = norm[max(0, a - 250):min(len(norm), b + 150)]

    if _SMS_OTP.search(clause_l + " " + matched_txt) or _PIN_CUES.search(sub_r):
        return False
    if _DOC_BACK.search(sub_r) or _NON_CARD_CODE.search(sub_r):
        return False
    if _NEG_BARRIER.search(clause_l[-30:]):
        return False
    # Защита от перехвата подписи следующего числа ("карта 123 на обороте 456").
    if re.match(r"^[\s:,\-–—]{0,4}(?:код\s+)?(?:\d{3,4}|\d(?: \d){2,3})(?!\d)", after_match_in_sub, re.I):
        return False

    has_back = bool(_BACK_EXT.search(matched_txt)) or bool(
        re.search(r"оборот|обратн|задн|тыльн|реверс|полос|подпис|сзади|back|reverse", matched_txt, re.I)
    )
    has_strict = (
        bool(_STRICT_CARD_CONTEXT.search(wide))
        or _has_pan_or_exp_near(norm, existing, a, b, 200)
        or _has_card_span(existing)
    )
    if not has_back:
        if not has_strict:
            return False
        if re.fullmatch(r"\s*(?:проверочн\w*|защитн\w*)(?:\s+код\w*)?", matched_txt, re.I):
            if not _has_pan_or_exp_near(norm, existing, a, b, 160):
                return False
            if _SMS_OTP.search(wide) or _NON_CARD_CODE.search(clause_l + " " + sub_r):
                return False
    else:
        if _DOC_BACK.search(clause_l):
            return False
        if re.search(r"сзади", matched_txt, re.I) and not re.search(r"карт|полос|оборот|обратн|тыльн|реверс", matched_txt, re.I):
            if not has_strict:
                return False
    return True


def _match_prefix_labels(
    norm: str,
    existing: list,
    occupied: list,
    a: int,
    b: int,
    *,
    is_spelled: bool = False,
    enable_pan_kod: bool = True,
) -> bool:
    """Расширенные префиксные подписи CVV/оборота/полосы подписи/кода безопасности и связка PAN + код."""
    line_s = norm.rfind("\n", 0, a) + 1
    line_e = norm.find("\n", b)
    if line_e < 0:
        line_e = len(norm)
    line = norm[line_s:line_e]
    clause_l = _clause_left(norm, a, 120)
    clause_r = _clause_right(norm, b, 60)
    local = clause_l + " " + clause_r
    wide = norm[max(0, a - 280):min(len(norm), b + 140)]
    dig_len = 3 if is_spelled else len(norm[a:b].replace(" ", ""))

    has_strict = (
        bool(_STRICT_CARD_CONTEXT.search(wide))
        or _has_pan_or_exp_near(norm, existing, a, b, 200)
        or _has_card_span(existing)
    )
    has_bank = has_strict or bool(_BANK_CARD_CONTEXT.search(wide))

    # 1) Расширенные явные сокращения CVV/CVC (snake_case, camelCase, C.V.V., маски PAN в зазоре).
    ms = list(_EXPLICIT_CVV_EXT.finditer(clause_l))
    if ms:
        lm = ms[-1]
        lbl_end = a - len(clause_l) + lm.end()
        between = clause_l[lm.end():]
        if (
            not _has_span_between(lbl_end, a, occupied, TARGET_TYPE)
            and _gap_ok(between, 70, allow_card_digits=True)
            and not _PIN_CUES.search(between)
            and not _SMS_OTP.search(local)
            and not (_LOG_LINE.search(line) and not has_strict)
        ):
            return True

    # 2) Расширенный оборот / полоса подписи / реверс / задняя часть / сзади.
    ms = list(_BACK_EXT.finditer(clause_l))
    if ms and not _SMS_OTP.search(local):
        lm = ms[-1]
        lbl_end = a - len(clause_l) + lm.end()
        between = clause_l[lm.end():]
        lbl_txt = lm.group(0)
        needs_card = bool(
            re.search(r"сзади", lbl_txt, re.I)
            and not re.search(r"карт|полос|оборот|обратн|тыльн|реверс", lbl_txt, re.I)
        )
        if (
            (not needs_card or has_strict)
            and not _has_span_between(lbl_end, a, occupied, TARGET_TYPE)
            and _gap_ok(between, 70)
            and not _PIN_CUES.search(between)
            and not _DOC_BACK.search(local)
            and not (_NON_CARD_CODE.search(local) and not has_strict)
        ):
            return True

    # 3) "Защитный трехзначный", "три знака" и др. в карточном контексте.
    if not _LOG_LINE.search(line) and not _SMS_OTP.search(local):
        ms = list(_DIGITS_LABEL_EXT.finditer(clause_l))
        if ms and (has_strict or _BACK_EXT.search(wide)):
            lm = ms[-1]
            lbl_end = a - len(clause_l) + lm.end()
            between = clause_l[lm.end():]
            if (
                (is_spelled or dig_len == 3)
                and not _has_span_between(lbl_end, a, occupied, TARGET_TYPE)
                and _gap_ok(between, 70)
                and not _PIN_CUES.search(between)
                and not _NON_CARD_CODE.search(local)
                and not _DOC_BACK.search(local)
            ):
                return True

    # 4) "Код безопасности" (3 цифры в банковском контексте), "секретный/контрольный код", "код карты", "auth code".
    if not _LOG_LINE.search(line) and not _SMS_OTP.search(local):
        ms = list(_SEC_CODE_EXT.finditer(clause_l))
        if ms:
            lm = ms[-1]
            lbl_end = a - len(clause_l) + lm.end()
            between = clause_l[lm.end():]
            lbl_txt = lm.group(0).lower()
            is_kod_bezop = bool(re.search(r"код\w*\s+безопасност", lbl_txt))
            ctx_ok = has_strict or (is_kod_bezop and dig_len == 3 and (has_bank or not _NON_CARD_CODE.search(wide)))
            if not is_kod_bezop and not re.search(r"security\s*code|verif\w*\s*code|проверочн|защитн|подлинност", lbl_txt):
                ctx_ok = has_strict and (dig_len == 3 or is_spelled)
            if (
                ctx_ok
                and not _has_span_between(lbl_end, a, occupied, TARGET_TYPE)
                and _gap_ok(between, 70)
                and not _PIN_CUES.search(between)
                and not _PIN_CUES.search(local)
                and not _NON_CARD_CODE.search(local)
            ):
                return True

    # 5) Связка "PAN ... код <3 цифры>" на одной строке (строго 3 цифры, без СМС/OTP/ПИН/небанковских кодов).
    if enable_pan_kod and not is_spelled and dig_len == 3 and not _LOG_LINE.search(line):
        if not _SMS_OTP.search(wide) and not _PIN_CUES.search(wide) and not _NON_CARD_CODE.search(local):
            pan_end = -1
            for s in existing:
                if s[2] == "КАРТА_PAN" and a - 90 <= s[1] <= a:
                    pan_end = max(pan_end, s[1])
            if pan_end < 0:
                for mp in _PAN_LIKE.finditer(norm[max(0, a - 90):a]):
                    pan_end = max(pan_end, max(0, a - 90) + mp.end())
            if pan_end >= 0:
                after_pan = norm[pan_end:a]
                if "\n" not in after_pan and re.search(r"(?<!\w)код\w*(?!\w)", after_pan, re.I):
                    if not re.search(
                        r"код\w*\s+(?:банк\w*|подразделен\w*|регион\w*|стран\w*|город\w*|операц\w*|ошибк\w*|доступа)",
                        after_pan,
                        re.I,
                    ):
                        if _gap_ok(after_pan, 60) and not _has_span_between(pan_end, a, occupied, TARGET_TYPE):
                            return True

    return False


def _match_cross_sentence(
    norm: str,
    existing: list,
    occupied: list,
    a: int,
    b: int,
    *,
    is_spelled: bool = False,
    max_bridge_words: int = 3,
    max_bridge_chars: int = 25,
    enable_ml_exp: bool = True,
    enable_ml_spelled: bool = True,
) -> bool:
    """Перенос подписи CVV из соседнего предложения (после '.', '?', '!', ';') или предыдущей строки."""
    if not is_spelled and len(norm[a:b].replace(" ", "")) != 3:
        return False
    wide = norm[max(0, a - 280):min(len(norm), b + 100)]
    if _SMS_OTP.search(wide):
        return False
    has_strict = (
        bool(_STRICT_CARD_CONTEXT.search(wide))
        or _has_pan_or_exp_near(norm, existing, a, b, 220)
        or _has_card_span(existing)
    )
    line_s = norm.rfind("\n", 0, a) + 1
    line_left = norm[line_s:a]

    # 1) Соседнее предложение на той же строке ("На обороте указан код. Вот он: 742.")
    bnds = list(re.finditer(r"(?:[?!;]\s*|\.\s+)", line_left))
    if bnds:
        last_bnd = bnds[-1]
        curr_sent_left = line_left[last_bnd.end():]
        words_br = re.findall(r"[A-Za-zА-Яа-я\u0401\u04510-9]+", curr_sent_left)
        if (
            len(curr_sent_left) <= max_bridge_chars
            and len(words_br) <= max_bridge_words
            and not re.search(r"\d", curr_sent_left)
            and not _PIN_CUES.search(curr_sent_left)
            and not _NON_CARD_CODE.search(curr_sent_left)
            and not _NEG_BARRIER.search(curr_sent_left)
            and not _DOC_BACK.search(curr_sent_left)
        ):
            prev_chunk = line_left[max(0, last_bnd.start() - 180):last_bnd.start() + 1]
            prev_sents = [s for s in re.split(r"(?<=[.!?])\s+", prev_chunk.strip()) if s]
            if prev_sents:
                cand_text = " ".join(prev_sents[-2:])
                if len(cand_text) > 180:
                    cand_text = prev_sents[-1]
                prev_abs_start = line_s + max(0, last_bnd.start() - len(cand_text))
                if not _has_span_between(prev_abs_start, a, occupied, TARGET_TYPE):
                    if _has_strong_cvv_cue(cand_text, has_strict_card=has_strict, allow_pin_earlier=True):
                        return True

    # 2) Перенос через строку при явном CVV/CVC в предыдущей непустой строке (поддержка Markdown-разметки).
    if enable_ml_exp and not is_spelled and len(line_left) <= 40:
        if (
            not re.search(r"\d", line_left)
            and not _NON_CARD_CODE.search(line_left)
            and not _PIN_CUES.search(line_left)
            and not _NEG_BARRIER.search(line_left)
        ):
            clean_ll = re.sub(r"[*_`#>\-\u2022]+", " ", line_left).strip()
            if (clean_ll.endswith(":") and len(clean_ll.split()) <= 4) or len(clean_ll.split()) <= 2:
                cur_end = line_s - 1
                while cur_end > 0:
                    prev_s_off = norm.rfind("\n", 0, cur_end) + 1
                    prev_line = norm[prev_s_off:cur_end].strip()
                    cur_end = prev_s_off - 1
                    if not prev_line:
                        continue
                    if len(prev_line) <= 150 and not _has_span_between(prev_s_off, a, occupied, TARGET_TYPE):
                        if not _SMS_OTP.search(prev_line) and not _PIN_CUES.search(prev_line):
                            if _EXPLICIT_CVV_EXT.search(prev_line):
                                return True
                    break

    # 3) Прописной ответ на следующей строке после вопроса ('?' / ':') или явного оборота карты.
    if enable_ml_spelled and is_spelled and has_strict:
        curr_seg = line_left[bnds[-1].end():] if bnds else line_left
        if (
            len(curr_seg.strip()) <= 25
            and len(re.findall(r"[А-Яа-я\u0401\u0451]+", curr_seg)) <= 3
            and not re.search(r"\d", curr_seg)
            and not _PIN_CUES.search(curr_seg)
            and not _NON_CARD_CODE.search(curr_seg)
        ):
            cur_end = line_s - 1
            checked = 0
            while cur_end > 0 and checked < 2:
                prev_s_off = norm.rfind("\n", 0, cur_end) + 1
                prev_line = norm[prev_s_off:cur_end].strip()
                cur_end = prev_s_off - 1
                if not prev_line:
                    continue
                checked += 1
                if len(prev_line) <= 180 and not _has_span_between(prev_s_off, a, occupied, TARGET_TYPE):
                    if _has_strong_cvv_cue(prev_line, has_strict_card=has_strict, allow_pin_earlier=True):
                        if (
                            prev_line.endswith("?")
                            or prev_line.endswith(":")
                            or _EXPLICIT_CVV_EXT.search(prev_line)
                            or _BACK_EXT.search(prev_line)
                        ):
                            return True
    return False


def _extract_delim_tables(norm: str, occupied: list, has_card_spans: bool) -> list[tuple[int, int, str]]:
    """Извлекает CVV из таблиц с разделителями ';', '\\t' или ',' и явной шапкой столбца CVV/CVC."""
    out: list[tuple[int, int, str]] = []
    lines = norm.splitlines(keepends=True)
    offsets: list[int] = []
    pos = 0
    for ln in lines:
        offsets.append(pos)
        pos += len(ln)

    for delim in (";", "\t", ","):
        if delim not in norm:
            continue
        i = 0
        n = len(lines)
        while i < n:
            ln = lines[i].rstrip("\r\n")
            if ln.count(delim) < 1:
                i += 1
                continue
            parts = [p.strip(' "\'`') for p in ln.split(delim)]
            if len(parts) < 2:
                i += 1
                continue
            cvv_cols = [idx for idx, h in enumerate(parts) if _TABLE_CVV_HDR.fullmatch(h)]
            if not cvv_cols:
                i += 1
                continue
            all_hdr = " ".join(parts)
            has_card_hdr = bool(_TABLE_CARD_HDR.search(all_hdr)) or has_card_spans
            ncols = len(parts)
            j = i + 1
            while j < n:
                rln = lines[j].rstrip("\r\n")
                if not rln.strip():
                    break
                rparts = rln.split(delim)
                if len(rparts) != ncols:
                    break
                col_pos = offsets[j]
                col_bounds: list[tuple[int, int, str]] = []
                for rp in rparts:
                    col_bounds.append((col_pos, col_pos + len(rp), rp))
                    col_pos += len(rp) + 1
                for col in cvv_cols:
                    hdr_low = parts[col].lower()
                    if not re.search(r"cvv|cvc|оборот|карт", hdr_low) and not has_card_hdr:
                        continue
                    cs, ce, raw_val = col_bounds[col]
                    m_val = re.fullmatch(r'([\s"\'`*$]*)(?P<core>\d{3,4}|\d(?: \d){2,3})([\s"\'`*$]*)', raw_val)
                    if not m_val:
                        continue
                    vc_s = cs + m_val.start("core")
                    vc_e = cs + m_val.end("core")
                    if not _overlaps(vc_s, vc_e, occupied) and not _overlaps(vc_s, vc_e, out):
                        out.append((vc_s, vc_e, TARGET_TYPE))
                j += 1
            i = max(i + 1, j)
    return out


def apply(
    text: str,
    spans: list,
    *,
    max_bridge_words: int = 3,
    max_bridge_chars: int = 25,
    enable_postfix: bool = True,
    enable_labels: bool = True,
    enable_pan_kod: bool = True,
    enable_cross_sent: bool = True,
    enable_ml_exp: bool = True,
    enable_ml_spelled: bool = True,
    enable_delim_tables: bool = True,
) -> list:
    """Добавляет пропущенные поля КАРТА_CVV поверх существующих ответов без изменения других типов."""
    if not text:
        return list(spans)

    existing = list(spans)
    norm = text.translate(_NORMALIZE)
    has_card_spans = _has_card_span(existing)
    added: list[tuple[int, int, str]] = []

    # 1. Числовые кандидаты (3-4 цифры слитно или через пробел).
    for m in _NUM_CAND.finditer(norm):
        a, b = m.span()
        if _overlaps(a, b, existing) or _overlaps(a, b, added):
            continue

        matched = False
        if enable_labels:
            if (
                _match_prefix_labels(
                    norm, existing, existing + added, a, b,
                    is_spelled=False,
                    enable_pan_kod=enable_pan_kod,
                )
                and _is_valid_num_cand(norm, a, b, allow_4digit=True)
            ):
                added.append((a, b, TARGET_TYPE))
                matched = True

        if not matched and enable_postfix:
            if (
                _match_postfix(norm, existing, a, b, is_spelled=False)
                and _is_valid_num_cand(norm, a, b, allow_4digit=False)
            ):
                added.append((a, b, TARGET_TYPE))
                matched = True

        if not matched and enable_cross_sent:
            if (
                _match_cross_sentence(
                    norm, existing, existing + added, a, b,
                    is_spelled=False,
                    max_bridge_words=max_bridge_words,
                    max_bridge_chars=max_bridge_chars,
                    enable_ml_exp=enable_ml_exp,
                    enable_ml_spelled=False,
                )
                and _is_valid_num_cand(norm, a, b, allow_4digit=False)
            ):
                added.append((a, b, TARGET_TYPE))
                matched = True

    # 2. Прописные русские числительные (3-4 цифры прописью).
    if enable_labels or enable_postfix or enable_cross_sent:
        occupied = existing + added
        word_matches = list(_RU_WORD_RE.finditer(norm))
        idx = 0
        nw = len(word_matches)
        while idx < nw:
            w0 = word_matches[idx].group(0).lower().replace("\u0451", "е")
            if w0 not in _RU_NUM_ALL:
                idx += 1
                continue
            j = idx + 1
            while j < nw:
                wj = word_matches[j].group(0).lower().replace("\u0451", "е")
                if wj not in _RU_NUM_ALL:
                    break
                sep = norm[word_matches[j - 1].end():word_matches[j].start()]
                if not re.fullmatch(r"[ \t]+|[ \t]*[-,][ \t]*", sep):
                    break
                j += 1
            run_words = [word_matches[k].group(0).lower().replace("\u0451", "е") for k in range(idx, j)]
            if 2 <= len(run_words) <= 4 and _parse_ru_cvv_words(run_words):
                a = word_matches[idx].start()
                b = word_matches[j - 1].end()
                if not re.match(r"^\s*цифр\w*", norm[b:b + 15], re.I):
                    if not _overlaps(a, b, occupied) and not _overlaps(a, b, added):
                        ok = False
                        if enable_labels:
                            ok = _match_prefix_labels(
                                norm, existing, existing + added, a, b,
                                is_spelled=True,
                                enable_pan_kod=False,
                            )
                        if not ok and enable_postfix:
                            ok = _match_postfix(norm, existing, a, b, is_spelled=True)
                        if not ok and enable_cross_sent:
                            ok = _match_cross_sentence(
                                norm, existing, existing + added, a, b,
                                is_spelled=True,
                                max_bridge_words=max_bridge_words,
                                max_bridge_chars=max_bridge_chars,
                                enable_ml_exp=False,
                                enable_ml_spelled=enable_ml_spelled,
                            )
                        if ok:
                            added.append((a, b, TARGET_TYPE))
            idx = j

    # 3. Таблицы с разделителями ';', '\t', ','.
    if enable_delim_tables and (";" in norm or "\t" in norm or "," in norm):
        added.extend(_extract_delim_tables(norm, existing + added, has_card_spans))

    if not added:
        return existing
    return existing + added

# --- Паспорт правила для реестра группы reserve ---
RULE_ID: str = 'card_cvv_fn'
GROUP: str = "reserve"
STAGE: str = "RESERVE"
STAGE_STEP: int = 3
ORDER_IDX: int = 58
ENV_FLAG: str = 'PII_RESERVE_CARD_CVV_FN'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '94e9e26fa3c15e2c6373e79cdceb8c3d7bc5c0f8eb5bca8077c146030dd568cd'
AFFECTED_TYPES: tuple[str, ...] = ('КАРТА_CVV',)
VENDORED_DEPS: tuple[tuple[str, str], ...] = ()
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'reserve:card_cvv_fn'


def apply_spans(text: str, spans: Sequence[Span | tuple[int, int, str]]) -> list[Span]:
    """Применяет правило к списку Span или 3-кортежей с сохранением confidence/source."""
    text_len = len(text)
    in_spans = list(spans)
    span_cls = next(
        (type(s) for s in in_spans if hasattr(s, "start") and hasattr(s, "confidence")),
        Span,
    )
    triplets: list[tuple[int, int, str]] = []
    by_key: dict[tuple[int, int, str], _deque[Span]] = _defaultdict(_deque)
    for sp in in_spans:
        if hasattr(sp, "start") and hasattr(sp, "end") and hasattr(sp, "type"):
            a_in, b_in, typ_in = int(sp.start), int(sp.end), str(sp.type)
            is_span_obj = hasattr(sp, "confidence")
        else:
            a_in, b_in, typ_in = int(sp[0]), int(sp[1]), str(sp[2])
            is_span_obj = False
        if not (0 <= a_in < b_in <= text_len):
            continue
        key = (a_in, b_in, typ_in)
        triplets.append(key)
        if is_span_obj:
            by_key[key].append(sp)  # type: ignore[arg-type]

    raw_out = apply(text, triplets)

    result: list[Span] = []
    for item in raw_out:
        if hasattr(item, "start") and hasattr(item, "end") and hasattr(item, "type"):
            a, b, typ = int(item.start), int(item.end), str(item.type)
        else:
            a, b, typ = int(item[0]), int(item[1]), str(item[2])
        if not (0 <= a < b <= text_len):
            continue
        key = (a, b, typ)
        bucket = by_key.get(key)
        if bucket:
            result.append(bucket.popleft())
        else:
            result.append(span_cls(a, b, typ, DEFAULT_CONFIDENCE, DEFAULT_SOURCE))
    return result

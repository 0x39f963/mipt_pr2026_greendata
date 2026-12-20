"""Правило добора пропущенных ответов для поля КАРТА_PIN.

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети. Ниже встроен код правила и обертка apply_spans,
через которую правило вызывается из реестра группы.
"""
from __future__ import annotations

from collections import defaultdict as _defaultdict, deque as _deque
from dataclasses import dataclass as _dataclass
from typing import Sequence

try:
    from pii.contracts import Span
except ImportError:  # pragma: no cover - запасной вариант для запуска вне репозитория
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
"""Правило последнего шага для типа КАРТА_PIN (добор остаточных пропусков поверх основного правила КАРТА_PIN).

Только стандартная библиотека Python, без моделей, сети и подгонки под отдельные документы.
Не дублирует и не ломает основное правило КАРТА_PIN (модуль r_card_pin группы g4).
Строгий инвариант: спаны остальных 50 типов не удаляются, не изменяются и не сдвигаются.
Интерфейс: apply(text: str, spans: list) -> list.
"""

import re

TARGET_TYPE = "КАРТА_PIN"

# Односимвольная нормализация пробелов и тире (индексы символов сохраняются 1-в-1).
_NORMALIZE = str.maketrans({
    **dict.fromkeys("\u00a0\u202f\u205f" + "".join(map(chr, range(0x2002, 0x200b))), " "),
    **dict.fromkeys("\u2011\u2013\u2212", "-"),
})

# Жесткие небанковские контексты: домофон, SIM, SMS/OTP, совещания, устройства и т. п.
_HARD_NON_BANK = re.compile(
    r"(?<!\w)(?:"
    r"смс|sms|otp|одноразов\w*|пуш|push|"
    r"домофон\w*|двер\w*|подъезд\w*|замк\w*|замок|сейф\w*|шлагбаум\w*|ворот\w*|"
    r"сим(?:к\w*|-?карт\w*)?|sim(?:-?card)?|esim|puk|пук|"
    r"смартфон\w*|телевизор\w*|планшет\w*|роутер\w*|wi-?fi|вай-?фай|маршрутизатор\w*|"
    r"переговорн\w*|(?:видео)?конференц\w*|совещани\w*|встреч\w*|комнат\w*|офис\w*|"
    r"door|intercom|meeting|room|conference|zoom|teams|webex|skype|router|voicemail|"
    r"garage|gate|locker|padlock|iphone|android|ipad|smartwatch"
    r")(?!\w)",
    re.I,
)

# Мягкие небанковские слова.
_SOFT_NON_BANK = re.compile(
    r"(?<!\w)(?:"
    r"телефон(?:а|е|у|ом|ный)?|phone|device|устройств\w*|"
    r"приложени\w*|app|разблокиров\w*|unlock|вход\w*|login|доступ\w*|access|"
    r"терминал\w*|почт[аыеу]|email|e-mail|passcode|аккаунт\w*"
    r")(?!\w)",
    re.I,
)

# Непосредственное указание небанковского владельца ПИН.
_DIRECT_NON_BANK_OWNER = re.compile(
    r"(?<!\w)(?:phone|device|sim|door|screen|unlock|meeting|room|zoom|teams|app|wifi|router|"
    r"телефон\w*|устройств\w*|сим\w*|домофон\w*|двер\w*|экран\w*|разблокировк\w*|приложени\w*|конференци\w*)"
    r"[\s_-]{1,3}(?:pin|пин)(?!\w)|"
    r"(?<!\w)(?:pin|пин)(?:[\s_-]?(?:код\w*|code))?[\s_-]{1,3}(?:от|для|к|of|for)?[\s_-]{0,3}"
    r"(?:телефон\w*|устройств\w*|сим\w*|домофон\w*|двер\w*|экран\w*|разблокировк\w*|приложени\w*|вход\w*|"
    r"phone|device|sim|door|screen|unlock|meeting|room|zoom|teams|app)(?!\w)",
    re.I,
)

# Банковский и карточный контекст (включая идентификаторы с '_' вроде credit_card, bank_card, atm_pin).
_BANK_CONTEXT = re.compile(
    r"(?<![A-Za-zА-Яа-яЁё0-9])(?:"
    r"карт(?:[аыуе]|ой|ам|ами|ах)?|карточк\w*|банк(?:а|е|ом|у|ов)?|банковск\w*|банкомат\w*|"
    r"наличн\w*|сняти\w*|оплат\w*|перевод\w*|счет(?:а|у|е|ом)?|сч[её]т(?:а|у|е|ом)?|"
    r"дебетов\w*|кредитн\w*|зарплатн\w*|платеж\w*|плат[её]ж\w*|"
    r"card|credit|debit|atm|bank(?:ing)?|checking|savings|payment|withdrawal|cash|"
    r"visa|mastercard|maestro|amex|unionpay|мир|pan|cvv2?|cvc2?|exp(?:iry|iration)?"
    r")(?![A-Za-zА-Яа-яЁё0-9])",
    re.I,
)

# Строгий карточный/банкоматный контекст (без общих слов "банк"/"счет"/"оплата" и без самого слова "pin").
_STRICT_CARD_ATM_CONTEXT = re.compile(
    r"(?<![A-Za-zА-Яа-яЁё0-9])(?:"
    r"карт(?:[аыуе]|ой|ам|ами|ах)?|карточк\w*|банкомат\w*|наличн\w*|сняти\w*|"
    r"дебетов\w*|кредитн\w*|зарплатн\w*|"
    r"card|credit|debit|atm|withdrawal|cash|"
    r"visa|mastercard|maestro|amex|unionpay|мир|pan|cvv2?|cvc2?"
    r")(?![A-Za-zА-Яа-яЁё0-9])",
    re.I,
)

# Строгий контекст именно банковской/платежной карты (отсекает "access card" / пропуск в офис).
_PAYMENT_CARD_CONTEXT = re.compile(
    r"(?<![A-Za-zА-Яа-яЁё0-9])(?:"
    r"банковск\w*\s+карт\w*|дебетов\w*|кредитн\w*|зарплатн\w*|банкомат\w*|"
    r"credit[\s_-]?card|debit[\s_-]?card|bank[\s_-]?card|atm|"
    r"visa|mastercard|maestro|amex|unionpay|мир|pan|cvv2?|cvc2?"
    r")(?![A-Za-zА-Яа-яЁё0-9])",
    re.I,
)

# Явные маркеры CVV, чтобы не перехватывать код безопасности / с оборота.
_CVV_CUES = re.compile(
    r"(?<!\w)(?:"
    r"cvv2?|cvc2?|csc|cvn|пвк|[цс]в[вс]2?|"
    r"оборот\w*|обратн\w*\s+сторон\w*|задн\w*\s+сторон\w*|тыльн\w*\s+сторон\w*|"
    r"безопасност\w*|проверочн\w*|защитн\w*|подтвержден\w*|"
    r"security\s+code|verification\s+code|back\s+of"
    r")(?!\w)",
    re.I,
)

# Признак хвоста номера карты ("card ending in 1234", "оканчивается на 1234") — никогда не ПИН.
_ENDING_IN = re.compile(
    r"(?<!\w)(?:"
    r"ending\s+in|ends?\s+(?:in|with)|last\s+(?:4|four|6|six)\s+digits?|"
    r"оканчива\w*\s+на|заканчива\w*\s+на|последни\w*\s+(?:4|четыре|четыр[её]х)\s+цифр\w*"
    r")\s*[:\-–—\"'«]?\s*\Z",
    re.I,
)

# Признаки денежной суммы / операции / не-ПИН чисел.
_AMOUNT_CUE = re.compile(
    r"(?<!\w)(?:"
    r"сумм\w*|баланс\w*|остат\w*|перевел\w*|перев[её]л\w*|оплатил\w*|заплатил\w*|"
    r"стоит|стоимост\w*|цен\w*|рубл\w*|руб\.?|копе\w*|доллар\w*|евро|тыс\.?|"
    r"снял\w*\s+(?:с\s+карт\w*\s+|в\s+банкомат\w*\s+)?(?:наличн\w*\s+)?(?=\d)|"
    r"выдал\s+(?:наличн\w*\s+)?(?=\d)|"
    r"списал\w*|пополнил\w*|зачислил\w*|лимит\w*|кредит\w*\s+на|долг\w*|зарплат(?:[аыуе]|ой)|преми\w*|штраф\w*|налог\w*"
    r")(?!\w)",
    re.I,
)

# Отрицания и маркеры отсутствия значения.
_NEG_BARRIER = re.compile(
    r"(?<!\w)(?:не\s+знаю|не\s+помню|неизвестн\w*|отсутству\w*|скрыт\w*|удален\w*|удалён\w*|"
    r"unknown|none|hidden|redacted|n/a|not\s+(?:set|provided|known))(?!\w)",
    re.I,
)

# Служебные/нечисловые суффиксы после числа.
_BAD_RIGHT = re.compile(
    r"^\s*(?:год\w*|г\.|лет|мес\w*|дн\w*|руб\w*|₽|\$|€|usd|eur|rub|%|шт\.?|"
    r"м\b|км\b|кг\b|г\b|мм\b|см\b|px|ms|kb|mb|gb|tb|hz|ghz|http|https|tcp|udp|port|цифр\w*|digits?)",
    re.I,
)
_BAD_LEFT_YEAR = re.compile(r"(?<!\w)(?:в|с|до|от|за|по|in|from|since|year|yr)\s+\Z", re.I)

# Признак технической строки/журнала.
_LOG_LINE = re.compile(
    r"(?:^\s*\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}|"
    r"\b(?:INFO|DEBUG|WARN|WARNING|ERROR|FATAL|TRACE)\b|"
    r"\bHTTP/\d\.\d\b|"
    r"\b(?:pid|tid|uid|gid|port|status|errno|exit_code)\s*[:=])"
)

# Явная подпись PIN / ПИН.
_EXPLICIT_PIN_LABEL = re.compile(
    r"(?<!\w)(?:"
    r"(?:(?:card|atm|bank|debit|credit|account|new|old|current|my|your|his|her|the|temporary|temp|default|personal)[\s_-]+)?"
    r"pin(?:[\s_-]?(?:code|number|num|no\.?)|code)?|"
    r"(?:(?:новый|старый|текущий|мой|ваш|свой|банковский|карточный|временный|личный)[\s_-]+)?"
    r"пин(?:[\s_-]?код\w*|код\w*|а|у|ом|е)?"
    r")(?!\w)",
    re.I,
)

# Полная расшифровка аббревиатуры PIN (разрешает 4-6 цифр).
_FULL_PIN_EXPANSION = re.compile(
    r"(?<!\w)(?:personal\s+identification\s+number|(?:личн\w*|персональн\w*)\s+идентификационн\w*\s+номер\w*)(?!\w)",
    re.I,
)

# Расширенная описательная русская подпись карточного/банкоматного ПИН.
_EXT_DESC_PIN = re.compile(
    r"(?<!\w)(?:"
    # (код|пароль|комбинация|цифры) + (от|для|к|в|у|на|по) + до 2 слов + карта/банкомат/снятие наличных
    r"(?:код\w*|парол\w*|комбинац\w*|цифр\w*)\s+(?:от|для|к|в|у|на|по)\s+"
    r"(?:(?:[А-Яа-яЁё]+\s+){0,2})?(?:карт\w*|карточк\w*|банкомат\w*|сняти\w*\s+(?:наличн\w*|денег))|"
    # (код|пароль|комбинация) + до 2 прилагательных + карта/банкомат
    r"(?:код\w*|парол\w*|комбинац\w*)\s+(?:[А-Яа-яЁё]+\s+){0,2}(?:карт\w*|банкомат\w*)|"
    # секретная/четырехзначная комбинация/код/цифры
    r"(?:секретн\w*|четыр[её]хзначн\w*|4-?значн\w*)\s+(?:код\w*|комбинац\w*|цифр\w*|числ\w*|парол\w*)|"
    # для снятия (наличных/денег) [в банкомате]
    r"(?:для|при)\s+(?:сняти\w*|обналич\w*|получени\w*)\s+(?:наличн\w*|денег)(?:\s+в\s+банкомат\w*)?|"
    # для снятия/наличных в банкомате (в т.ч. без повтора "снятия наличных")
    r"(?:для|при)\s+(?:сняти\w*|обналич\w*|наличн\w*)\s+в\s+банкомат\w*|"
    # ввести/набрать ... в банкомате / для снятия наличных
    r"(?:ввест\w*|ввод\w*|набр\w*|набира\w*)\s+[^.!?\n;|]{0,35}(?:в\s+(?:[А-Яа-яЁё]+\s+)?банкомат\w*|для\s+сняти\w*\s+(?:наличн\w*|денег))|"
    # в банкомате ... ввести/набрать/код/пароль/комбинация/цифры
    r"(?:в|для|от|у)\s+(?:[А-Яа-яЁё]+\s+)?банкомат\w*[^.!?\n;|]{0,40}(?:ввест\w*|ввод\w*|набр\w*|набира\w*|код\w*|парол\w*|комбинац\w*|цифр\w*)"
    r")(?!\w)",
    re.I,
)

# Сложноподчиненное описание в одном предложении: (код|пароль|комбинация|цифры) + (ввест|ввод|набр) + (банкомат|наличн).
_REL_CODE_WORD = re.compile(r"(?<!\w)(?:код\w*|парол\w*|комбинац\w*|цифр\w*)(?!\w)", re.I)
_REL_ENTER_WORD = re.compile(r"(?<!\w)(?:ввест\w*|введ\w*|ввод\w*|набр\w*|набер\w*|набира\w*)(?!\w)", re.I)
_REL_ATM_CASH_WORD = re.compile(r"(?<!\w)(?:банкомат\w*|наличн\w*|обналич\w*|сняти\w*\s+(?:наличн\w*|денег)|снять\s+(?:наличн\w*|деньг\w*))(?!\w)", re.I)

# Числовой кандидат: 4-6 цифр слитно или 4-6 одиночных цифр через пробел.
_NUM_CAND = re.compile(
    r"(?<!\w)(?<!\d[./-])(?:\d{4,6}|\d(?: \d){3,5}(?! \d))(?!\w)(?![./-]\d)"
)

# Расширенная постфиксная подпись справа от значения.
# Для запятой требуем явную связку (это/вот/та/тот/он/секретная/...), чтобы не цеплять "1234, ПИН-код 5678".
_EXT_POSTFIX_HEAD = re.compile(
    r"^\s*(?:"
    r"[-–—]|"
    r"[\(\[]|"
    r",\s*(?:это|вот|та|тот|те|он|она|мо[йяёе]\w*|ваш\w*|наш\w*|секретн\w*|код\w*|парол\w*|комбинац\w*)"
    r")",
    re.I,
)
_EXT_POSTFIX_TARGET = re.compile(
    r"(?<!\w)(?:"
    r"пин(?:[\s_-]?код\w*)?|pin(?:[\s_-]?code)?|"
    r"(?:код\w*|парол\w*|комбинац\w*|цифр\w*)\s+(?:от|для|к|в|у|на|по)?\s*(?:[А-Яа-яЁё]+\s+){0,2}"
    r"(?:карт\w*|карточк\w*|банкомат\w*|сняти\w*\s+(?:наличн\w*|денег))|"
    r"(?:код\w*|парол\w*|комбинац\w*)\s*,?\s*(?:которы\w*|чтобы)\s+[^.!?\n;|]{0,38}(?:наличн\w*|банкомат\w*|снять|снима\w*)|"
    r"(?:для|от|к)\s+(?:(?:этой|моей|вашей|своей|нашей|банковской|дебетовой|кредитной|зарплатной)\s+)?(?:банкомат\w*|банковск\w*\s+карт\w*)"
    r")(?!\w)",
    re.I,
)

# Постфикс вида "<4d> в поле/графе/строке/под названием «код карты» / «ПИН-код»".
_IN_FIELD_POSTFIX = re.compile(
    r"^\s*(?:в|под|как|для)\s+(?:[А-Яа-яЁё]+\s+){0,2}[\"'«(]\s*"
    r"(?:пин(?:[\s_-]?код\w*)?|pin(?:[\s_-]?code)?|код\w*\s+(?:от\s+|для\s+)?(?:карт\w*|банкомат\w*)|парол\w*\s+(?:от\s+)?карт\w*)"
    r"\s*[\"'»)]",
    re.I,
)

# Короткое вступление перед кандидатом в следующем предложении / реплике (до 5 слов + опционально : / — / кавычки).
_SHORT_INTRO = re.compile(
    r"^[\s\-–—•*\"'«(\[]*"
    r"(?:[А-Яа-яЁёA-Za-z]+(?:-[А-Яа-яЁёA-Za-z]+)?[,:\-–—]*\s+){0,4}"
    r"(?:[А-Яа-яЁёA-Za-z]+(?:-[А-Яа-яЁёA-Za-z]+)?[\s,:\-–—\"'«(\[]*)?\Z",
    re.I,
)

# Русские числительные для прописного 4-6-значного ПИН-кода.
_RU_SINGLE_DIG = {
    "ноль": 0, "нуль": 0,
    "один": 1, "одна": 1, "единица": 1,
    "два": 2, "две": 2,
    "три": 3, "четыре": 4, "пять": 5, "шесть": 6, "семь": 7, "восемь": 8, "девять": 9,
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
_RU_THOUSAND = {"тысяча", "тысячи", "тысяч"}
_RU_NUM_ALL = set(_RU_SINGLE_DIG) | set(_RU_TEENS) | set(_RU_TENS) | set(_RU_HUNDREDS) | _RU_THOUSAND
_RU_WORD_RE = re.compile(r"[А-Яа-яЁё]+")


def _parse_ru_pin_words(words: list[str]) -> bool:
    """Проверяет, что последовательность русских числительных задает 4-6-значный ПИН."""
    n = len(words)
    if n < 2 or n > 7:
        return False
    if 4 <= n <= 6 and all(w in _RU_SINGLE_DIG for w in words):
        return True
    if any(w in _RU_THOUSAND for w in words):
        total = 0
        cur = 0
        has_th = False
        for w in words:
            if w in _RU_THOUSAND:
                if has_th:
                    return False
                mult = cur if cur > 0 else 1
                if not 1 <= mult <= 999:
                    return False
                total += mult * 1000
                cur = 0
                has_th = True
            elif w in _RU_HUNDREDS:
                if cur >= 100:
                    return False
                cur += _RU_HUNDREDS[w]
            elif w in _RU_TENS:
                if cur % 100 >= 20:
                    return False
                cur += _RU_TENS[w]
            elif w in _RU_TEENS:
                if cur % 100 != 0:
                    return False
                cur += _RU_TEENS[w]
            elif w in _RU_SINGLE_DIG:
                if cur % 10 != 0:
                    return False
                cur += _RU_SINGLE_DIG[w]
            else:
                return False
        total += cur
        return 1000 <= total <= 999999
    digits_len = 0
    i = 0
    while i < n:
        w = words[i]
        if w in _RU_HUNDREDS:
            i += 1
            if i < n and words[i] in _RU_TENS:
                i += 1
                if i < n and words[i] in _RU_SINGLE_DIG and _RU_SINGLE_DIG[words[i]] > 0:
                    i += 1
            elif i < n and words[i] in _RU_TEENS:
                i += 1
            elif i < n and words[i] in _RU_SINGLE_DIG and _RU_SINGLE_DIG[words[i]] > 0:
                i += 1
            digits_len += 3
        elif w in _RU_TENS:
            i += 1
            if i < n and words[i] in _RU_SINGLE_DIG and _RU_SINGLE_DIG[words[i]] > 0:
                i += 1
            digits_len += 2
        elif w in _RU_TEENS:
            i += 1
            digits_len += 2
        elif w in _RU_SINGLE_DIG:
            i += 1
            digits_len += 1
        else:
            return False
    return 4 <= digits_len <= 6


def _unpack_span(s) -> tuple[int, int, str]:
    if hasattr(s, "start"):
        return int(s.start), int(s.end), str(s.type)
    return int(s[0]), int(s[1]), str(s[2])


def _make_new_span(a: int, b: int, sample):
    """Создает новый спан КАРТА_PIN в том же формате, что и входные спаны (3-tuple, 5-tuple или Span)."""
    if sample is None:
        return (a, b, TARGET_TYPE)
    if isinstance(sample, tuple):
        if len(sample) == 5:
            return (a, b, TARGET_TYPE, 0.95, "tc2_pin_fn")
        return (a, b, TARGET_TYPE)
    if isinstance(sample, list):
        if len(sample) == 5:
            return [a, b, TARGET_TYPE, 0.95, "tc2_pin_fn"]
        return [a, b, TARGET_TYPE]
    if hasattr(sample, "start"):
        cls = type(sample)
        for kwargs in (
            {"start": a, "end": b, "type": TARGET_TYPE, "score": 0.95, "source": "tc2_pin_fn"},
            {"start": a, "end": b, "type": TARGET_TYPE},
        ):
            try:
                return cls(**kwargs)
            except TypeError:
                pass
        try:
            return cls(a, b, TARGET_TYPE)
        except TypeError:
            return (a, b, TARGET_TYPE)
    return (a, b, TARGET_TYPE)


def _overlaps(a: int, b: int, bounds: list[tuple[int, int, str]]) -> bool:
    for s0, s1, _ in bounds:
        if a < s1 and s0 < b:
            return True
    return False


def _has_span_between(lo: int, hi: int, bounds: list[tuple[int, int, str]], kind: str) -> bool:
    for s0, s1, st in bounds:
        if st == kind and s0 >= lo and s1 <= hi:
            return True
    return False


def _has_card_span(bounds: list[tuple[int, int, str]]) -> bool:
    return any(st in ("КАРТА_PAN", "КАРТА_CVV", "КАРТА_СРОК") for _, _, st in bounds)


def _clause_left(text: str, pos: int, max_len: int = 140) -> str:
    lo = max(0, pos - max_len)
    chunk = text[lo:pos]
    parts = re.split(r"[\n;|!?]|\.\s+", chunk)
    return parts[-1]


def _clause_right(text: str, pos: int, max_len: int = 100) -> str:
    chunk = text[pos:min(len(text), pos + max_len)]
    parts = re.split(r"[\n;|!?]|\.\s+", chunk)
    return parts[0]


def _line_of(text: str, a: int, b: int) -> str:
    ls = text.rfind("\n", 0, a) + 1
    le = text.find("\n", b)
    return text[ls:(len(text) if le < 0 else le)]


def _is_valid_num_cand(norm: str, a: int, b: int, *, allow_year: bool) -> bool:
    val = norm[a:b]
    digits = val.replace(" ", "")
    if not (4 <= len(digits) <= 6):
        return False
    if a >= 2 and norm[a - 1] == " " and norm[a - 2].isdigit():
        return False
    if b + 1 < len(norm) and norm[b] == " " and norm[b + 1].isdigit():
        return False
    if a > 0 and norm[a - 1] in "./-":
        if a >= 2 and norm[a - 2].isdigit():
            return False
        # Префикс вида "AB-123456" / "ID-123456" — идентификатор, не ПИН.
        if norm[a - 1] == "-" and a >= 2 and norm[a - 2].isalpha():
            return False
    if b < len(norm) and norm[b] in "./-":
        if b + 1 < len(norm) and norm[b + 1].isdigit():
            return False
    if _BAD_RIGHT.match(norm[b:b + 24]):
        return False
    if len(digits) == 4 and 1900 <= int(digits) <= 2099:
        if _BAD_LEFT_YEAR.search(norm[max(0, a - 15):a]):
            return False
        if not allow_year:
            return False
    if a > 0 and norm[a - 1] == "$":
        if not (b < len(norm) and norm[b] == "$"):
            return False
    if _ENDING_IN.search(norm[max(0, a - 45):a]):
        return False
    return True


def _gap_ok(between: str, max_gap: int) -> bool:
    if len(between) > max_gap:
        return False
    if re.search(r"[\n;|!?]", between):
        return False
    if re.search(r"(?<!\bno)(?<!\bnum)\.\s+[A-ZА-ЯЁ]", between, re.I):
        return False
    if _NEG_BARRIER.search(between):
        return False
    cleaned = re.sub(r"(?<!\w)[46][\s-]*(?:digit\w*|цифр\w*|значн\w*)", "", between, flags=re.I)
    if re.search(r"\d{2,}", cleaned):
        return False
    return True


def _has_bank_ctx(norm: str, a: int, b: int, bounds: list[tuple[int, int, str]], rad_l: int = 300, rad_r: int = 160) -> bool:
    if _has_card_span(bounds):
        return True
    win = norm[max(0, a - rad_l):min(len(norm), b + rad_r)]
    return bool(_BANK_CONTEXT.search(win))


def _prev_sentences(norm: str, pos: int) -> tuple[str, int, str, int, str]:
    """Возвращает (prev1, prev1_start, prev2, prev2_start, cur_prefix)."""
    win_start = max(0, pos - 360)
    left = norm[win_start:pos]
    splits = list(re.finditer(r"(?:\n+|[.!?]+(?:\s+|$))", left))
    if not splits:
        return "", -1, "", -1, left
    last = splits[-1]
    cur_pref = left[last.end():]
    p1_end = last.start()
    p1_start = splits[-2].end() if len(splits) >= 2 else 0
    prev1 = left[p1_start:p1_end].strip()
    prev2 = ""
    p2_start_abs = -1
    if len(splits) >= 2:
        p2_end = splits[-2].start()
        p2_start = splits[-3].end() if len(splits) >= 3 else 0
        prev2 = left[p2_start:p2_end].strip()
        p2_start_abs = win_start + p2_start
    return prev1, win_start + p1_start, prev2, p2_start_abs, cur_pref


def _sentence_has_pin_prompt(sent: str) -> tuple[bool, bool]:
    """Возвращает (is_explicit, is_descriptive) для предложения-подводки перед ПИН."""
    is_exp = bool(_EXPLICIT_PIN_LABEL.search(sent))
    is_desc = bool(_EXT_DESC_PIN.search(sent))
    if not is_desc:
        # Сложноподчиненное описание: (код|пароль|комбинация|цифры) + (ввест|набр) + (банкомат|наличн)
        if _REL_CODE_WORD.search(sent) and _REL_ENTER_WORD.search(sent) and _REL_ATM_CASH_WORD.search(sent):
            is_desc = True
    return is_exp, is_desc


def _postfix_match(
    norm: str,
    a: int,
    b: int,
    clause_l: str,
    clause_r: str,
    bounds: list[tuple[int, int, str]],
) -> bool:
    """Проверяет расширенную постфиксную подпись справа от кандидата (в той же клаузе)."""
    if _HARD_NON_BANK.search(clause_l) or _DIRECT_NON_BANK_OWNER.search(clause_l + " " + clause_r[:80]):
        return False
    if _AMOUNT_CUE.search(clause_l + " " + clause_r[:45]):
        return False
    if _IN_FIELD_POSTFIX.match(clause_r):
        return not _CVV_CUES.search(clause_r[:50])
    if not _EXT_POSTFIX_HEAD.match(clause_r):
        return False
    mt = _EXT_POSTFIX_TARGET.search(clause_r[:85])
    if not mt:
        return False
    pre_t = clause_r[:mt.start()]
    after_t = clause_r[mt.end():mt.end() + 28]
    # Защита от "1234, ПИН-код 5678" или "1234 — ПИН: 5678": за постфиксной меткой не должно идти другое значение ПИН.
    if re.search(r"\d{2,}", pre_t):
        return False
    if re.match(r"^\s*[:=\-–—]?\s*[\"'«]?\d{4,6}\b", after_t):
        return False
    mt_end_abs = b + mt.end()
    if _has_span_between(mt_end_abs, min(len(norm), mt_end_abs + 25), bounds, TARGET_TYPE):
        return False
    if _CVV_CUES.search(clause_r[:mt.end() + 15]):
        return False
    if _HARD_NON_BANK.search(clause_r[:mt.end() + 25]):
        return False
    if _has_bank_ctx(norm, a, b, bounds, 240, 140) or re.search(r"банкомат|карт|наличн", mt.group(0), re.I):
        return True
    return False


def _cross_sentence_match(
    norm: str,
    a: int,
    b: int,
    clause_r: str,
    bounds: list[tuple[int, int, str]],
    *,
    max_prev_len: int,
    max_intro_len: int,
) -> bool:
    """Проверяет подводку ПИН в предыдущем предложении/реплике перед коротким ответом."""
    prev1, p1_start, prev2, p2_start, cur_pref = _prev_sentences(norm, a)
    if not prev1 or len(cur_pref) > max_intro_len:
        return False
    if not _SHORT_INTRO.fullmatch(cur_pref):
        return False
    if re.search(r"\d{2,}", cur_pref):
        return False
    if _CVV_CUES.search(cur_pref):
        return False

    # Выбираем предложение-подводку: prev1 или (если prev1 — короткое междометие вроде "Да, конечно!") prev2.
    cand_sent = prev1
    cand_start = p1_start
    is_exp, is_desc = _sentence_has_pin_prompt(prev1)
    if not (is_exp or is_desc):
        if (
            prev2
            and len(prev1) <= 25
            and len(re.findall(r"[А-Яа-яЁёA-Za-z]+", prev1)) <= 3
            and not re.search(r"\d", prev1)
            and not _CVV_CUES.search(prev1)
            and not _HARD_NON_BANK.search(prev1)
        ):
            is_exp2, is_desc2 = _sentence_has_pin_prompt(prev2)
            if is_exp2 or is_desc2:
                cand_sent = prev2
                cand_start = p2_start
                is_exp, is_desc = is_exp2, is_desc2

    if not (is_exp or is_desc) or len(cand_sent) > max_prev_len:
        return False
    if _has_span_between(cand_start, a, bounds, TARGET_TYPE):
        return False
    if _AMOUNT_CUE.search(cand_sent + " " + cur_pref + " " + clause_r[:30]):
        return False
    if _CVV_CUES.search(cand_sent) and not (is_exp or re.search(r"банкомат|наличн|сняти", cand_sent, re.I)):
        return False
    if _DIRECT_NON_BANK_OWNER.search(cand_sent + " " + cur_pref):
        return False
    if _HARD_NON_BANK.search(cand_sent + " " + cur_pref):
        if not re.search(r"карт\w*|банкомат\w*|наличн\w*|card|atm", cand_sent, re.I):
            return False
    if not (_has_bank_ctx(norm, a, b, bounds, 300, 140) or re.search(r"банкомат|карт|наличн|card|atm", cand_sent, re.I)):
        return False
    if _SOFT_NON_BANK.search(cur_pref) and not _has_bank_ctx(norm, a, b, bounds, 250, 120):
        return False
    return True


def apply(
    text: str,
    spans: list,
    *,
    enable_explicit_ext: bool = True,
    enable_desc_ext: bool = True,
    enable_postfix_ext: bool = True,
    enable_cross_sent: bool = True,
    enable_spelled_dialog: bool = True,
    enable_fp_ending: bool = True,
    max_prev_len: int = 180,
    max_intro_len: int = 45,
) -> list:
    """Добирает остаточные пропуски КАРТА_PIN и снимает явные хвосты номера карты ('ending in 1234').

    Спаны всех остальных 50 типов не удаляются, не изменяются и не переставляются.
    """
    if not text:
        return list(spans)

    raw_spans = list(spans)
    sample = raw_spans[0] if raw_spans else None
    norm = text.translate(_NORMALIZE)

    # Шаг 0: снятие явного FP вида "card ending in 1234" / "оканчивается на 1234" (только КАРТА_PIN).
    kept_spans = []
    kept_bounds: list[tuple[int, int, str]] = []
    for s in raw_spans:
        a, b, st = _unpack_span(s)
        if enable_fp_ending and st == TARGET_TYPE and 0 <= a < b <= len(norm):
            if _ENDING_IN.search(norm[max(0, a - 45):a]):
                continue
        kept_spans.append(s)
        kept_bounds.append((a, b, st))

    added_bounds: list[tuple[int, int, str]] = []

    def _occupied(a: int, b: int) -> bool:
        return _overlaps(a, b, kept_bounds) or _overlaps(a, b, added_bounds)

    # Шаг 1: числовые кандидаты (4-6 цифр или одиночные цифры через пробел).
    for m in _NUM_CAND.finditer(norm):
        a, b = m.span()
        if _occupied(a, b):
            continue
        digits = norm[a:b].replace(" ", "")
        clause_l = _clause_left(norm, a, 140)
        clause_r = _clause_right(norm, b, 100)
        line = _line_of(norm, a, b)
        all_bounds = kept_bounds + added_bounds
        matched = False

        # 1а. Расширения явной подписи PIN / ПИН (разрыв с КАРТА_PAN, underscore KV, дальний non-bank справа, 6d PIN expansion)
        if enable_explicit_ext and _is_valid_num_cand(norm, a, b, allow_year=True):
            exp_ms = list(_EXPLICIT_PIN_LABEL.finditer(clause_l))
            if exp_ms:
                lm = exp_ms[-1]
                lbl_abs = a - len(clause_l) + lm.start()
                lbl_end_abs = a - len(clause_l) + lm.end()
                between = clause_l[lm.end():]
                if not _has_span_between(lbl_end_abs, a, all_bounds, TARGET_TYPE) and not _CVV_CUES.search(norm[lbl_abs:a]):
                    # (i) Между PIN и значением стоит уже найденный спан КАРТА_PAN ("PIN for card <PAN> is 1234")
                    pan_in_gap = [
                        (s0, s1) for s0, s1, st in kept_bounds
                        if st == "КАРТА_PAN" and s0 >= lbl_end_abs and s1 <= a
                    ]
                    if pan_in_gap and len(between) <= 65:
                        masked = list(between)
                        for ps0, ps1 in pan_in_gap:
                            for k in range(max(0, ps0 - lbl_end_abs), min(len(masked), ps1 - lbl_end_abs)):
                                masked[k] = " "
                        if (
                            _gap_ok("".join(masked), 65)
                            and not _DIRECT_NON_BANK_OWNER.search(clause_l + " " + clause_r[:60])
                            and not _HARD_NON_BANK.search(clause_l)
                            and not (_LOG_LINE.search(line) and not _BANK_CONTEXT.search(line))
                        ):
                            matched = True

                    # (ii) KV / код с '=' или '==' рядом с идентификатором платежной карты (credit_card, debit_card, bank_card)
                    if not matched and re.search(r"=", between) and _gap_ok(between, 25):
                        local = clause_l + " " + clause_r[:60]
                        if (
                            not _HARD_NON_BANK.search(local)
                            and not _DIRECT_NON_BANK_OWNER.search(local)
                            and not (_LOG_LINE.search(line) and not _BANK_CONTEXT.search(line))
                            and _PAYMENT_CARD_CONTEXT.search(norm[max(0, a - 260):min(len(norm), b + 140)])
                        ):
                            matched = True

                    # (iii) Вплотную после явного PIN при контексте платежной карты слева (даже если non-bank слово стоит дальше справа)
                    if not matched and _gap_ok(between, 20):
                        if (
                            not _HARD_NON_BANK.search(clause_l)
                            and not _DIRECT_NON_BANK_OWNER.search(clause_l + " " + clause_r[:60])
                            and not (_LOG_LINE.search(line) and not _BANK_CONTEXT.search(line))
                            and (
                                _PAYMENT_CARD_CONTEXT.search(clause_l)
                                or any(st in ("КАРТА_PAN", "КАРТА_CVV", "КАРТА_СРОК") and s1 >= a - 120 and s0 <= a for s0, s1, st in kept_bounds)
                            )
                        ):
                            matched = True

            # (iv) Полная расшифровка Personal Identification Number / личный идентификационный номер (5-6 цифр, строгий карточный контекст)
            if not matched and len(digits) in (5, 6):
                full_ms = list(_FULL_PIN_EXPANSION.finditer(clause_l))
                if full_ms:
                    lm = full_ms[-1]
                    lbl_abs = a - len(clause_l) + lm.start()
                    lbl_end_abs = a - len(clause_l) + lm.end()
                    between = clause_l[lm.end():]
                    local = clause_l + " " + clause_r[:60]
                    wide = norm[max(0, a - 280):min(len(norm), b + 160)]
                    if (
                        not _has_span_between(lbl_end_abs, a, all_bounds, TARGET_TYPE)
                        and _gap_ok(between, 40)
                        and not _CVV_CUES.search(norm[lbl_abs:a])
                        and not _HARD_NON_BANK.search(local)
                        and not _DIRECT_NON_BANK_OWNER.search(local)
                        and not _LOG_LINE.search(line)
                        and (_has_card_span(kept_bounds) or bool(_STRICT_CARD_ATM_CONTEXT.search(wide)))
                    ):
                        matched = True

        # 1б. Расширенные описательные русские подписи в той же клаузе (строго 4 цифры)
        if not matched and enable_desc_ext and len(digits) == 4 and not _LOG_LINE.search(line):
            if _is_valid_num_cand(norm, a, b, allow_year=False) and not _AMOUNT_CUE.search(clause_l + " " + clause_r[:30]):
                desc_ms = list(_EXT_DESC_PIN.finditer(clause_l))
                if desc_ms:
                    lm = desc_ms[-1]
                    lbl_abs = a - len(clause_l) + lm.start()
                    lbl_end_abs = a - len(clause_l) + lm.end()
                    between = clause_l[lm.end():]
                    lbl_txt = lm.group(0)
                    need_bank = bool(re.search(r"секретн|четыр|4-?значн", lbl_txt, re.I)) and not bool(
                        re.search(r"карт|банкомат|наличн", lbl_txt, re.I)
                    )
                    if (
                        not _has_span_between(lbl_end_abs, a, all_bounds, TARGET_TYPE)
                        and _gap_ok(between, 55)
                        and not _CVV_CUES.search(norm[max(0, lbl_abs - 25):a])
                        and not _DIRECT_NON_BANK_OWNER.search(clause_l + " " + clause_r[:60])
                        and not (_HARD_NON_BANK.search(clause_l) and not re.search(r"карт\w*|банкомат\w*|наличн\w*", lbl_txt, re.I))
                        and (not need_bank or _has_bank_ctx(norm, a, b, kept_bounds, 220, 100))
                    ):
                        matched = True

        # 1в. Расширенная постфиксная подпись справа (строго 4 цифры)
        if not matched and enable_postfix_ext and len(digits) == 4 and not _LOG_LINE.search(line):
            if _is_valid_num_cand(norm, a, b, allow_year=False):
                if _postfix_match(norm, a, b, clause_l, clause_r, all_bounds):
                    matched = True

        # 1г. Межпредложенческая / диалоговая подводка в предыдущем предложении (строго 4 цифры)
        if not matched and enable_cross_sent and len(digits) == 4 and not _LOG_LINE.search(line):
            if _is_valid_num_cand(norm, a, b, allow_year=False):
                if _cross_sentence_match(
                    norm, a, b, clause_r, all_bounds,
                    max_prev_len=max_prev_len,
                    max_intro_len=max_intro_len,
                ):
                    matched = True

        if matched:
            added_bounds.append((a, b, TARGET_TYPE))

    # Шаг 2: прописные русские числительные (4-6 цифр) — межпредложенческая подводка, постфикс, диалоговый отклик с ПИН.
    if enable_cross_sent or enable_postfix_ext or enable_spelled_dialog:
        word_matches = list(_RU_WORD_RE.finditer(norm))
        idx = 0
        nw = len(word_matches)
        while idx < nw:
            w0 = word_matches[idx].group(0).lower().replace("ё", "е")
            if w0 not in _RU_NUM_ALL:
                idx += 1
                continue
            j = idx + 1
            while j < nw:
                wj = word_matches[j].group(0).lower().replace("ё", "е")
                if wj not in _RU_NUM_ALL:
                    break
                sep = norm[word_matches[j - 1].end():word_matches[j].start()]
                if not re.fullmatch(r"[ \t]+|[ \t]*[-,][ \t]*", sep):
                    break
                j += 1
            run_words = [word_matches[k].group(0).lower().replace("ё", "е") for k in range(idx, j)]
            if 2 <= len(run_words) <= 7 and _parse_ru_pin_words(run_words):
                a = word_matches[idx].start()
                b = word_matches[j - 1].end()
                if not _occupied(a, b):
                    clause_l = _clause_left(norm, a, 120)
                    clause_r = _clause_right(norm, b, 100)
                    all_bounds = kept_bounds + added_bounds
                    ok = False

                    # 2а. Диалоговый отклик: слева "код/пароль/комбинация", справа (в т.ч. в следующей реплике) явный ПИН/PIN
                    if enable_spelled_dialog:
                        right90 = norm[b:min(len(norm), b + 90)]
                        if (
                            _REL_CODE_WORD.search(clause_l)
                            and _EXPLICIT_PIN_LABEL.search(right90)
                            and not _CVV_CUES.search(clause_l)
                            and not _HARD_NON_BANK.search(clause_l + " " + right90)
                            and not _DIRECT_NON_BANK_OWNER.search(clause_l + " " + right90)
                            and not _has_span_between(b, min(len(norm), b + 90), all_bounds, TARGET_TYPE)
                            and _has_bank_ctx(norm, a, b, kept_bounds, 350, 150)
                        ):
                            ok = True

                    # 2б. Межпредложенческая подводка для прописного ПИН
                    if not ok and enable_cross_sent:
                        if _cross_sentence_match(
                            norm, a, b, clause_r, all_bounds,
                            max_prev_len=max_prev_len,
                            max_intro_len=max_intro_len,
                        ):
                            ok = True

                    # 2в. Расширенная постфиксная подпись справа для прописного ПИН
                    if not ok and enable_postfix_ext:
                        if _postfix_match(norm, a, b, clause_l, clause_r, all_bounds):
                            ok = True

                    if ok:
                        added_bounds.append((a, b, TARGET_TYPE))
            idx = j

    if not added_bounds and len(kept_spans) == len(raw_spans):
        return raw_spans

    out = list(kept_spans)
    for a, b, _ in added_bounds:
        out.append(_make_new_span(a, b, sample))
    return out

# --- Параметры правила для реестра группы g6 ---
RULE_ID: str = 'card_pin_fn'
GROUP: str = "g6"
STAGE: str = 'B27'
STAGE_STEP: int = 1
ORDER_IDX: int = 52
ENV_FLAG: str = 'PII_B23_CARD_PIN_FN'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = 'e0819c75675ee715ef7f30f2c98a7181286965446e295626f6f9616bc62bfcf2'
AFFECTED_TYPES: tuple[str, ...] = ('КАРТА_PIN',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b27:card_pin_fn'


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

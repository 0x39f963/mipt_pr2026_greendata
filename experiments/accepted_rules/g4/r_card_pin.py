"""Правило для поля КАРТА_PIN (ПИН-код банковской карты).

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети. Ниже встроен код правила и обертка apply_spans,
через которую правило вызывается из реестра группы.
"""
from __future__ import annotations

from collections import defaultdict as _defaultdict, deque as _deque
from dataclasses import dataclass as _dataclass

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
"""Правило последнего шага для типа КАРТА_PIN (банковские и карточные ПИН-коды).

Только стандартная библиотека Python, без моделей, сети и подгонки под отдельные документы.
Интерфейс: apply(text: str, spans: list) -> list.
"""

import re

TARGET_TYPE = "КАРТА_PIN"

# Односимвольная нормализация пробелов и тире (индексы символов сохраняются 1-в-1).
_NORMALIZE = str.maketrans({
    **dict.fromkeys("\u00a0\u202f\u205f" + "".join(map(chr, range(0x2002, 0x200b))), " "),
    **dict.fromkeys("\u2011\u2013\u2212", "-"),
})

# Жесткие небанковские контексты: ПИН домофона, SIM, SMS/OTP, совещания и т. п.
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

# Мягкие небанковские слова: блокируют только при отсутствии банковского/карточного контекста.
_SOFT_NON_BANK = re.compile(
    r"(?<!\w)(?:"
    r"телефон(?:а|е|у|ом|ный)?|phone|device|устройств\w*|"
    r"приложени\w*|app|разблокиров\w*|unlock|вход\w*|login|доступ\w*|access|"
    r"терминал\w*|почт[аыеу]|email|e-mail|passcode|аккаунт\w*"
    r")(?!\w)",
    re.I,
)

# Непосредственное указание небанковского владельца ПИН прямо рядом со словом PIN/ПИН.
_DIRECT_NON_BANK_OWNER = re.compile(
    r"(?<!\w)(?:phone|device|sim|door|screen|unlock|meeting|room|zoom|teams|app|wifi|router|"
    r"телефон\w*|устройств\w*|сим\w*|домофон\w*|двер\w*|экран\w*|разблокировк\w*|приложени\w*|конференци\w*)"
    r"[\s_-]{1,3}(?:pin|пин)(?!\w)|"
    r"(?<!\w)(?:pin|пин)(?:[\s_-]?(?:код\w*|code))?[\s_-]{1,3}(?:от|для|к|of|for)?[\s_-]{0,3}"
    r"(?:телефон\w*|устройств\w*|сим\w*|домофон\w*|двер\w*|экран\w*|разблокировк\w*|приложени\w*|вход\w*|"
    r"phone|device|sim|door|screen|unlock|meeting|room|zoom|teams|app)(?!\w)",
    re.I,
)

# Банковский и карточный контекст.
_BANK_CONTEXT = re.compile(
    r"(?<!\w)(?:"
    r"карт(?:[аыуе]|ой|ам|ами|ах)?|карточк\w*|банк(?:а|е|ом|у|ов)?|банковск\w*|банкомат\w*|"
    r"наличн\w*|сняти\w*|оплат\w*|перевод\w*|счет(?:а|у|е|ом)?|сч[её]т(?:а|у|е|ом)?|"
    r"дебетов\w*|кредитн\w*|зарплатн\w*|платеж\w*|плат[её]ж\w*|"
    r"card|credit|debit|atm|bank(?:ing)?|checking|savings|payment|withdrawal|cash|"
    r"visa|mastercard|maestro|amex|unionpay|мир|pan|cvv2?|cvc2?|exp(?:iry|iration)?"
    r")(?!\w)",
    re.I,
)

# Явные маркеры CVV, чтобы правило PIN не перехватывало код безопасности / с оборота.
_CVV_CUES = re.compile(
    r"(?<!\w)(?:"
    r"cvv2?|cvc2?|csc|cvn|пвк|[цс]в[вс]2?|"
    r"оборот\w*|обратн\w*\s+сторон\w*|задн\w*\s+сторон\w*|тыльн\w*\s+сторон\w*|"
    r"безопасност\w*|проверочн\w*|защитн\w*|подтвержден\w*|"
    r"security\s+code|verification\s+code|back\s+of"
    r")(?!\w)",
    re.I,
)

# Отрицания и маркеры отсутствия/отмены значения.
_NEG_BARRIER = re.compile(
    r"(?<!\w)(?:не\s+знаю|не\s+помню|неизвестн\w*|отсутству\w*|скрыт\w*|удален\w*|удалён\w*|"
    r"unknown|none|hidden|redacted|n/a|not\s+(?:set|provided|known))(?!\w)",
    re.I,
)

# Служебные/нечисловые суффиксы после числа (год, валюта, единицы измерения).
_BAD_RIGHT = re.compile(
    r"^\s*(?:год\w*|г\.|лет|мес\w*|дн\w*|руб\w*|₽|\$|€|usd|eur|rub|%|шт\.?|"
    r"м\b|км\b|кг\b|г\b|мм\b|см\b|px|ms|kb|mb|gb|tb|hz|ghz|http|https|tcp|udp|port|цифр\w*|digits?)",
    re.I,
)
_BAD_LEFT_YEAR = re.compile(r"(?<!\w)(?:в|с|до|от|за|по|in|from|since|year|yr)\s+\Z", re.I)

# Признак технической строки/журнала (чтобы не ловить случайные ID в логах).
_LOG_LINE = re.compile(
    r"(?:^\s*\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}|"
    r"\b(?:INFO|DEBUG|WARN|WARNING|ERROR|FATAL|TRACE)\b|"
    r"\bHTTP/\d\.\d\b|"
    r"\b(?:pid|tid|uid|gid|port|status|errno|exit_code)\s*[:=])"
)

# Явные подписи PIN / ПИН.
_EXPLICIT_PIN_LABEL = re.compile(
    r"(?<!\w)(?:"
    r"(?:(?:card|atm|bank|debit|credit|account|new|old|current|my|your|his|her|the|temporary|temp|default|personal)[\s_-]+)?"
    r"pin(?:[\s_-]?(?:code|number|num|no\.?)|code)?|"
    r"(?:(?:новый|старый|текущий|мой|ваш|свой|банковский|карточный|временный|личный)[\s_-]+)?"
    r"пин(?:[\s_-]?код\w*|код\w*|а|у|ом|е)?"
    r")(?!\w)",
    re.I,
)

# Карточные/банкоматные описательные подписи ПИН-кода (без самого слова ПИН).
_DESC_PIN_LABEL = re.compile(
    r"(?<!\w)(?:"
    r"(?:код\w*|парол\w*|комбинац\w*)\s+(?:от|для|к)\s+"
    r"(?:(?:моей|вашей|своей|новой|старой|банковской|дебетовой|кредитной|зарплатной|этой)\s+){0,2}"
    r"(?:карт\w*|карточк\w*|банкомат\w*)|"
    r"(?:код\w*|парол\w*)\s+(?:банковск\w*\s+|дебетов\w*\s+|кредитн\w*\s+)?(?:карт\w*|банкомат\w*)|"
    r"(?:код\w*|парол\w*|комбинац\w*|цифр\w*)\s+(?:для\s+)?(?:сняти\w*\s+(?:наличн\w*|денег)|банкомат\w*)|"
    r"(?:секретн\w*\s+(?:код\w*|комбинац\w*|цифр\w*|числ\w*|парол\w*))|"
    r"(?:личн\w*|персональн\w*)\s+идентификационн\w*\s+номер\w*|"
    r"personal\s+identification\s+number|"
    r"(?:atm|card)\s+(?:passcode|code|password)"
    r")(?!\w)",
    re.I,
)

# Банкомат + код/пароль/комбинация в одной фразе ("для банкомата нужен код 4821").
_ATM_CODE_LABEL = re.compile(
    r"(?<!\w)банкомат\w*[^.!?\n;|]{0,35}(?:код\w*|парол\w*|комбинац\w*|цифр\w*)(?!\w)",
    re.I,
)

# Числовой кандидат: 4-6 цифр слитно или 4-6 одиночных цифр через пробел.
# Запрещаем склейку с цифрами через точку/слеш/дефис (даты, IP, версии), но разрешаем точку в конце предложения.
_NUM_CAND = re.compile(
    r"(?<!\w)(?<!\d[./-])(?:\d{4,6}|\d(?: \d){3,5}(?! \d))(?!\w)(?![./-]\d)"
)

# Постфиксная подпись сразу после значения ("1234 — это ПИН-код", "1234 (PIN)", "1234 — код для снятия наличных").
# Запрещаем запятую перед подписью и двоеточие/равно после подписи (чтобы не цеплять "1234, PIN: 5678").
_POSTFIX_PIN = re.compile(
    r"^\s*(?:"
    r"[\(\[]\s*|"
    r"[-–—]\s*(?:это\s+|вот\s+)?|"
    r"(?:это|вот|как|в\s+качестве|is(?:\s+the|\s+my|\s+your)?|was(?:\s+the|\s+my|\s+your)?|as(?:\s+the|\s+my|\s+your)?)\s+"
    r")"
    r"(?:(?:мой|ваш|новый|старый|секретный|личный|my|your|card|atm)\s+)?"
    r"(?:пин(?:[\s_-]?код\w*)?|pin(?:[\s_-]?code)?|"
    r"(?:код\w*|парол\w*|комбинац\w*)\s+(?:от|для|к)\s+(?:(?:банковской|моей|вашей)\s+)?(?:карт\w*|банкомат\w*|сняти\w*\s+наличн\w*)|"
    r"(?:код\w*|парол\w*)\s+(?:банковск\w*\s+)?(?:карт\w*|банкомат\w*))"
    r"(?!\w)(?!\s*[:=]\s*[\d\"'«])",
    re.I,
)

# Заголовок столбца таблицы для ПИН.
_TABLE_PIN_HDR = re.compile(
    r"^(?:(?:card|atm|bank|debit|credit|account)[\s_-]+)?pin(?:[\s_-]?(?:code|number|num|no\.?)|code)?$|"
    r"^(?:пин(?:[\s_-]?код)?(?:\s+(?:от\s+|для\s+)?карты)?|pin\s+карты|код\s+(?:от\s+)?карты|код\s+(?:для\s+)?банкомата)$",
    re.I,
)
_TABLE_CARD_HDR = re.compile(
    r"(?:карт|card|pan|cvv|cvc|срок|exp|банк|bank|счет|сч[её]т|account|visa|mastercard|holder|владел)",
    re.I,
)
_TABLE_NON_BANK_HDR = re.compile(
    r"(?:телефон|phone|sim|сим|домофон|door|device|устройств|room|комнат|meeting|zoom|sms|смс|otp)",
    re.I,
)

# Словарь русских числительных для прописного ПИН-кода (4-6 цифр).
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
    # 1) 4-6 отдельных цифр ("ноль два семь девять")
    if 4 <= n <= 6 and all(w in _RU_SINGLE_DIG for w in words):
        return True
    # 2) Составное числительное с "тысяча/тысячи/тысяч" (1000..999999)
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
    # 3) Группы цифр (двузначные/трехзначные/одиночные), суммарно 4..6 цифр ("сорок два семьдесят восемь")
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
    return any(s[2] in ("КАРТА_PAN", "КАРТА_CVV", "КАРТА_СРОК") for s in spans)


def _clause_left(text: str, pos: int, max_len: int = 120) -> str:
    lo = max(0, pos - max_len)
    chunk = text[lo:pos]
    parts = re.split(r"[\n;|!?]|\.\s+", chunk)
    return parts[-1]


def _clause_right(text: str, pos: int, max_len: int = 60) -> str:
    chunk = text[pos:min(len(text), pos + max_len)]
    parts = re.split(r"[\n;|!?]|\.\s+", chunk)
    return parts[0]


def _is_valid_num_cand(norm: str, a: int, b: int, explicit_strong: bool) -> bool:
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
    if b < len(norm) and norm[b] in "./-":
        if b + 1 < len(norm) and norm[b + 1].isdigit():
            return False
    right = norm[b:b + 24]
    if _BAD_RIGHT.match(right):
        return False
    if len(digits) == 4 and 1900 <= int(digits) <= 2099:
        if _BAD_LEFT_YEAR.search(norm[max(0, a - 15):a]):
            return False
        if not explicit_strong:
            return False
    if a > 0 and norm[a - 1] == "$":
        if not (b < len(norm) and norm[b] == "$"):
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


def _context_allows_pin(
    norm: str,
    a: int,
    b: int,
    label_start: int,
    *,
    has_card_spans: bool,
    require_bank_for_bare: bool,
    is_desc_card_label: bool,
) -> bool:
    line_s = norm.rfind("\n", 0, a) + 1
    line_e = norm.find("\n", b)
    if line_e < 0:
        line_e = len(norm)
    line = norm[line_s:line_e]
    if _LOG_LINE.search(line) and not is_desc_card_label:
        if not _BANK_CONTEXT.search(line):
            return False

    clause_l = _clause_left(norm, a, 120)
    clause_r = _clause_right(norm, b, 60)
    local = clause_l + " " + clause_r
    wide = norm[max(0, a - 280):min(len(norm), b + 160)]

    if _DIRECT_NON_BANK_OWNER.search(local):
        return False

    # Проверяем CVV-подписи как между подписью и кандидатом, так и прямо перед описательной подписью
    # (например, "код безопасности карты" / "код подтверждения карты").
    cvv_check_start = max(line_s, label_start - 30) if is_desc_card_label else label_start
    if _CVV_CUES.search(norm[cvv_check_start:a]):
        return False

    has_bank_local = is_desc_card_label or bool(_BANK_CONTEXT.search(local))
    has_bank_wide = has_bank_local or has_card_spans or bool(_BANK_CONTEXT.search(wide))

    if _HARD_NON_BANK.search(local):
        lbl_chunk = norm[label_start:a]
        if not re.search(r"(?<!\w)(?:карт\w*|card|банкомат\w*|atm)(?!\w)", lbl_chunk, re.I):
            return False

    if _SOFT_NON_BANK.search(local) and not has_bank_wide:
        return False

    if require_bank_for_bare and not has_bank_wide:
        return False

    return True


def _split_pipe_cells(line_str: str, base_off: int) -> list[tuple[int, int, str]]:
    """Делит строку таблицы по '|', поддерживая варианты как с внешними '|', так и без них."""
    stripped = line_str.rstrip("\r\n")
    s_trim = stripped.strip()
    if "|" not in s_trim:
        return []
    # Определяем, есть ли внешние '|'
    has_lead = s_trim.startswith("|")
    has_trail = s_trim.endswith("|")
    pipes = [m.start() for m in re.finditer(r"\|", stripped)]
    bounds: list[tuple[int, int]] = []
    if has_lead and has_trail and len(pipes) >= 2:
        for p1, p2 in zip(pipes, pipes[1:]):
            bounds.append((p1 + 1, p2))
    else:
        prev = pipes[0] + 1 if has_lead else 0
        pipe_iter = pipes[1:] if has_lead else pipes
        for p in pipe_iter:
            bounds.append((prev, p))
            prev = p + 1
        if not has_trail:
            bounds.append((prev, len(stripped)))

    cells: list[tuple[int, int, str]] = []
    for lo, hi in bounds:
        raw = stripped[lo:hi]
        ltrim = len(raw) - len(raw.lstrip())
        rtrim = len(raw.rstrip())
        cs = base_off + lo + ltrim
        ce = base_off + lo + rtrim
        cells.append((cs, ce, raw.strip()))
    return cells


def _clean_hdr(h: str) -> str:
    return re.sub(r"[\s*_`#\"'«»()]+", " ", h).strip()


def _extract_table_pins(norm: str, occupied: list, has_card_spans: bool) -> list[tuple[int, int, str]]:
    """Извлекает ПИН-коды из таблиц с разделителем '|' (столбец с шапкой PIN/ПИН или пара ячеек '| PIN | 1234 |')."""
    out: list[tuple[int, int, str]] = []
    lines = norm.splitlines(keepends=True)
    offsets: list[int] = []
    pos = 0
    for ln in lines:
        offsets.append(pos)
        pos += len(ln)

    i = 0
    n = len(lines)
    while i < n:
        if "|" not in lines[i]:
            i += 1
            continue
        block_start = i
        while i < n and "|" in lines[i]:
            i += 1
        block = lines[block_start:i]
        block_text = "".join(block)
        has_bank_block = has_card_spans or bool(_BANK_CONTEXT.search(block_text))

        # 1) Построчные пары ключ-значение ("| Card PIN | 4821 |" или "| PIN | 4821 |" в банковской таблице)
        for row_rel, row_str in enumerate(block):
            if re.fullmatch(r"[\s|:\-=+]+", row_str):
                continue
            row_cells = _split_pipe_cells(row_str, offsets[block_start + row_rel])
            for j in range(len(row_cells) - 1):
                key_clean = _clean_hdr(row_cells[j][2])
                if not _TABLE_PIN_HDR.fullmatch(key_clean):
                    continue
                if _TABLE_NON_BANK_HDR.search(key_clean):
                    continue
                if key_clean.lower() == "pin" and not has_bank_block:
                    continue
                cs, ce, val = row_cells[j + 1]
                if not val or cs >= ce:
                    continue
                m_val = re.fullmatch(r"([\"'`*]*)(?P<core>\d{4,6}|\d(?: \d){3,5})([\"'`*]*)", val)
                if not m_val:
                    continue
                vc_s = cs + m_val.start("core")
                vc_e = cs + m_val.end("core")
                if not _overlaps(vc_s, vc_e, occupied) and not _overlaps(vc_s, vc_e, out):
                    out.append((vc_s, vc_e, TARGET_TYPE))

        if len(block) < 2:
            continue

        # 2) Колоночная таблица с шапкой в первой строке блока
        hdr_cells = _split_pipe_cells(block[0], offsets[block_start])
        if len(hdr_cells) < 2:
            continue
        hdr_clean = [_clean_hdr(c[2]) for c in hdr_cells]
        pin_cols = [idx for idx, h in enumerate(hdr_clean) if _TABLE_PIN_HDR.fullmatch(h)]
        if not pin_cols:
            continue
        all_hdr = " ".join(hdr_clean)
        if _TABLE_NON_BANK_HDR.search(all_hdr) and not _TABLE_CARD_HDR.search(all_hdr):
            continue
        has_card_hdr = bool(_TABLE_CARD_HDR.search(all_hdr)) or has_card_spans

        for row_rel in range(1, len(block)):
            row_str = block[row_rel]
            if re.fullmatch(r"[\s|:\-=+]+", row_str):
                continue
            row_cells = _split_pipe_cells(row_str, offsets[block_start + row_rel])
            if len(row_cells) != len(hdr_cells):
                continue
            for col in pin_cols:
                cs, ce, val = row_cells[col]
                if not val or cs >= ce:
                    continue
                m_val = re.fullmatch(r"([\"'`*]*)(?P<core>\d{4,6}|\d(?: \d){3,5})([\"'`*]*)", val)
                if not m_val:
                    continue
                vc_s = cs + m_val.start("core")
                vc_e = cs + m_val.end("core")
                hdr_low = hdr_clean[col].lower()
                if hdr_low == "pin" and not has_card_hdr and not _BANK_CONTEXT.search(norm):
                    continue
                if not _overlaps(vc_s, vc_e, occupied) and not _overlaps(vc_s, vc_e, out):
                    out.append((vc_s, vc_e, TARGET_TYPE))
    return out


def _prev_context_has_pin_label(norm: str, a: int, b: int, *, require_bank_for_bare: bool, has_card_spans: bool) -> bool:
    """Проверяет короткий перенос подписи через перенос строки или границу короткого вопроса."""
    # 1) Начало строки / реплики после строки-вопроса с ПИН
    line_s = norm.rfind("\n", 0, a) + 1
    before_on_line = norm[line_s:a]
    if re.fullmatch(
        r"\s*(?:[-–—]\s*)?(?:(?:клиент|пользователь|ответ|абонент)\s*:\s*)?(?:да|вот|конечно|это)?[,:\s\"'«]*",
        before_on_line,
        re.I,
    ):
        prev_end = max(0, line_s - 1)
        prev_s = norm.rfind("\n", 0, prev_end) + 1
        prev_line = norm[prev_s:prev_end].strip()
        if prev_line and len(prev_line) <= 130 and not _CVV_CUES.search(prev_line):
            is_exp = bool(_EXPLICIT_PIN_LABEL.search(prev_line))
            is_desc = bool(_DESC_PIN_LABEL.search(prev_line) or _ATM_CODE_LABEL.search(prev_line))
            if is_exp or is_desc:
                return _context_allows_pin(
                    norm, a, b, prev_s,
                    has_card_spans=has_card_spans,
                    require_bank_for_bare=require_bank_for_bare and not is_desc,
                    is_desc_card_label=is_desc,
                )
    # 2) Однострочный вопрос-ответ ("Какой пин-код карты? 4821.")
    left_win = norm[max(0, a - 140):a]
    q_pos = left_win.rfind("?")
    if q_pos >= 0:
        after_q = left_win[q_pos + 1:]
        if re.fullmatch(
            r"\s*(?:[-–—]\s*)?(?:(?:клиент|пользователь|ответ)\s*:\s*)?(?:да|вот|конечно|это)?[,:\s\"'«]*",
            after_q,
            re.I,
        ):
            q_sent = re.split(r"[\n.!]", left_win[:q_pos])[-1]
            if len(q_sent) <= 120 and not _CVV_CUES.search(q_sent):
                is_exp = bool(_EXPLICIT_PIN_LABEL.search(q_sent))
                is_desc = bool(_DESC_PIN_LABEL.search(q_sent) or _ATM_CODE_LABEL.search(q_sent))
                if is_exp or is_desc:
                    lbl_abs = max(0, a - 140) + q_pos - len(q_sent)
                    return _context_allows_pin(
                        norm, a, b, lbl_abs,
                        has_card_spans=has_card_spans,
                        require_bank_for_bare=require_bank_for_bare and not is_desc,
                        is_desc_card_label=is_desc,
                    )
    return False


def _extract_spelled_pins(
    norm: str,
    occupied: list,
    has_card_spans: bool,
    max_gap: int,
    require_bank_for_bare: bool,
) -> list[tuple[int, int, str]]:
    """Извлекает ПИН-коды, записанные русскими числительными прописью после явной подписи."""
    out: list[tuple[int, int, str]] = []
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
            if not _overlaps(a, b, occupied) and not _overlaps(a, b, out):
                left = _clause_left(norm, a, 120)
                m_exp = list(_EXPLICIT_PIN_LABEL.finditer(left))
                m_desc = list(_DESC_PIN_LABEL.finditer(left))
                m_atm = list(_ATM_CODE_LABEL.finditer(left))
                chosen = None
                is_desc = False
                for lst, flag in ((m_exp, False), (m_desc, True), (m_atm, True)):
                    if lst:
                        cand_m = lst[-1]
                        if chosen is None or cand_m.end() > chosen.end():
                            chosen = cand_m
                            is_desc = flag
                ok = False
                if chosen is not None:
                    between = left[chosen.end():]
                    if _gap_ok(between, max_gap):
                        lbl_abs = a - len(left) + chosen.start()
                        if is_desc and re.search(r"секретн", chosen.group(0), re.I):
                            if not (has_card_spans or _BANK_CONTEXT.search(norm[max(0, a - 160):b + 80])):
                                idx = j
                                continue
                        if _context_allows_pin(
                            norm, a, b, lbl_abs,
                            has_card_spans=has_card_spans,
                            require_bank_for_bare=False,
                            is_desc_card_label=is_desc,
                        ):
                            ok = True
                elif _prev_context_has_pin_label(
                    norm, a, b,
                    require_bank_for_bare=require_bank_for_bare,
                    has_card_spans=has_card_spans,
                ):
                    ok = True
                elif _POSTFIX_PIN.match(norm[b:min(len(norm), b + 45)]):
                    if _context_allows_pin(
                        norm, a, b, b,
                        has_card_spans=has_card_spans,
                        require_bank_for_bare=False,
                        is_desc_card_label=False,
                    ):
                        ok = True
                if ok:
                    out.append((a, b, TARGET_TYPE))
        idx = j
    return out


def apply(
    text: str,
    spans: list,
    *,
    max_gap: int = 55,
    require_bank_for_bare: bool = True,
    enable_desc: bool = True,
    enable_spelled: bool = True,
    enable_tables: bool = True,
    enable_postfix: bool = True,
) -> list:
    """Добавляет пропущенные поля КАРТА_PIN, не изменяя и не удаляя существующие ответы."""
    if not text:
        return list(spans)

    existing = list(spans)
    norm = text.translate(_NORMALIZE)
    has_card_spans = _has_card_span(existing)
    added: list[tuple[int, int, str]] = []

    # 1. Числовые кандидаты (4-6 цифр или разреженные одиночные цифры)
    for m in _NUM_CAND.finditer(norm):
        a, b = m.span()
        if _overlaps(a, b, existing) or _overlaps(a, b, added):
            continue

        clause_l = _clause_left(norm, a, 120)
        matched = False

        # 1а. Явная подпись PIN / ПИН слева в том же предложении/клаузе
        exp_matches = list(_EXPLICIT_PIN_LABEL.finditer(clause_l))
        if exp_matches:
            lm = exp_matches[-1]
            lbl_end_abs = a - len(clause_l) + lm.end()
            between = clause_l[lm.end():]
            if (
                not _has_span_between(lbl_end_abs, a, existing + added, TARGET_TYPE)
                and _gap_ok(between, max_gap)
                and _is_valid_num_cand(norm, a, b, explicit_strong=True)
            ):
                lbl_abs = a - len(clause_l) + lm.start()
                if _context_allows_pin(
                    norm, a, b, lbl_abs,
                    has_card_spans=has_card_spans,
                    require_bank_for_bare=require_bank_for_bare,
                    is_desc_card_label=False,
                ):
                    added.append((a, b, TARGET_TYPE))
                    matched = True

        # 1б. Описательная карточная/банкоматная подпись слева
        if not matched and enable_desc:
            desc_matches = list(_DESC_PIN_LABEL.finditer(clause_l)) + list(_ATM_CODE_LABEL.finditer(clause_l))
            if desc_matches:
                desc_matches.sort(key=lambda x: x.end())
                lm = desc_matches[-1]
                lbl_end_abs = a - len(clause_l) + lm.end()
                between = clause_l[lm.end():]
                digits_only = norm[a:b].replace(" ", "")
                is_secret_only = bool(re.search(r"секретн", lm.group(0), re.I))
                is_card_in_wide = has_card_spans or bool(_BANK_CONTEXT.search(norm[max(0, a - 160):b + 80]))
                if (
                    len(digits_only) == 4
                    and not _has_span_between(lbl_end_abs, a, existing + added, TARGET_TYPE)
                    and _gap_ok(between, max_gap)
                    and _is_valid_num_cand(norm, a, b, explicit_strong=not is_secret_only)
                    and (not is_secret_only or is_card_in_wide)
                ):
                    lbl_abs = a - len(clause_l) + lm.start()
                    if _context_allows_pin(
                        norm, a, b, lbl_abs,
                        has_card_spans=has_card_spans,
                        require_bank_for_bare=False,
                        is_desc_card_label=True,
                    ):
                        added.append((a, b, TARGET_TYPE))
                        matched = True

        # 1в. Постфиксная подпись сразу справа ("1234 (ПИН-код)", "1234 — код для снятия наличных")
        if not matched and enable_postfix:
            right = norm[b:min(len(norm), b + 55)]
            if _POSTFIX_PIN.match(right) and _is_valid_num_cand(norm, a, b, explicit_strong=True):
                if _context_allows_pin(
                    norm, a, b, b,
                    has_card_spans=has_card_spans,
                    require_bank_for_bare=require_bank_for_bare,
                    is_desc_card_label=bool(re.search(r"карт|банкомат|сняти", right, re.I)),
                ):
                    added.append((a, b, TARGET_TYPE))
                    matched = True

        # 1г. Многострочная или однострочная пара "Вопрос/подпись с ПИН? 1234"
        if not matched and _is_valid_num_cand(norm, a, b, explicit_strong=True):
            if _prev_context_has_pin_label(
                norm, a, b,
                require_bank_for_bare=require_bank_for_bare,
                has_card_spans=has_card_spans,
            ):
                added.append((a, b, TARGET_TYPE))

    # 2. Таблицы с разделителем '|' и заголовком PIN/ПИН
    if enable_tables and "|" in norm:
        occupied = existing + added
        added.extend(_extract_table_pins(norm, occupied, has_card_spans))

    # 3. Прописные русские числительные после явной подписи ПИН / карточного ПИН
    if enable_spelled:
        occupied = existing + added
        added.extend(_extract_spelled_pins(
            norm, occupied, has_card_spans,
            max_gap=max_gap,
            require_bank_for_bare=require_bank_for_bare,
        ))

    if not added:
        return existing
    return existing + added

# --- Параметры правила для реестра группы g4 ---
RULE_ID: str = 'card_pin'
GROUP: str = "g4"
STAGE: str = 'B17'
STAGE_STEP: int = 2
ORDER_IDX: int = 32
ENV_FLAG: str = 'PII_B19_CARD_PIN'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '9fdbf5968cededcf91273eda3cd6d18f131441bf60f980404dd767eea0fd5741'
AFFECTED_TYPES: tuple[str, ...] = ('КАРТА_PIN',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b19:card_pin'


def apply_spans(text: str, spans: list[Span]) -> list[Span]:
    """Применяет правило к списку Span с сохранением confidence/source нетронутых спанов."""
    text_len = len(text)
    in_spans = list(spans)
    span_cls = (
        type(in_spans[0])
        if in_spans and hasattr(in_spans[0], "start") and hasattr(in_spans[0], "confidence")
        else Span
    )
    triplets: list[tuple[int, int, str]] = []
    by_key: dict[tuple[int, int, str], _deque[Span]] = _defaultdict(_deque)
    for sp in in_spans:
        key = (int(sp.start), int(sp.end), str(sp.type))
        triplets.append(key)
        by_key[key].append(sp)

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

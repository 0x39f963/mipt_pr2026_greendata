"""Правило для поля КАРТА_CVV (код безопасности с оборота банковской карты).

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
"""Правило последнего шага для типа КАРТА_CVV (код безопасности банковской карты CVV/CVC).

Только стандартная библиотека Python, без моделей, сети и подгонки под отдельные документы.
Интерфейс: apply(text: str, spans: list) -> list.
"""

import re

TARGET_TYPE = "КАРТА_CVV"

# Односимвольная нормализация пробелов и тире (индексы символов сохраняются 1-в-1).
_NORMALIZE = str.maketrans({
    **dict.fromkeys("\u00a0\u202f\u205f" + "".join(map(chr, range(0x2002, 0x200b))), " "),
    **dict.fromkeys("\u2011\u2013\u2212", "-"),
})

# Жесткий небанковский/СМС/технический контекст.
_SMS_OTP = re.compile(
    r"(?<!\w)(?:смс|sms|otp|одноразов\w*|пуш|push|приш[её]л\s+код|отправлен\s+код|"
    r"подтвержден\w*\s+(?:операци\w*|вход\w*|перевод\w*|платеж\w*|телефон\w*|почт\w*|регистрац\w*|заказ\w*))(?!\w)",
    re.I,
)
_NON_CARD_CODE = re.compile(
    r"(?<!\w)(?:"
    r"домофон\w*|двер\w*|подъезд\w*|замк\w*|замок|сейф\w*|сим\w*|sim|esim|"
    r"артикул\w*|sku|заказ\w*|order|договор\w*|накладн\w*|билет\w*|индекс\w*|zip|"
    r"паспорт\w*|подразделени\w*|регион\w*|кв\.?|квартир\w*|офис\w*|каб\.?|"
    r"room|meeting|conference|zoom|teams|port|http|https|status|errno|pid|uid|gid|"
    r"верси\w*|сборк\w*|релиз\w*|build|release"
    r")(?!\w)",
    re.I,
)

# Строгий контекст именно банковской карты (без слишком общих слов "банк"/"оплата").
_STRICT_CARD_CONTEXT = re.compile(
    r"(?<!\w)(?:"
    r"карт(?:[аыуе]|ой|ам|ами|ах)?|карточк\w*|"
    r"card|credit|debit|visa|mastercard|maestro|amex|unionpay|мир|pan|"
    r"срок\w*\s+(?:действи\w*|окончани\w*)|действует\s+до|годна\s+до|exp(?:iry|iration)?|valid\s+thru|"
    r"cvv2?|cvc2?"
    r")(?!\w)",
    re.I,
)
# Контекст банковской карты.
_CARD_CONTEXT = re.compile(
    r"(?<!\w)(?:"
    r"карт(?:[аыуе]|ой|ам|ами|ах)?|карточк\w*|банк(?:а|е|ом|у|ов)?|банковск\w*|"
    r"card|credit|debit|visa|mastercard|maestro|amex|unionpay|мир|pan|"
    r"срок\w*\s+(?:действи\w*|окончани\w*)|действует\s+до|годна\s+до|exp(?:iry|iration)?|valid\s+thru|"
    r"cvv2?|cvc2?|оплат\w*"
    r")(?!\w)",
    re.I,
)
# Явный PAN (16 цифр с разделителями) или срок карты рядом.
_PAN_LIKE = re.compile(r"(?<!\d)(?:\d{4}[\s\-]?){3}\d{4}(?!\d)|(?:\*{4}|x{4}|•{4})[\s\-]?\d{4}", re.I)
_EXP_LIKE = re.compile(r"(?<!\d)(?:0[1-9]|1[0-2])\s*[/.-]\s*(?:20)?\d{2}(?!\d)")

# Маркеры ПИН, чтобы правило CVV не перехватывало ПИН-код.
_PIN_CUES = re.compile(
    r"(?<!\w)(?:пин(?:[\s_-]?код\w*)?|pin(?:[\s_-]?code)?|банкомат\w*|atm|сняти\w*\s+наличн\w*)(?!\w)",
    re.I,
)

# Отрицания/отсутствие значения.
_NEG_BARRIER = re.compile(
    r"(?<!\w)(?:не\s+знаю|не\s+помню|неизвестн\w*|отсутству\w*|скрыт\w*|удален\w*|удалён\w*|"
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

# 1. Безусловные сокращения CVV/CVC.
_EXPLICIT_CVV_ABBR = re.compile(
    r"(?<!\w)(?:cvv2?|cvc2?|пвк|[цс]в[вс]2?)(?:[\s_-]?(?:код\w*|code|number|num|no\.?))?(?!\w)",
    re.I,
)
# Сокращения, требующие явного контекста карты (иначе конфликт с Content-ID / client_id).
_WEAK_CVV_ABBR = re.compile(
    r"(?<!\w)(?:csc|cvn|cvd|cid)(?:[\s_-]?(?:код\w*|code|number|no\.?))?(?!\w)",
    re.I,
)

# 2. Фразы про оборот / обратную сторону карты (RU + EN).
_BACK_OF_CARD = re.compile(
    r"(?<!\w)(?:"
    r"(?:с|на)\s+(?:оборот[аеу]?|оборотн\w*\s+сторон\w*|обратн\w*\s+сторон\w*|задн\w*\s+сторон\w*|тыльн\w*\s+сторон\w*)|"
    r"(?:обратн\w*|оборотн\w*|задн\w*|тыльн\w*)\s+сторон[аыеу](?:\s+(?:(?:этой|моей|вашей|банковской)\s+)?(?:карт\w*|карточк\w*))?|"
    r"сзади\s+(?:на\s+)?(?:карт\w*|карточк\w*)|"
    r"(?:on\s+the\s+|on\s+|from\s+the\s+)?(?:back|reverse)(?:\s+side)?\s+of\s+(?:the\s+|your\s+|my\s+)?card"
    r")(?!\w)",
    re.I,
)

# 3. Три цифры / трехзначный код (требует контекст карты или оборота).
_THREE_DIGITS_LABEL = re.compile(
    r"(?<!\w)(?:"
    r"(?:три|3|тр[её]х)\s+(?:последни\w*\s+)?цифр\w*|"
    r"(?:тр[её]хзначн\w*|3-?значн\w*)\s+(?:код\w*|числ\w*|номер\w*)|"
    r"(?:three|3)[- ]digit\s+(?:security\s+|verification\s+|card\s+)?(?:code|number|value)"
    r")(?!\w)",
    re.I,
)

# 4. Код безопасности / проверочный / защитный код (требует карточный контекст).
_SECURITY_CODE_LABEL = re.compile(
    r"(?<!\w)(?:"
    r"код\w*\s+безопасност\w*|"
    r"проверочн\w*\s+код\w*|"
    r"защитн\w*\s+код\w*|"
    r"код\w*\s+проверк\w*|"
    r"security\s*code|"
    r"(?:card\s+)?verif\w*\s*(?:code|value|number)"
    r")(?!\w)",
    re.I,
)

# 5. "код подтверждения" строго в карточном контексте (рядом с PAN/сроком карты и без SMS/OTP).
_CONFIRM_CODE_LABEL = re.compile(
    r"(?<!\w)код\w*\s+подтвержден\w*(?:\s+карт\w*)?(?!\w)",
    re.I,
)

# Постфиксная подпись сразу справа ("123 (CVV)", "123 — код с оборота").
# Запрещаем запятую перед подписью и двоеточие/равно после подписи (чтобы не цеплять "1234, CVV: 567").
_POSTFIX_CVV = re.compile(
    r"^\s*(?:"
    r"[\(\[]\s*|"
    r"[-–—]\s*(?:это\s+|вот\s+)?|"
    r"(?:это|вот|is(?:\s+the|\s+my|\s+your)?|was(?:\s+the|\s+my|\s+your)?)\s+"
    r")"
    r"(?:cvv2?|cvc2?|пвк|[цс]в[вс]2?|"
    r"(?:код\w*\s+)?(?:с|на)\s+(?:оборот\w*|обратн\w*\s+сторон\w*)|"
    r"код\w*\s+безопасност\w*(?:\s+карт\w*)?|"
    r"security\s*code)(?!\w)(?!\s*[:=]\s*[\d\"'«])",
    re.I,
)

# Заголовок столбца таблицы для CVV.
_TABLE_CVV_HDR = re.compile(
    r"^(?:(?:card|credit|debit)[\s_-]+)?(?:cvv2?|cvc2?|cvv/cvc|cvc/cvv|cvv2/cvc2|csc|cvn)"
    r"(?:[\s_-]?(?:code|number|num|no\.?|код))?$|"
    r"^(?:card[\s_-]?security[\s_-]?code|security[\s_-]?code|verification[\s_-]?code|"
    r"код\s+безопасности(?:\s+карты)?|код\s+с\s+оборота(?:\s+карты)?|код\s+на\s+обороте(?:\s+карты)?|"
    r"проверочный\s+код(?:\s+карты)?|три\s+цифры(?:\s+с\s+оборота)?|код\s+подтверждения(?:\s+карты)?)$",
    re.I,
)
_TABLE_CARD_HDR = re.compile(
    r"(?:карт|card|pan|pin|пин|срок|exp|valid|банк|bank|visa|mastercard|holder|владел)",
    re.I,
)

# Числовой кандидат: 3-4 цифры слитно или 3-4 одиночных цифры через пробел.
# Запрещаем склейку с цифрами через точку/слеш/дефис (даты, IP, версии), но разрешаем точку в конце предложения.
_NUM_CAND = re.compile(
    r"(?<!\w)(?<!\d[./-])(?:\d{3,4}|\d(?: \d){2,3}(?! \d))(?!\w)(?![./-]\d)"
)

# Русские числительные для прописного CVV (3-4 одиночные цифры или 100..999).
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
_RU_NUM_ALL = set(_RU_SINGLE_DIG) | set(_RU_TEENS) | set(_RU_TENS) | set(_RU_HUNDREDS)
_RU_WORD_RE = re.compile(r"[А-Яа-яЁё]+")


def _parse_ru_cvv_words(words: list[str]) -> bool:
    """Проверяет, что русские числительные задают 3-4-значный CVV."""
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
    lo = max(0, pos - max_len)
    chunk = text[lo:pos]
    parts = re.split(r"[\n;|!?]|\.\s+", chunk)
    return parts[-1]


def _clause_right(text: str, pos: int, max_len: int = 60) -> str:
    chunk = text[pos:min(len(text), pos + max_len)]
    parts = re.split(r"[\n;|!?]|\.\s+", chunk)
    return parts[0]


def _is_valid_num_cand(
    norm: str,
    a: int,
    b: int,
    *,
    allow_latex_dollar: bool = False,
    allow_4digit: bool = True,
    tight_label: bool = False,
) -> bool:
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
    if a > 0 and norm[a - 1] in "./-":
        if a >= 2 and norm[a - 2].isdigit():
            return False
    if b < len(norm) and norm[b] in "./-":
        if b + 1 < len(norm) and norm[b + 1].isdigit():
            return False
    if a > 0 and norm[a - 1] == "$":
        if not (allow_latex_dollar and b < len(norm) and norm[b] == "$"):
            return False
    if b < len(norm) and norm[b] == "$" and not (allow_latex_dollar and a > 0 and norm[a - 1] == "$"):
        return False
    if _BAD_RIGHT.match(norm[b:b + 24]):
        return False
    # 4-значные годы 1900..2099 отсекаем, если нет вплотную стоящей CVV-подписи.
    if len(digits) == 4 and 1900 <= int(digits) <= 2099:
        if not tight_label:
            return False
        if re.search(r"(?<!\w)(?:в|с|до|от|за|по|in|from|since|year|yr)\s+\Z", norm[max(0, a - 15):a], re.I):
            return False
    # Для 4-значного CVV запрещаем контекст "последние 4 цифры" / "last 4 digits" (это хвост PAN, не CVV).
    if len(digits) == 4:
        left40 = norm[max(0, a - 45):a]
        if re.search(r"(?:последн\w*|last|ending|оканчива\w*|заканчива\w*)", left40, re.I):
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
    cleaned = re.sub(r"(?<!\w)[34][\s-]*(?:digit\w*|цифр\w*|значн\w*)", "", between, flags=re.I)
    if re.search(r"\d{2,}", cleaned):
        return False
    return True


def _split_pipe_cells(line_str: str, base_off: int) -> list[tuple[int, int, str]]:
    """Делит строку таблицы по '|', поддерживая варианты как с внешними '|', так и без них."""
    stripped = line_str.rstrip("\r\n")
    s_trim = stripped.strip()
    if "|" not in s_trim:
        return []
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


def _extract_table_cvvs(norm: str, occupied: list, has_card_spans: bool) -> list[tuple[int, int, str]]:
    """Извлекает CVV из таблиц с разделителем '|' (столбец с шапкой CVV или пара ячеек '| CVV | 742 |')."""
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
        has_card_block = has_card_spans or bool(_CARD_CONTEXT.search(block_text)) or bool(_PAN_LIKE.search(block_text))

        # 1) Построчные пары ключ-значение ("| CVV | 742 |", "| Код с оборота | 742 |")
        for row_rel, row_str in enumerate(block):
            if re.fullmatch(r"[\s|:\-=+]+", row_str):
                continue
            row_cells = _split_pipe_cells(row_str, offsets[block_start + row_rel])
            for j in range(len(row_cells) - 1):
                key_clean = _clean_hdr(row_cells[j][2])
                if not (_TABLE_CVV_HDR.fullmatch(key_clean) or _EXPLICIT_CVV_ABBR.search(key_clean) or _BACK_OF_CARD.search(key_clean)):
                    continue
                if _PIN_CUES.search(key_clean) and not _EXPLICIT_CVV_ABBR.search(key_clean):
                    continue
                if not re.search(r"cvv|cvc|оборот|карт", key_clean, re.I) and not has_card_block:
                    continue
                cs, ce, val = row_cells[j + 1]
                if not val or cs >= ce:
                    continue
                m_val = re.fullmatch(r"([\"'`*$]*)(?P<core>\d{3,4}|\d(?: \d){2,3})([\"'`*$]*)", val)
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
        cvv_cols = [idx for idx, h in enumerate(hdr_clean) if _TABLE_CVV_HDR.fullmatch(h)]
        if not cvv_cols:
            continue
        all_hdr = " ".join(hdr_clean)
        has_card_hdr = bool(_TABLE_CARD_HDR.search(all_hdr)) or has_card_spans

        for row_rel in range(1, len(block)):
            row_str = block[row_rel]
            if re.fullmatch(r"[\s|:\-=+]+", row_str):
                continue
            row_cells = _split_pipe_cells(row_str, offsets[block_start + row_rel])
            if len(row_cells) != len(hdr_cells):
                continue
            for col in cvv_cols:
                cs, ce, val = row_cells[col]
                if not val or cs >= ce:
                    continue
                m_val = re.fullmatch(r"([\"'`*$]*)(?P<core>\d{3,4}|\d(?: \d){2,3})([\"'`*$]*)", val)
                if not m_val:
                    continue
                vc_s = cs + m_val.start("core")
                vc_e = cs + m_val.end("core")
                hdr_low = hdr_clean[col].lower()
                if not re.search(r"cvv|cvc|оборот|карт", hdr_low) and not has_card_hdr:
                    continue
                if not _overlaps(vc_s, vc_e, occupied) and not _overlaps(vc_s, vc_e, out):
                    out.append((vc_s, vc_e, TARGET_TYPE))
    return out


def _match_cvv_label(
    norm: str,
    existing: list,
    occupied: list,
    a: int,
    b: int,
    *,
    max_gap: int,
    enable_back: bool,
    enable_confirm: bool,
    enable_security: bool,
) -> tuple[bool, bool, bool]:
    """Проверяет наличие валидной CVV-подписи слева. Возвращает (ok, allow_latex_dollar, tight_label)."""
    line_s = norm.rfind("\n", 0, a) + 1
    line_e = norm.find("\n", b)
    if line_e < 0:
        line_e = len(norm)
    line = norm[line_s:line_e]

    clause_l = _clause_left(norm, a, 120)
    clause_r = _clause_right(norm, b, 60)
    local = clause_l + " " + clause_r
    wide = norm[max(0, a - 280):min(len(norm), b + 140)]

    has_card_local = bool(_CARD_CONTEXT.search(local)) or _has_pan_or_exp_near(norm, existing, a, b, 160)
    has_card_wide = has_card_local or _has_card_span(existing) or bool(_CARD_CONTEXT.search(wide))

    # 1) Явные сокращения CVV / CVC / ПВК / СВВ
    m_exp = list(_EXPLICIT_CVV_ABBR.finditer(clause_l))
    if m_exp:
        lm = m_exp[-1]
        lbl_end_abs = a - len(clause_l) + lm.end()
        between = clause_l[lm.end():]
        if (
            not _has_span_between(lbl_end_abs, a, occupied, TARGET_TYPE)
            and _gap_ok(between, max_gap)
            and not _PIN_CUES.search(between)
            and not _SMS_OTP.search(local)
        ):
            if not (_LOG_LINE.search(line) and not has_card_local):
                tight = len(between.strip(" :=-–—\"'«`$")) == 0
                return True, True, tight

    # 2) Слабые сокращения (CSC/CVN/CID) строго при карточном контексте и без лога
    m_weak = list(_WEAK_CVV_ABBR.finditer(clause_l))
    if m_weak and has_card_local and not _LOG_LINE.search(line) and not _SMS_OTP.search(local):
        lm = m_weak[-1]
        lbl_end_abs = a - len(clause_l) + lm.end()
        between = clause_l[lm.end():]
        near_lbl = norm[max(line_s, a - len(clause_l) + lm.start() - 25):min(line_e, b + 20)]
        if (
            not _has_span_between(lbl_end_abs, a, occupied, TARGET_TYPE)
            and _gap_ok(between, max_gap)
            and not _PIN_CUES.search(between)
            and not _NON_CARD_CODE.search(near_lbl)
        ):
            tight = len(between.strip(" :=-–—\"'«")) == 0
            return True, False, tight

    # 3) Оборот / обратная сторона карты
    if enable_back:
        m_back = list(_BACK_OF_CARD.finditer(clause_l))
        if m_back and not _SMS_OTP.search(local):
            lm = m_back[-1]
            lbl_end_abs = a - len(clause_l) + lm.end()
            between = clause_l[lm.end():]
            if (
                not _has_span_between(lbl_end_abs, a, occupied, TARGET_TYPE)
                and _gap_ok(between, max_gap)
                and not _PIN_CUES.search(between)
            ):
                # Отсекаем "на обороте документа/листа/паспорта/чека/страницы"
                doc_back = re.search(
                    r"(?<!\w)(?:паспорт\w*|страниц\w*|лист\w*|бланк\w*|договор\w*|документ\w*|чек\w*|квитанц\w*|билет\w*|справк\w*|удостоверен\w*)(?!\w)",
                    local,
                    re.I,
                )
                near_lbl = norm[max(line_s, a - len(clause_l) + lm.start() - 25):min(line_e, b + 20)]
                if not doc_back and not (_NON_CARD_CODE.search(near_lbl) and not has_card_local):
                    tight = len(between.strip(" :=-–—\"'«")) == 0
                    return True, False, tight

    # 4) "три цифры" / "трехзначный код" в контексте карты или оборота
    if enable_back:
        m_3d = list(_THREE_DIGITS_LABEL.finditer(clause_l))
        if m_3d and (has_card_local or _BACK_OF_CARD.search(wide)) and not _SMS_OTP.search(local):
            lm = m_3d[-1]
            lbl_end_abs = a - len(clause_l) + lm.end()
            between = clause_l[lm.end():]
            near_lbl = norm[max(line_s, a - len(clause_l) + lm.start() - 25):min(line_e, b + 20)]
            if (
                not _has_span_between(lbl_end_abs, a, occupied, TARGET_TYPE)
                and _gap_ok(between, max_gap)
                and not _PIN_CUES.search(between)
                and not _NON_CARD_CODE.search(near_lbl)
            ):
                tight = len(between.strip(" :=-–—\"'«")) == 0
                return True, False, tight

    # 5) "код безопасности" / "проверочный код" / "защитный код" / "security code"
    # Требуем явный карточный контекст (карта/PAN/срок/МПС), а не общие слова "банк"/"оплата".
    if enable_security:
        m_sec = list(_SECURITY_CODE_LABEL.finditer(clause_l))
        has_strict_card = (
            bool(_STRICT_CARD_CONTEXT.search(wide))
            or _has_pan_or_exp_near(norm, existing, a, b, 200)
            or _has_card_span(existing)
        )
        if m_sec and has_strict_card and not _SMS_OTP.search(local) and not _LOG_LINE.search(line):
            lm = m_sec[-1]
            lbl_end_abs = a - len(clause_l) + lm.end()
            between = clause_l[lm.end():]
            near_lbl = norm[max(line_s, a - len(clause_l) + lm.start() - 25):min(line_e, b + 20)]
            if (
                not _has_span_between(lbl_end_abs, a, occupied, TARGET_TYPE)
                and _gap_ok(between, max_gap)
                and not _PIN_CUES.search(between)
                and not (_NON_CARD_CODE.search(near_lbl) and not has_card_local)
            ):
                tight = len(between.strip(" :=-–—\"'«")) == 0
                return True, False, tight

    # 6) "код подтверждения" СТРОГО рядом с PAN или сроком карты и без SMS/OTP
    # Для неспецифического "код подтверждения" берем только 3 цифры (4-значный обычно код 3DS/подтверждения),
    # кроме явного "код подтверждения карты" или Amex.
    if enable_confirm:
        m_conf = list(_CONFIRM_CODE_LABEL.finditer(clause_l))
        if m_conf and not _SMS_OTP.search(wide) and not _LOG_LINE.search(line):
            if _has_pan_or_exp_near(norm, existing, a, b, 160):
                lm = m_conf[-1]
                lbl_end_abs = a - len(clause_l) + lm.end()
                between = clause_l[lm.end():]
                dig_len = len(norm[a:b].replace(" ", ""))
                if (
                    (dig_len == 3 or (dig_len == 4 and re.search(r"карт\w*", lm.group(0), re.I)))
                    and not _has_span_between(lbl_end_abs, a, occupied, TARGET_TYPE)
                    and _gap_ok(between, min(max_gap, 35))
                    and not _PIN_CUES.search(between)
                    and not re.search(r"(?<!\w)(?:смс|sms|otp|пуш|push|одноразов\w*|приш[её]л|отправлен|3-?d\s*secure|3ds)", wide, re.I)
                ):
                    tight = len(between.strip(" :=-–—\"'«")) == 0
                    return True, False, tight

    return False, False, False


def _prev_context_has_cvv_label(norm: str, existing: list, a: int, b: int) -> bool:
    """Проверяет короткий перенос CVV-подписи через перенос строки или границу вопроса."""
    has_card_spans = _has_card_span(existing)
    # 1) Начало строки / реплики после строки с CVV / оборотом карты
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
        if prev_line and len(prev_line) <= 135 and not _SMS_OTP.search(prev_line) and not _PIN_CUES.search(prev_line):
            if _EXPLICIT_CVV_ABBR.search(prev_line) or _BACK_OF_CARD.search(prev_line) or (
                (_SECURITY_CODE_LABEL.search(prev_line) or _THREE_DIGITS_LABEL.search(prev_line))
                and (has_card_spans or _CARD_CONTEXT.search(prev_line))
            ):
                return True
    # 2) Однострочный вопрос-ответ ("Какие три цифры на обороте карты? 742.")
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
            if len(q_sent) <= 130 and not _SMS_OTP.search(q_sent) and not _PIN_CUES.search(q_sent):
                if _EXPLICIT_CVV_ABBR.search(q_sent) or _BACK_OF_CARD.search(q_sent) or (
                    (_SECURITY_CODE_LABEL.search(q_sent) or _THREE_DIGITS_LABEL.search(q_sent))
                    and (has_card_spans or _CARD_CONTEXT.search(q_sent))
                ):
                    return True
    return False


def _match_card_tuple(norm: str, existing: list, a: int, b: int) -> bool:
    """Формат связки на одной строке: PAN ... MM/YY / 123 (строго 3 цифры сразу после срока рядом с PAN)."""
    val = norm[a:b]
    if not re.fullmatch(r"\d{3}", val):
        return False
    line_s = norm.rfind("\n", 0, a) + 1
    line_e = norm.find("\n", b)
    if line_e < 0:
        line_e = len(norm)
    left_line = norm[line_s:a]
    right_line = norm[b:line_e]
    if _LOG_LINE.search(norm[line_s:line_e]) or _SMS_OTP.search(norm[line_s:line_e]):
        return False
    # Непосредственно слева стоит срок действия MM/YY, отделенный только разделителями (/, |, ,, ;, -, скобкой, пробелами).
    m_exp = re.search(r"(?<!\d)(?:0[1-9]|1[0-2])\s*[/.-]\s*(?:20)?\d{2}\s*[/,|;:\-–—()\[\]\s]{1,8}\Z", left_line)
    if not m_exp:
        return False
    # До срока действия на той же строке есть PAN (в existing или по маске/16 цифр).
    before_exp = left_line[:m_exp.start()]
    has_pan_left = bool(_PAN_LIKE.search(before_exp)) or any(
        s[2] == "КАРТА_PAN" and s[0] >= line_s and s[1] <= line_s + m_exp.start() + 5
        for s in existing
    )
    if not has_pan_left:
        return False
    # Справа не должно быть валюты, единиц измерения или продолжения числа.
    if _BAD_RIGHT.match(right_line):
        return False
    if re.match(r"^\s*[/\-]\s*\d", right_line):
        return False
    return True


def _extract_spelled_cvvs(
    norm: str,
    existing: list,
    occupied: list,
    *,
    max_gap: int,
    enable_back: bool,
    enable_confirm: bool,
    enable_security: bool,
) -> list[tuple[int, int, str]]:
    """Извлекает прописные русские 3-4-значные CVV после явной подписи."""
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
        if 2 <= len(run_words) <= 4 and _parse_ru_cvv_words(run_words):
            a = word_matches[idx].start()
            b = word_matches[j - 1].end()
            if not re.match(r"^\s*цифр\w*", norm[b:b + 15], re.I):
                if not _overlaps(a, b, occupied) and not _overlaps(a, b, out):
                    ok, _, _ = _match_cvv_label(
                        norm, existing, occupied + out, a, b,
                        max_gap=max_gap,
                        enable_back=enable_back,
                        enable_confirm=enable_confirm,
                        enable_security=enable_security,
                    )
                    if not ok:
                        ok = _prev_context_has_cvv_label(norm, existing, a, b)
                    if not ok and _POSTFIX_CVV.match(norm[b:min(len(norm), b + 45)]):
                        ok = True
                    if ok:
                        out.append((a, b, TARGET_TYPE))
        idx = j
    return out


def apply(
    text: str,
    spans: list,
    *,
    max_gap: int = 70,
    enable_back: bool = True,
    enable_security: bool = True,
    enable_confirm: bool = True,
    enable_spelled: bool = True,
    enable_tables: bool = True,
    enable_postfix: bool = True,
    enable_card_tuple: bool = True,
) -> list:
    """Добавляет пропущенные поля КАРТА_CVV, не изменяя и не удаляя существующие ответы."""
    if not text:
        return list(spans)

    existing = list(spans)
    norm = text.translate(_NORMALIZE)
    has_card_spans = _has_card_span(existing)
    added: list[tuple[int, int, str]] = []

    # 1. Числовые кандидаты (3-4 цифры или разреженные одиночные цифры)
    for m in _NUM_CAND.finditer(norm):
        a, b = m.span()
        if _overlaps(a, b, existing) or _overlaps(a, b, added):
            continue

        matched = False
        ok, allow_dollar, tight = _match_cvv_label(
            norm, existing, existing + added, a, b,
            max_gap=max_gap,
            enable_back=enable_back,
            enable_confirm=enable_confirm,
            enable_security=enable_security,
        )
        if ok and _is_valid_num_cand(norm, a, b, allow_latex_dollar=allow_dollar, tight_label=tight):
            added.append((a, b, TARGET_TYPE))
            matched = True

        # 1б. Постфиксная подпись сразу справа ("123 (CVV)", "123 — код с оборота")
        if not matched and enable_postfix:
            right = norm[b:min(len(norm), b + 45)]
            if _POSTFIX_CVV.match(right) and _is_valid_num_cand(norm, a, b, allow_latex_dollar=False, tight_label=True):
                local = _clause_left(norm, a, 80) + " " + right
                if not _SMS_OTP.search(local) and not _PIN_CUES.search(right):
                    added.append((a, b, TARGET_TYPE))
                    matched = True

        # 1в. Многострочная или однострочная пара "Вопрос/подпись CVV? 123"
        if not matched and _is_valid_num_cand(norm, a, b, allow_latex_dollar=False, tight_label=True):
            if _prev_context_has_cvv_label(norm, existing, a, b):
                added.append((a, b, TARGET_TYPE))
                matched = True

        # 1г. Карточная связка "PAN ... MM/YY / 123"
        if not matched and enable_card_tuple:
            if _match_card_tuple(norm, existing, a, b) and _is_valid_num_cand(norm, a, b, allow_4digit=False):
                added.append((a, b, TARGET_TYPE))

    # 2. Таблицы с разделителем '|' и заголовком CVV/CVC
    if enable_tables and "|" in norm:
        occupied = existing + added
        added.extend(_extract_table_cvvs(norm, occupied, has_card_spans))

    # 3. Прописные русские числительные после явной подписи CVV / с оборота
    if enable_spelled:
        occupied = existing + added
        added.extend(_extract_spelled_cvvs(
            norm, existing, occupied,
            max_gap=max_gap,
            enable_back=enable_back,
            enable_confirm=enable_confirm,
            enable_security=enable_security,
        ))

    if not added:
        return existing
    return existing + added

# --- Параметры правила для реестра группы g4 ---
RULE_ID: str = 'card_cvv'
GROUP: str = "g4"
STAGE: str = 'B17'
STAGE_STEP: int = 1
ORDER_IDX: int = 31
ENV_FLAG: str = 'PII_B19_CARD_CVV'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '6d266b7c909906515729551cc443bc3c41039c426c1f305ba84bdfd1c13cb82a'
AFFECTED_TYPES: tuple[str, ...] = ('КАРТА_CVV',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b19:card_cvv'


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

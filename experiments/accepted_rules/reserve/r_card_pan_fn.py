"""Правило КАРТА_PAN-FN группы reserve: добирает пропущенные номера банковских карт.

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети.
Номер принимается по префиксу платежной системы (IIN) и контрольной сумме Луна;
существующие ответы не меняются.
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
"""КАРТА_PAN-FN: добор оставшихся пропусков КАРТА_PAN поверх базовых правил для номеров карт.

Только стандартная библиотека Python, без моделей, сети и подгонки под отдельные документы.
Не дублирует базовые правила КАРТА_PAN; не удаляет, не сдвигает и не пересекает
существующие спаны (остальные 50 типов не меняются).
Интерфейс: apply(text: str, spans: list) -> list.
"""

import re

TARGET_TYPE = "КАРТА_PAN"
_CARD_SIBLINGS = frozenset({"КАРТА_CVV", "КАРТА_СРОК", "КАРТА_PIN"})

# Односимвольная нормализация пробелов и тире (смещения сохраняются 1-в-1).
_NORMALIZE = str.maketrans({
    **dict.fromkeys("\u00a0\u202f\u205f\u3000" + "".join(map(chr, range(0x2002, 0x200b))), " "),
    **dict.fromkeys("\u2010\u2011\u2012\u2013\u2014\u2015\u2212", "-"),
})

# Признак технического или журнального окна (автономная копия общей проверки).
_WIN_LINES = 3
_TS_LINE = re.compile(
    r"^\W{0,3}(\d{2,4}[-./]\d{1,2}[-./]\d{1,4}|\d{1,2}:\d{2}:\d{2}|\d{9,13}\b|[A-Z][a-z]{2} +\d{1,2} )"
)
_LEVEL = re.compile(r"\b(INFO|WARN|WARNING|ERROR|DEBUG|TRACE|FATAL|CRITICAL)\b")
_KV = re.compile(r"\w[\w.-]*[=:][^\s=:]")
_JSONK = re.compile(r'"[\w.-]+"\s*:')
_CODE = re.compile(r"[{}\[\]();=<>/\\|`$_]")
_RU_WORD = re.compile(r"[а-яё]{3}", re.I)


def _tech_line(ln: str) -> bool:
    st = ln.lstrip()
    if _TS_LINE.search(ln) or _LEVEL.search(ln) or len(_KV.findall(ln)) >= 2:
        return True
    if st[:1] in ("{", "[", '"', "<") or _JSONK.search(ln):
        return True
    return len(_CODE.findall(ln)) >= 3 and not _RU_WORD.search(ln)


def _looks_technical(text: str, a: int, b: int) -> bool:
    lo = text.rfind("\n", 0, a) + 1
    hi = text.find("\n", b)
    hi = len(text) if hi < 0 else hi
    lines = [text[lo:hi]]
    p = lo - 1
    up = 0
    while p > 0 and up < _WIN_LINES:
        q = text.rfind("\n", 0, p) + 1
        ln = text[q:p]
        if ln.strip():
            lines.append(ln)
            up += 1
        p = q - 1
    p = hi + 1
    dn = 0
    while p < len(text) and dn < _WIN_LINES:
        q = text.find("\n", p)
        q = len(text) if q < 0 else q
        ln = text[p:q]
        if ln.strip():
            lines.append(ln)
            dn += 1
        p = q + 1
    lines = [x for x in lines if x.strip()]
    if len(lines) < 2:
        return False
    return 2 * sum(_tech_line(ln) for ln in lines) >= len(lines)


def _luhn_ok(digits: list[int]) -> bool:
    if not digits or len(set(digits)) <= 1:
        return False
    total = 0
    for i, n in enumerate(reversed(digits)):
        if i % 2:
            n = 2 * n - (9 if n > 4 else 0)
        total += n
    return total % 10 == 0


def _valid_iin(dstr: str, nd: int) -> bool:
    """Проверка префикса IIN/BIN платежных систем по ISO/IEC 7812."""
    if nd == 16:
        if dstr.startswith("4"):
            return True
        p2 = int(dstr[:2])
        if 50 <= p2 <= 59:
            return True
        p4 = int(dstr[:4])
        if 2200 <= p4 <= 2204 or 2221 <= p4 <= 2720:
            return True
        if dstr.startswith(("6011", "62", "65", "67")) or 644 <= int(dstr[:3]) <= 649:
            return True
        if dstr.startswith(("30", "35", "36", "38", "39")):
            return True
        return False
    if nd == 15:
        return dstr.startswith(("34", "37", "30", "36", "38", "39"))
    if nd == 14:
        return dstr.startswith(("30", "36", "38", "39"))
    if nd == 13:
        return dstr.startswith("4")
    return False


# Стандартные сгруппированные форматы с поддержкой 1-2 пробелов или дефиса (после нормализации).
_GROUPED_PAN_RE = re.compile(
    r"(?<!\w)(?:"
    r"[2-6]\d{3}(?P<s1> ?- ?| {1,2})\d{4}(?P=s1)\d{4}(?P=s1)\d{4}|"
    r"[2-6]\d{3}(?P<s2> ?- ?| {1,2})\d{6}(?P=s2)\d{5}|"
    r"[2-6]\d{3}(?P<s3> ?- ?| {1,2})\d{6}(?P=s3)\d{4}|"
    r"[2-6]\d{3}(?P<s4> ?- ?| {1,2})\d{4}(?P=s4)\d{4}(?P=s4)\d{1,3}"
    r")(?!\w)"
)

_PAN_4444_RE = re.compile(r"(?<!\w)[2-6]\d{3}(?P<sep>[ -])\d{4}(?P=sep)\d{4}(?P=sep)\d{4}(?!\w)")

_CARD_CTX_RE = re.compile(
    r"(?<!\w)(?:"
    r"карт(?:[аыуе]|ой|ам|ами|ах)?|карточк\w*|кредитк\w*|"
    r"card(?:[\s_-]*(?:number|num|no\.?|#|pan))?|credit\s+card|debit\s+card|payment\s+card|bank\s+card|"
    r"pan|visa|master\s*card|мастеркард\w*|maestro|маэстро|amex|american\s+express|"
    r"jcb|unionpay|diners|discover|мир|cvv2?|cvc2?|expir\w*|valid\s+thru|срок\s+действ\w*"
    r")(?!\w)",
    re.I,
)

# Заголовок столбца/строки таблицы для номера банковской карты (с исключением небанковских карт).
_TABLE_PAN_HDR = re.compile(
    r"(?<!\w)(?:"
    r"(?:(?:credit|debit|payment|bank|virtual|corporate|business|customer|client|user)[\s_-]+)?"
    r"(?:card|cc)(?:[\s_-]*(?:number|num|no\.?|#|pan|id|details?))?|"
    r"pan(?:[\s_-]*(?:number|num|no\.?))?|"
    r"(?:номер\s+)?(?:(?:банковской|кредитной|дебетовой|зарплатной|плат[её]жной)\s+)?карты?|"
    r"реквизиты\s+карты|visa|master\s*card|amex|maestro"
    r")(?!\w)",
    re.I,
)

_TABLE_NON_BANK_CARD = re.compile(
    r"(?<!\w)(?:id\s+card|sim\s+card|gift\s+card|business\s+card|score\s*card|flash\s+card|sd\s+card|"
    r"card\s*(?:type|holder|name|brand|issuer|status|exp|cvv|cvc|pin|limit|balance)|"
    r"тип\s+карт|владел\w*\s+карт|держател\w*\s+карт|срок\s+(?:действи\w*\s+)?карт|статус\s+карт|"
    r"медицинск\w*\s+карт|карт\w*\s+(?:проезда|сайта|пациента|учета)|дорожн\w*\s+карт|технолог\w*\s+карт)(?!\w)",
    re.I,
)

_NON_CARD_BLOCK = re.compile(
    r"(?<!\w)(?:"
    r"полис\w*|омс|дмс|осаго|каско|"
    r"(?:расч[её]тн\w*|корреспондентск\w*|лицев\w*|банковск\w*)?\s*сч[её]т\w*|р/с|к/с|iban|"
    r"инн|огрн|огрнип|снилс|кпп|бик|октмо|окпо|кбк|уин|уип|кадастр\w*|"
    r"телефон\w*|тел\.?|phone|fax|факс|эсп|кошел[её]к|кошельк\w*|"
    r"заказ\w*|order|invoice|договор\w*|контракт\w*|накладн\w*|артикул\w*|sku|"
    r"трек[\s-]*номер\w*|tracking|shipment|imei|imsi|iccid|serial|серийн\w*|штрих[\s-]*код\w*|"
    r"uuid|guid|trace[\s_-]?id|span[\s_-]?id|request[\s_-]?id|session[\s_-]?id|паспорт\w*|стс|птс"
    r")(?!\w)",
    re.I,
)

_MASK_LEFT_RE = re.compile(r"(?:\*{3,}|[xх•]{2,})[ -]?$", re.I)
_MASK_RIGHT_RE = re.compile(r"^[ -]?(?:\*{3,}|[xх•]{2,})", re.I)
_EXTRA_DIGIT_LEFT = re.compile(r"\d[ .-]$")
_EXTRA_DIGIT_RIGHT = re.compile(r"^[ .-]\d")
_EXPIRY_RE = re.compile(r"^(?:0[1-9]|1[0-2])\s*[/.-]\s*(?:20)?\d{2}(?!\w|[./-]\d)")
_RU_ACCT_PREFIX = ("301", "405", "406", "407", "408", "423", "426")


def _get_bounds(sp) -> tuple[int, int, str]:
    if isinstance(sp, (tuple, list)):
        return int(sp[0]), int(sp[1]), str(sp[2])
    return int(sp.start), int(sp.end), str(sp.type)


def _overlaps_any(a: int, b: int, bounds: list[tuple[int, int, str]]) -> bool:
    for s, e, _ in bounds:
        if a < e and s < b:
            return True
    return False


def _clean_hdr(h: str) -> str:
    return re.sub(r"[\s*_`#\"'«»():]+", " ", h).strip()


def _split_pipe_cells(line_str: str, base_off: int) -> list[tuple[int, int, str]]:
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
        cells.append((base_off + lo + ltrim, base_off + lo + rtrim, raw.strip()))
    return cells


def _pipe_table_card_cells(norm: str) -> set[tuple[int, int]]:
    """Возвращает интервалы ячеек таблиц '|', относящихся к столбцу или паре «ключ-значение» карты."""
    good: set[tuple[int, int]] = set()
    if "|" not in norm:
        return good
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

        # 1) Построчные пары: | Card Number | 4532 1234 5678 9010 |
        for rel, row_str in enumerate(block):
            if re.fullmatch(r"[\s|:\-=+]+", row_str):
                continue
            cells = _split_pipe_cells(row_str, offsets[block_start + rel])
            for j in range(len(cells) - 1):
                kc = _clean_hdr(cells[j][2])
                if kc and len(kc) <= 45 and _TABLE_PAN_HDR.search(kc) and not _TABLE_NON_BANK_CARD.search(kc):
                    good.add((cells[j + 1][0], cells[j + 1][1]))

        if len(block) < 2:
            continue

        # 2) Колоночная таблица с шапкой в первой строке блока
        hdr_cells = _split_pipe_cells(block[0], offsets[block_start])
        if len(hdr_cells) < 2:
            continue
        hdr_clean = [_clean_hdr(c[2]) for c in hdr_cells]
        pan_cols = [
            idx for idx, h in enumerate(hdr_clean)
            if h and len(h) <= 45 and _TABLE_PAN_HDR.search(h) and not _TABLE_NON_BANK_CARD.search(h)
        ]
        if not pan_cols:
            continue
        for rel in range(1, len(block)):
            row_str = block[rel]
            if re.fullmatch(r"[\s|:\-=+]+", row_str):
                continue
            cells = _split_pipe_cells(row_str, offsets[block_start + rel])
            if len(cells) != len(hdr_cells):
                continue
            for col in pan_cols:
                good.add((cells[col][0], cells[col][1]))
    return good


def _in_cells(a: int, b: int, cells: set[tuple[int, int]]) -> bool:
    for cs, ce in cells:
        if cs <= a and b <= ce:
            return True
    return False


def _has_noncard_blocker(norm: str, a: int) -> bool:
    line_s = norm.rfind("\n", 0, a) + 1
    left = norm[max(line_s, a - 45):a]
    ms = list(_NON_CARD_BLOCK.finditer(left))
    if not ms:
        return False
    after = left[ms[-1].end():]
    return not bool(_CARD_CTX_RE.search(after))


def apply(
    text: str,
    spans: list,
    *,
    enable_norm_sp: bool = True,
    enable_table: bool = True,
    enable_luhn_bound: bool = True,
    enable_sib_mii26: bool = True,
    sib_radius: int = 200,
) -> list:
    """Добирает пропущенные КАРТА_PAN на свободных интервалах, не трогая существующие спаны."""
    if not text:
        return list(spans)

    n = len(text)
    existing = list(spans)
    occupied: list[tuple[int, int, str]] = [_get_bounds(sp) for sp in existing]
    sib_spans = [(s, e) for s, e, t in occupied if t in _CARD_SIBLINGS]

    norm = text.translate(_NORMALIZE)
    table_cells = _pipe_table_card_cells(norm) if (enable_table and "|" in norm) else set()
    added: list[tuple[int, int, str]] = []

    # Проход 1: нормализованные пробелы/тире, двойные пробелы и табличные ячейки.
    if enable_norm_sp or enable_table:
        for m in _GROUPED_PAN_RE.finditer(norm):
            a, b = m.span()
            if _overlaps_any(a, b, occupied) or _overlaps_any(a, b, added):
                continue
            raw_val = text[a:b]
            nval = norm[a:b]
            digits = [int(c) for c in nval if c.isdecimal()]
            if len(set(digits)) <= 1:
                continue
            dstr = "".join(str(x) for x in digits)
            nd = len(digits)

            # Проверка границ слева и справа (защита от 20-значных счетов и склейки цифр).
            if a >= 2 and _EXTRA_DIGIT_LEFT.search(norm[a - 2:a]):
                continue
            right_tail = norm[b:min(n, b + 12)]
            if _EXTRA_DIGIT_RIGHT.match(right_tail):
                if not _EXPIRY_RE.match(right_tail.lstrip()):
                    continue
            if _has_noncard_blocker(norm, a):
                continue

            # 1а) Не-ASCII пробелы/тире (\u00a0, \u2009, \u2013 и др.) или двойной пробел + валидный IIN + Лун.
            has_special_sep = (raw_val != nval) or ("  " in nval)
            if enable_norm_sp and has_special_sep:
                if _valid_iin(dstr, nd) and _luhn_ok(digits):
                    if not (_MASK_LEFT_RE.search(text[max(0, a - 6):a]) or _MASK_RIGHT_RE.match(text[b:min(n, b + 6)])):
                        if not _looks_technical(text, a, b) or _CARD_CTX_RE.search(norm[max(0, a - 120):min(n, b + 80)]):
                            added.append((a, b, TARGET_TYPE))
                            continue

            # 1б) Ячейка таблицы '|' под карточным заголовком/ключом (работает и при looks_technical).
            if enable_table and table_cells and _in_cells(a, b, table_cells):
                if nd >= 14 and (_valid_iin(dstr, nd) or _luhn_ok(digits)):
                    if not (_MASK_LEFT_RE.search(text[max(0, a - 6):a]) or _MASK_RIGHT_RE.match(text[b:min(n, b + 6)])):
                        added.append((a, b, TARGET_TYPE))
                        continue

    # Проход 2: строгий 4-4-4-4 (границы для Luhn-валидных карт и MII 2..6 рядом с КАРТА_CVV/PIN/СРОК).
    if enable_luhn_bound or (enable_sib_mii26 and sib_spans):
        for m in _PAN_4444_RE.finditer(norm):
            a, b = m.span()
            if _overlaps_any(a, b, occupied) or _overlaps_any(a, b, added):
                continue
            nval = norm[a:b]
            digits = [int(c) for c in nval if c.isdecimal()]
            if len(set(digits)) <= 1:
                continue
            dstr = "".join(str(x) for x in digits)
            if a >= 2 and _EXTRA_DIGIT_LEFT.search(norm[a - 2:a]):
                continue
            if _has_noncard_blocker(norm, a):
                continue

            right_tail = norm[b:min(n, b + 12)]
            # Запрещаем отрезать первые 16 цифр 20-значного банковского счета.
            if re.match(r"^[ -]\d{4}(?!\d)", right_tail):
                continue
            if dstr[:3] in _RU_ACCT_PREFIX and re.match(r"^[ -]\d{3,}", right_tail):
                continue

            is_luhn = _luhn_ok(digits)
            tech_w = _looks_technical(text, a, b)

            # 2а) Полная 16-значная карта 4-4-4-4 с валидным IIN и Луном:
            #     допускаем одиночную цифру справа (сноска/индекс) или символ маски слева при явном контексте карты.
            if enable_luhn_bound and is_luhn and _valid_iin(dstr, 16) and not tech_w:
                single_digit_after = bool(re.match(r"^ \d(?!\d)", right_tail))
                no_extra_digit_after = not _EXTRA_DIGIT_RIGHT.match(right_tail) or bool(_EXPIRY_RE.match(right_tail.lstrip()))
                has_ctx = bool(_CARD_CTX_RE.search(norm[max(0, a - 120):min(n, b + 80)]))
                if single_digit_after and not _MASK_LEFT_RE.search(text[max(0, a - 6):a]):
                    added.append((a, b, TARGET_TYPE))
                    continue
                if no_extra_digit_after and has_ctx and _MASK_LEFT_RE.search(text[max(0, a - 6):a]):
                    added.append((a, b, TARGET_TYPE))
                    continue

            # 2б) Стандартная 4-4-4-4 с банковским MII 2..6 (в т. ч. синтетические 2xxx) рядом с КАРТА_CVV/PIN/СРОК.
            if enable_sib_mii26 and sib_spans and not tech_w:
                if _EXTRA_DIGIT_RIGHT.match(right_tail) and not _EXPIRY_RE.match(right_tail.lstrip()):
                    continue
                if _MASK_LEFT_RE.search(text[max(0, a - 6):a]) or _MASK_RIGHT_RE.match(text[b:min(n, b + 6)]):
                    continue
                has_sib = any(
                    (sib_radius is None) or (se >= a - sib_radius and ss <= b + sib_radius)
                    for ss, se in sib_spans
                )
                if has_sib:
                    added.append((a, b, TARGET_TYPE))
                    continue

    if not added:
        return existing
    return existing + added

# --- Паспорт правила для реестра группы reserve ---
RULE_ID: str = 'card_pan_fn'
GROUP: str = "reserve"
STAGE: str = "RESERVE"
STAGE_STEP: int = 7
ORDER_IDX: int = 62
ENV_FLAG: str = 'PII_RESERVE_CARD_PAN_FN'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '9ca05033076259c006d48ab283067708d7943e1299ac4eecf6efc0f5c77333f6'
AFFECTED_TYPES: tuple[str, ...] = ('КАРТА_PAN',)
VENDORED_DEPS: tuple[tuple[str, str], ...] = ()
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'reserve:card_pan_fn'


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

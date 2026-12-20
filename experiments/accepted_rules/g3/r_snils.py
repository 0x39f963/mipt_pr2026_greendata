"""Правило постобработки для поля СНИЛС.

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети. Ниже встроен код исходного правила, в конце модуля -
подключение к общему контракту Span.
"""
from __future__ import annotations

from collections import defaultdict as _defaultdict, deque as _deque
from dataclasses import dataclass as _dataclass

try:
    from pii.contracts import Span
except ImportError:  # pragma: no cover - запасной вариант для чтения метаданных вне репозитория
    @_dataclass(frozen=True, slots=True)
    class Span:  # type: ignore[no-redef]
        start: int
        end: int
        type: str
        confidence: float
        source: str = ""

# --- Код исходного правила ---
"""Постобработка СНИЛС, страхового номера из 11 цифр (152-ФЗ).

Правило A (drop_invalid): снять ложные ответы СНИЛС, которые не содержат 11 цифр
    и не являются допустимой прописной записью 11-значного СНИЛС на русском языке
    (убирает мусорные срабатывания контекстной модели вроде одиночного дефиса).

Правило B (spaced_sep): добавить СНИЛС на запись с пробелами вокруг дефисов/тире
    вида «112 - 233 - 445 95» или «112 - 233 - 445 - 95» при верной контрольной сумме
    СНИЛС (или в диапазоне до 001-001-998 включительно при наличии подписи СНИЛС).
    Штатный детектор допускает только одиночный разделитель без пробелов вокруг дефиса.

Правило C (spoken_ru): добавить СНИЛС, записанный прописью русскими количественными
    числительными (разбиение 3+3+3+2 или 11 отдельных цифр), если восстановленные
    11 цифр проходят официальную контрольную сумму СНИЛС (mod 101 mod 100) и рядом
    есть упоминание СНИЛС или страхового номера.

Правило D (labeled_grouped): добавить СНИЛС на каноническую форму «112-233-445 95»
    (или через дефисы «112-233-445-95»), если на той же строке слева (в пределах 80
    символов, включая разделитель таблицы «|» или JSON-ключ) стоит подпись СНИЛС/SNILS
    (и непосредственно перед числом нет подписи телефона/факса). Закрывает подписанные
    записи с опечаткой или синтетической контрольной суммой в таблицах и JSON.

Все правила добавляют ответы только на свободные места (без пересечения с уже
найденными сущностями) и не изменяют ответы остальных 50 типов.

Интерфейс: apply(text, spans) -> spans.
span: список/кортеж (start, end, type, ...) или объект с полями start, end, type.
Без моделей и сети.
"""

import re

T = 'СНИЛС'

_UNITS = {
    'ноль': 0, 'нуль': 0,
    'один': 1, 'одна': 1, 'одно': 1,
    'два': 2, 'две': 2,
    'три': 3, 'четыре': 4, 'пять': 5, 'шесть': 6, 'семь': 7, 'восемь': 8, 'девять': 9,
}
_TEENS = {
    'десять': 10, 'одиннадцать': 11, 'двенадцать': 12, 'тринадцать': 13,
    'четырнадцать': 14, 'пятнадцать': 15, 'шестнадцать': 16,
    'семнадцать': 17, 'восемнадцать': 18, 'девятнадцать': 19,
}
_TENS = {
    'двадцать': 20, 'тридцать': 30, 'сорок': 40, 'пятьдесят': 50,
    'шестьдесят': 60, 'семьдесят': 70, 'восемьдесят': 80, 'девяносто': 90,
}
_HUNDREDS = {
    'сто': 100, 'двести': 200, 'триста': 300, 'четыреста': 400,
    'пятьсот': 500, 'шестьсот': 600, 'семьсот': 700, 'восемьсот': 800, 'девятьсот': 900,
}
_ALL_NUM_WORDS = {**_UNITS, **_TEENS, **_TENS, **_HUNDREDS}

_NUM_CAT: dict[str, str] = {}
for _w in _HUNDREDS:
    _NUM_CAT[_w] = 'H'
for _w in _TENS:
    _NUM_CAT[_w] = 'T'
for _w in _TEENS:
    _NUM_CAT[_w] = 'E'
for _w, _v in _UNITS.items():
    _NUM_CAT[_w] = 'Z' if _v == 0 else 'U'

_CYR_WORD = re.compile(r'[А-Яа-яЁё]+')
_NUM_WORDS_ALT = '|'.join(sorted(_ALL_NUM_WORDS.keys(), key=len, reverse=True))
_SPOKEN_RUN = re.compile(
    rf'(?<![А-Яа-яЁё\w])(?:{_NUM_WORDS_ALT})(?:[ \t\u00a0,-]+(?:{_NUM_WORDS_ALT})){{3,14}}(?![А-Яа-яЁё\w])',
    re.I,
)

_SNILS_KEY = re.compile(
    r'снилс|snils|страхов\w*\s+номер(?:\s+индивидуального\s+лицевого\s+сч[её]та)?',
    re.I,
)
_DIRECT_PHONE_LABEL = re.compile(
    r'(?:тел(?:ефон)?|моб|факс|phone|fax)\.?\s*[:=#-]*\s*\Z',
    re.I,
)

_DASH = r'[-\u2010\u2011\u2012\u2013\u2014\u2212]'
_HSPACE = r'[ \t\u00a0\u202f]'
_SPACED_SNILS = re.compile(
    rf'(?<![\w])'
    rf'(\d{{3}}){_HSPACE}*{_DASH}{_HSPACE}*(\d{{3}}){_HSPACE}*{_DASH}{_HSPACE}*(\d{{3}})'
    rf'(?:{_HSPACE}*{_DASH}{_HSPACE}*|{_HSPACE}+)(\d{{2}})'
    rf'(?![\w])'
)
_CANON_GROUPED = re.compile(
    rf'(?<![\w])(\d{{3}}){_DASH}(\d{{3}}){_DASH}(\d{{3}})[ \u00a0-]?(\d{{2}})(?![\w])'
)
_CANON_GROUPED_STRICT = re.compile(
    rf'(?<![\w])(\d{{3}}){_DASH}(\d{{3}}){_DASH}(\d{{3}})[ \u00a0-](\d{{2}})(?![\w])'
)
_LEFT_DIGIT_SEP = re.compile(rf'\d{_HSPACE}*(?:{_DASH}|\.){_HSPACE}*\Z')
_RIGHT_SEP_DIGIT = re.compile(rf'\A{_HSPACE}*(?:{_DASH}|\.){_HSPACE}*\d')


def snils_checksum(digits: list[int]) -> bool:
    """Стандартная проверка контрольной суммы СНИЛС (11 цифр, mod 101 mod 100)."""
    if len(digits) != 11 or not any(digits):
        return False
    total = sum(n * (9 - i) for i, n in enumerate(digits[:9]))
    return total % 101 % 100 == 10 * digits[9] + digits[10]


def snils_exempt_low(digits: list[int]) -> bool:
    """Номера СНИЛС до 001-001-998 включительно освобождены от контрольной суммы."""
    if len(digits) != 11 or not any(digits):
        return False
    val = int(''.join(str(d) for d in digits[:9]))
    return 0 < val <= 1001998


def _match_3digit(seq: list[tuple[str, str]]) -> list[str]:
    out: list[str] = []
    n = len(seq)
    if n == 0 or n > 3:
        return out
    ws = [w for w, _ in seq]
    cs = [c for _, c in seq]
    if n == 3 and all(c in ('Z', 'U') for c in cs):
        out.append(''.join(str(_UNITS[w]) for w in ws))
    if cs == ['Z', 'T']:
        out.append(f'0{_TENS[ws[1]]:02d}')
    if cs == ['Z', 'E']:
        out.append(f'0{_TEENS[ws[1]]:02d}')
    if cs == ['Z', 'T', 'U']:
        out.append(f'0{_TENS[ws[1]] + _UNITS[ws[2]]:02d}')
    if cs[0] == 'H':
        val = _HUNDREDS[ws[0]]
        if n == 1:
            out.append(f'{val:03d}')
        elif n == 2 and cs[1] == 'T':
            out.append(f'{val + _TENS[ws[1]]:03d}')
        elif n == 2 and cs[1] == 'E':
            out.append(f'{val + _TEENS[ws[1]]:03d}')
        elif n == 2 and cs[1] == 'U':
            out.append(f'{val + _UNITS[ws[1]]:03d}')
        elif n == 3 and cs[1] == 'T' and cs[2] == 'U':
            out.append(f'{val + _TENS[ws[1]] + _UNITS[ws[2]]:03d}')
    return sorted(set(out))


def _match_2digit(seq: list[tuple[str, str]]) -> list[str]:
    out: list[str] = []
    n = len(seq)
    if n == 0 or n > 2:
        return out
    ws = [w for w, _ in seq]
    cs = [c for _, c in seq]
    if n == 2 and all(c in ('Z', 'U') for c in cs):
        out.append(''.join(str(_UNITS[w]) for w in ws))
    if cs == ['T']:
        out.append(f'{_TENS[ws[0]]:02d}')
    if cs == ['E']:
        out.append(f'{_TEENS[ws[0]]:02d}')
    if cs == ['T', 'U']:
        out.append(f'{_TENS[ws[0]] + _UNITS[ws[1]]:02d}')
    if cs == ['U'] or cs == ['Z']:
        out.append(f'{_UNITS[ws[0]]:02d}')
    return sorted(set(out))


def parse_spoken_snils(words: list[str]) -> bool:
    """Проверяет, декодируется ли последовательность русских числительных в валидный СНИЛС."""
    cats: list[tuple[str, str]] = []
    for w in words:
        lw = w.lower().replace('ё', 'е')
        c = _NUM_CAT.get(lw)
        if c is None:
            return False
        cats.append((lw, c))
    n = len(cats)
    if n == 11 and all(c in ('Z', 'U') for _, c in cats):
        digs = [_UNITS[w] for w, _ in cats]
        if not snils_exempt_low(digs) and snils_checksum(digs):
            return True
    for i in range(1, min(4, n)):
        g1 = _match_3digit(cats[0:i])
        if not g1:
            continue
        for j in range(i + 1, min(i + 4, n)):
            g2 = _match_3digit(cats[i:j])
            if not g2:
                continue
            for k in range(j + 1, min(j + 4, n)):
                g3 = _match_3digit(cats[j:k])
                if not g3:
                    continue
                g4 = _match_2digit(cats[k:n])
                if not g4:
                    continue
                for a in g1:
                    for b in g2:
                        for c in g3:
                            for d in g4:
                                digs = [int(ch) for ch in (a + b + c + d)]
                                if not snils_exempt_low(digs) and snils_checksum(digs):
                                    return True
    return False


def _get(s):
    if hasattr(s, 'start'):
        return s.start, s.end, s.type
    return s[0], s[1], s[2]


def _make_span(spans, a: int, b: int, src: str):
    if spans and hasattr(spans[0], 'start'):
        return type(spans[0])(a, b, T)
    if spans and isinstance(spans[0], tuple):
        if len(spans[0]) == 3:
            return (a, b, T)
        return (a, b, T, 0.9, src)
    return [a, b, T, 0.9, src]


def _overlaps(a: int, b: int, occ: list[tuple[int, int]]) -> bool:
    return any(min(b, y) > max(a, x) for x, y in occ)


def _embedded_in_number(text: str, a: int, b: int) -> bool:
    left_win = text[max(0, a - 6):a]
    right_win = text[b:min(len(text), b + 6)]
    return bool(_LEFT_DIGIT_SEP.search(left_win) or _RIGHT_SEP_DIGIT.match(right_win))


def rule_drop_invalid(text: str, spans: list) -> list:
    """Правило A: снимает ответы СНИЛС, не содержащие 11 цифр и не являющиеся прописным СНИЛС."""
    out = []
    for s in spans:
        a, b, t = _get(s)
        if t == T:
            val = text[a:b]
            nd = sum('0' <= c <= '9' for c in val)
            if nd != 11:
                ws = _CYR_WORD.findall(val)
                if not (len(ws) >= 4 and parse_spoken_snils(ws)):
                    continue
        out.append(s)
    return out


def rule_spaced_sep(text: str, spans: list) -> list:
    """Правило B: добавляет СНИЛС вида «112 - 233 - 445 95» с верной контрольной суммой."""
    occ = [_get(s)[:2] for s in spans]
    add = []
    for m in _SPACED_SNILS.finditer(text):
        a, b = m.start(), m.end()
        if _overlaps(a, b, occ) or _embedded_in_number(text, a, b):
            continue
        digs = [int(c) for c in (m.group(1) + m.group(2) + m.group(3) + m.group(4))]
        if not any(digs):
            continue
        left = text[max(0, a - 60):a]
        if _DIRECT_PHONE_LABEL.search(left):
            continue
        ok = snils_checksum(digs)
        if not ok and snils_exempt_low(digs):
            ok = bool(_SNILS_KEY.search(left))
        if ok:
            add.append(_make_span(spans, a, b, 'tc_snils:spaced_sep'))
            occ.append((a, b))
    return list(spans) + add


def rule_spoken_ru(text: str, spans: list) -> list:
    """Правило C: добавляет прописной СНИЛС из русских числительных с верной контрольной суммой."""
    occ = [_get(s)[:2] for s in spans]
    add = []
    for m in _SPOKEN_RUN.finditer(text):
        a, b = m.start(), m.end()
        if _overlaps(a, b, occ):
            continue
        left = text[max(0, a - 120):a]
        right = text[b:min(len(text), b + 40)]
        if not (_SNILS_KEY.search(left) or _SNILS_KEY.search(right)):
            continue
        ws = _CYR_WORD.findall(m.group(0))
        if parse_spoken_snils(ws):
            add.append(_make_span(spans, a, b, 'tc_snils:spoken_ru'))
            occ.append((a, b))
    return list(spans) + add


def rule_labeled_grouped(text: str, spans: list) -> list:
    """Правило D: добавляет канонический «112-233-445 95» после подписи СНИЛС на той же строке."""
    occ = [_get(s)[:2] for s in spans]
    add = []
    for m in _CANON_GROUPED_STRICT.finditer(text):
        a, b = m.start(), m.end()
        if _overlaps(a, b, occ) or _embedded_in_number(text, a, b):
            continue
        line_s = text.rfind('\n', 0, a) + 1
        left_line = text[max(line_s, a - 80):a]
        if not _SNILS_KEY.search(left_line) or _DIRECT_PHONE_LABEL.search(left_line):
            continue
        digs = [int(c) for c in (m.group(1) + m.group(2) + m.group(3) + m.group(4))]
        if any(digs):
            add.append(_make_span(spans, a, b, 'tc_snils:labeled_grouped'))
            occ.append((a, b))
    return list(spans) + add


DEFAULT_NAMES = ('drop_invalid', 'spaced_sep', 'spoken_ru', 'labeled_grouped')


def apply(text: str, spans: list, names: tuple[str, ...] = DEFAULT_NAMES) -> list:
    """Применяет постобработку для типа СНИЛС. Другие 50 типов не меняются."""
    if 'drop_invalid' in names:
        spans = rule_drop_invalid(text, spans)
    if 'spaced_sep' in names:
        spans = rule_spaced_sep(text, spans)
    if 'spoken_ru' in names:
        spans = rule_spoken_ru(text, spans)
    if 'labeled_grouped' in names:
        spans = rule_labeled_grouped(text, spans)
    return spans

# --- Подключение к общему контракту Span ---
RULE_ID: str = 'snils'
GROUP: str = "g3"
STAGE: str = 'B15'
STAGE_STEP: int = 2
ORDER_IDX: int = 23
ENV_FLAG: str = 'PII_B19_SNILS'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '7619a77ebc91720f2762d4a4ad1ca4ca5d5ac394483cafacf318c464ed11f273'
AFFECTED_TYPES: tuple[str, ...] = ('СНИЛС',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b19:snils'


def apply_spans(text: str, spans: list[Span]) -> list[Span]:
    """Применяет правило к списку Span с сохранением confidence/source нетронутых спанов."""
    text_len = len(text)
    in_spans = list(spans)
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
            result.append(Span(a, b, typ, DEFAULT_CONFIDENCE, DEFAULT_SOURCE))
    return result

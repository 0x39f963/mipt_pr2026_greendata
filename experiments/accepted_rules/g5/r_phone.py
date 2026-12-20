"""Правило для поля ТЕЛЕФОН.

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
"""Правило последнего шага для типа ТЕЛЕФОН (без моделей).

Выполняет две детерминированные и объяснимые операции только над типом ТЕЛЕФОН:
1. Фильтрация ложных срабатываний в технических текстах, логах, JSON/key=value,
   git diff и аномальных числовых группировках (сохраняя 100% верных телефонов).
2. Добрать пропущенные телефоны на свободные участки текста (без пересечения
   с любыми существующими спанами):
   - 10-значные и 11-значные номера РФ с нестандартными пробелами после явной подписи;
   - продиктованные прописью 10/11-значные российские номера в телефонном контексте.

Другие 50 типов не изменяются, существующие спаны других типов не затрагиваются.

Интерфейс:
    apply(text: str, spans: list) -> list
"""
import re
from typing import Any

TARGET_TYPE = 'ТЕЛЕФОН'

# ---------------------------------------------------------------------------
# 1. Фильтры ложных срабатываний (только для существующих спанов ТЕЛЕФОН)
# ---------------------------------------------------------------------------

# Строгая подпись добавочного номера (только с границей слова: не ловит text/next/context)
_RE_EXT_LABEL = re.compile(
    r'(?i)(?<![A-Za-zА-Яа-яЁё])(?:доб\.?|внутр\.?|ext\.?|extension)[\s.:#=\-]*\Z'
)

# Явная подпись телефонного поля слева (русская или английская)
_RE_PHONE_KEY_LEFT = re.compile(
    r'(?i)(?<![A-Za-zА-Яа-яЁё])'
    r'(?:тел(?:ефон\w*)?|моб(?:ильн\w*)?|сот(?:ов\w*)?|факс|контакт\w*|номер\w*|'
    r'звон\w*|связ\w*|phone\w*|tel(?:ephone)?|mob(?:ile)?|cell|msisdn|fax|call|whatsapp|telegram)'
    r'["\'`\s.:=#\-/]*\Z'
)

# Признак JSON-пары «"ключ": значение» прямо перед голым числом
_RE_JSON_KV_LEFT = re.compile(r'"[A-Za-z0-9_.\-]+"\s*:\s*["\']?\Z')

# Признак key=value прямо перед голым числом или на строке
_RE_EQ_KV_LEFT = re.compile(r'[A-Za-z_][A-Za-z0-9_.\-]*\s*=\s*["\']?\Z')
_RE_LINE_EQ_KV = re.compile(r'\b[A-Za-z_][A-Za-z0-9_.]*=')

# Признак технической строки (дата/время лога, JSON, код)
_RE_LOG_TS = re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}|\d{2}:\d{2}:\d{2}[.,]\d+')

# Числовые группировки, не свойственные телефонам (без «+» и без подписи телефона)
# 3-3-5 (столбцы логов вроде «888 123 45678»), 4-4-3 (идентификаторы «7312 3456 789»),
# 1-3-3 в технической строке («1 234 567»).
_RE_BAD_GROUP_3_3_5 = re.compile(r'^\d{3} \d{3} \d{5}$')
_RE_BAD_GROUP_4_4_3 = re.compile(r'^\d{4} \d{4} \d{3}$')
_RE_BAD_GROUP_1_3_3 = re.compile(r'^\d \d{3} \d{3}$')

# Знак «+» с пробелом после него («+ 123456789» - строка git diff, а не E.164)
_RE_PLUS_SPACE = re.compile(r'^\+\s+\d')

# Пробел перед минусом и цифрами («1 234 567 89 -12» - отрицательное число в логе)
_RE_NEG_TAIL = re.compile(r'\s-\d')


def _line_bounds(text: str, start: int, end: int) -> tuple[int, int]:
    ls = text.rfind('\n', 0, start) + 1
    le = text.find('\n', end)
    if le == -1:
        le = len(text)
    return ls, le


def _is_false_phone(text: str, start: int, end: int) -> bool:
    """Возвращает True, если существующий спан ТЕЛЕФОН явно является ложным."""
    val = text[start:end]
    if not val:
        return True

    digits = re.sub(r'\D', '', val)
    n_digits = len(digits)
    has_ru_words = bool(re.search(r'[А-Яа-яЁё]{3}', val))

    # 1. Продиктованные русскими словами номера не фильтруем числовыми правилами
    if has_ru_words and n_digits == 0:
        return False

    left_40 = text[max(0, start - 40):start]
    ls, le = _line_bounds(text, start, end)
    line = text[ls:le]
    ascii_line = all(ord(ch) < 128 for ch in line)

    # 2. Слишком короткое число:
    #    - 0-2 цифры никогда не бывают телефоном;
    #    - 3-4 цифры допустимы только сразу после строгой подписи добавочного (доб./внутр./ext.)
    if n_digits <= 2:
        return True
    if n_digits < 5:
        if _RE_EXT_LABEL.search(left_40) is None:
            return True

    # 3. Git diff «+ 123456789» (пробел между «+» и цифрой)
    if _RE_PLUS_SPACE.match(val):
        return True

    # 4. Отрицательное число внутри последовательности столбцов лога («... 89 -12»)
    if _RE_NEG_TAIL.search(val):
        return True

    # 5. Голые цифры (без «+», пробелов, скобок, дефисов) в JSON / key=value техстроке
    #    без телефонного ключа (например, «"id": 12345678901» или «req=83123456789»)
    if val.isdigit() and ascii_line and not _RE_PHONE_KEY_LEFT.search(left_40):
        if _RE_JSON_KV_LEFT.search(left_40):
            return True
        if _RE_EQ_KV_LEFT.search(left_40):
            return True
        if _RE_LINE_EQ_KV.search(line) and (
            (start > 0 and text[start - 1] in '=:,([{/')
            or (end < len(text) and text[end] in ',;)]}/')
        ):
            return True

    # 6. Аномальные пробельные группировки без «+» и без подписи телефона
    if not val.startswith('+') and not _RE_PHONE_KEY_LEFT.search(left_40):
        if _RE_BAD_GROUP_3_3_5.match(val):
            return True
        if _RE_BAD_GROUP_4_4_3.match(val):
            return True
        if _RE_BAD_GROUP_1_3_3.match(val) and ascii_line and (
            _RE_LINE_EQ_KV.search(line) or _RE_LOG_TS.search(line)
        ):
            return True

    return False


# ---------------------------------------------------------------------------
# 2. Добор пропущенных телефонов (только на свободные участки текста)
# ---------------------------------------------------------------------------

# Сильная подпись телефона перед значением (для 10-значных и нестандартных пробелов)
_RE_PHONE_PROMPT = re.compile(
    r'(?i)(?<![A-Za-zА-Яа-яЁё])'
    r'(?:тел(?:ефон\w*)?\.?|моб(?:ильн\w*)?\.?|сот(?:ов\w*)?\.?|контакт\w*\s+номер\w*|'
    r'номер\w*\s+тел\w*\.?|номер\w*|позвон\w*|звон\w*|связ\w*|набер\w*|'
    r'phone|tel(?:ephone)?\.?|mob(?:ile)?\.?|whatsapp|telegram)'
    r'[^.\n!?]{0,28}\Z'
)

# Контекст телефона в документе (для продиктованных числительными 10/11-значных номеров)
_RE_DOC_PHONE_CTX = re.compile(
    r'(?i)(?<![A-Za-zА-Яа-яЁё])'
    r'(?:тел(?:ефон\w*)?|моб(?:ильн\w*)?|сот(?:ов\w*)?|позвон\w*|звон\w*|'
    r'набер\w*|перезвон\w*|контакт\w*|связ\w*|номер\w*|whatsapp|telegram|вайбер|viber|phone)'
)

# 10-значный российский мобильный номер формата «9XX XXX XX XX» (после подписи телефона)
_RE_RU10_SPACED = re.compile(
    r'(?<![\d+\-])'
    r'(9\d{2}[ \t\u00a0]+\d{3}[ \t\u00a0]+\d{2}[ \t\u00a0]+\d{2})'
    r'(?!\d)'
)

# 11-значный российский номер (+7 или 8) с нестандартными пробелами после явной подписи
# Например: «+7 (91 6) 123-4567», «+7  916 1 23 4567», «8 916 123 4567», «8916123 4567»
_RE_RU11_IRREG = re.compile(
    r'(?<![\dA-Za-zА-Яа-яЁё\-])'
    r'((?:\+7|8)[ \t\u00a0]*(?:\(\s*\d[\d \t\u00a0]{1,4}\)\s*)?[\d \t\u00a0\-]{6,18}\d)'
    r'(?![\dA-Za-zА-Яа-яЁё])'
)

# Словарь русских числительных для разбора продиктованных номеров телефона
_HUNDREDS = {
    'сто': 100, 'двести': 200, 'триста': 300, 'четыреста': 400,
    'пятьсот': 500, 'шестьсот': 600, 'семьсот': 700, 'восемьсот': 800, 'девятьсот': 900,
}
_TENS = {
    'двадцать': 20, 'тридцать': 30, 'сорок': 40, 'пятьдесят': 50,
    'шестьдесят': 60, 'семьдесят': 70, 'восемьдесят': 80, 'девяносто': 90,
}
_TEENS = {
    'десять': 10, 'одиннадцать': 11, 'двенадцать': 12, 'тринадцать': 13,
    'четырнадцать': 14, 'пятнадцать': 15, 'шестнадцать': 16,
    'семнадцать': 17, 'восемнадцать': 18, 'девятнадцать': 19,
}
_UNITS = {
    'один': 1, 'одна': 1, 'два': 2, 'две': 2, 'три': 3, 'четыре': 4,
    'пять': 5, 'шесть': 6, 'семь': 7, 'восемь': 8, 'девять': 9,
}
_ZEROS = {'ноль': 0, 'нуль': 0}

_ALL_SPOKEN_WORDS = frozenset(
    {'плюс'} | set(_HUNDREDS) | set(_TENS) | set(_TEENS) | set(_UNITS) | set(_ZEROS)
)

# Быстрый поиск потенциального начала продиктованного номера (минимум 6 слов-числительных подряд)
_RE_RU_WORD = re.compile(r'[А-Яа-яЁё]+')
_RE_MONEY_SCALE = re.compile(r'(?i)(?:тысяч|миллион|миллиард|рубл|копе|доллар|евро|процент|метров|грамм|килограмм)')


def _spoken_tokens_to_digits(words: list[str]) -> str | None:
    """Преобразует последовательность русских слов-числительных в строку цифр телефона."""
    i = 0
    n = len(words)
    if n == 0:
        return None
    out: list[str] = []

    # Необязательное «плюс» допустимо только в самом начале (например, «плюс семь ...»)
    if words[0] == 'плюс':
        if n < 2 or words[1] != 'семь':
            return None
        i = 1

    while i < n:
        w = words[i]
        if w == 'плюс':
            return None
        if w in _ZEROS:
            out.append('0')
            i += 1
            continue
        if w in _HUNDREDS:
            val = _HUNDREDS[w]
            i += 1
            if i < n and words[i] in _TEENS:
                val += _TEENS[words[i]]
                i += 1
            elif i < n and words[i] in _TENS:
                val += _TENS[words[i]]
                i += 1
                if i < n and words[i] in _UNITS:
                    val += _UNITS[words[i]]
                    i += 1
            elif i < n and words[i] in _UNITS:
                val += _UNITS[words[i]]
                i += 1
            out.append(f'{val:03d}')
            continue
        if w in _TENS:
            val = _TENS[w]
            i += 1
            if i < n and words[i] in _UNITS:
                val += _UNITS[words[i]]
                i += 1
            out.append(f'{val:02d}')
            continue
        if w in _TEENS:
            out.append(f'{_TEENS[w]:02d}')
            i += 1
            continue
        if w in _UNITS:
            out.append(str(_UNITS[w]))
            i += 1
            continue
        return None

    return ''.join(out)


def _valid_spoken_phone_digits(digits: str) -> bool:
    if len(digits) == 11 and digits[0] in ('7', '8') and digits[1] in ('9', '8', '4', '3'):
        return True
    if len(digits) == 10 and digits[0] in ('9', '8', '4', '3'):
        return True
    return False


def _find_spoken_phones(text: str) -> list[tuple[int, int]]:
    """Ищет продиктованные прописью 10/11-значные российские номера телефонов."""
    if not _RE_DOC_PHONE_CTX.search(text):
        return []

    # Собираем непрерывные цепочки слов-числительных, разделенных только пробелами/дефисами/запятыми
    runs: list[list[tuple[int, int, str]]] = []
    cur: list[tuple[int, int, str]] = []
    prev_end = -1

    for m in _RE_RU_WORD.finditer(text):
        w_low = m.group(0).lower()
        if w_low in _ALL_SPOKEN_WORDS:
            if cur:
                gap = text[prev_end:m.start()]
                if not re.fullmatch(r'[ \t\u00a0,\-–—]+', gap):
                    if len(cur) >= 6:
                        runs.append(cur)
                    cur = []
            cur.append((m.start(), m.end(), w_low))
            prev_end = m.end()
        else:
            if len(cur) >= 6:
                runs.append(cur)
            cur = []
            prev_end = -1
    if len(cur) >= 6:
        runs.append(cur)

    found: list[tuple[int, int]] = []
    for run in runs:
        s0 = run[0][0]
        e0 = run[-1][1]
        # Не берем суммы/количества, рядом с которыми есть «тысяч/миллион/рублей/...»
        vicinity = text[max(0, s0 - 20):min(len(text), e0 + 25)]
        if _RE_MONEY_SCALE.search(vicinity):
            continue
        words = [w for _, _, w in run]
        digits = _spoken_tokens_to_digits(words)
        if digits is not None and _valid_spoken_phone_digits(digits):
            found.append((s0, e0))
    return found


def _overlaps_any(start: int, end: int, intervals: list[tuple[int, int]]) -> bool:
    for a, b in intervals:
        if min(end, b) > max(start, a):
            return True
    return False


def _format_new_span(start: int, end: int, sample_span: Any) -> Any:
    if sample_span is None:
        return (start, end, TARGET_TYPE)
    n = len(sample_span)
    is_tuple = isinstance(sample_span, tuple)
    if n <= 3:
        return (start, end, TARGET_TYPE) if is_tuple else [start, end, TARGET_TYPE]
    if n == 4:
        vals = (start, end, TARGET_TYPE, 0.90)
        return vals if is_tuple else list(vals)
    vals = (start, end, TARGET_TYPE, 0.90, 'tc_phone')
    return vals if is_tuple else list(vals)


def apply(text: str, spans: list) -> list:
    """Правило последнего шага для ТЕЛЕФОН.

    1. Удаляет явно ложные срабатывания ТЕЛЕФОН (короткие числа без доб., git diff «+ N»,
       отрицательные числа и голые тех-ID в логах/JSON, аномальные группировки 3-3-5 и 4-4-3).
    2. Добирает пропущенные 10/11-значные номера после подписи телефона и продиктованные
       прописью российские номера на свободные (непересекающиеся) участки текста.
    Остальные 50 типов не изменяются.
    """
    if not text:
        return list(spans)

    sample_span = spans[0] if spans else None
    out = []
    for sp in spans:
        if len(sp) >= 3 and sp[2] == TARGET_TYPE:
            if _is_false_phone(text, sp[0], sp[1]):
                continue
        out.append(sp)

    occupied = [(s[0], s[1]) for s in out if len(s) >= 2]

    # Добор 1: 10-значные номера «9XX XXX XX XX» после явной подписи телефона
    for m in _RE_RU10_SPACED.finditer(text):
        a, b = m.start(1), m.end(1)
        if _overlaps_any(a, b, occupied):
            continue
        left_40 = text[max(0, a - 40):a]
        if _RE_PHONE_PROMPT.search(left_40):
            out.append(_format_new_span(a, b, sample_span))
            occupied.append((a, b))

    # Добор 2: 11-значные номера (+7 / 8) с нестандартными пробелами после явной подписи
    for m in _RE_RU11_IRREG.finditer(text):
        a, b = m.start(1), m.end(1)
        if _overlaps_any(a, b, occupied):
            continue
        val = m.group(1)
        digits = re.sub(r'\D', '', val)
        if len(digits) != 11 or digits[0] not in ('7', '8') or digits[1] not in ('9', '8', '4', '3'):
            continue
        if _RE_NEG_TAIL.search(val) or _RE_PLUS_SPACE.match(val):
            continue
        if _RE_BAD_GROUP_3_3_5.match(val) or _RE_BAD_GROUP_4_4_3.match(val):
            continue
        left_40 = text[max(0, a - 40):a]
        if _RE_PHONE_PROMPT.search(left_40):
            out.append(_format_new_span(a, b, sample_span))
            occupied.append((a, b))

    # Добор 3: продиктованные прописью 10/11-значные российские номера
    for a, b in _find_spoken_phones(text):
        if _overlaps_any(a, b, occupied):
            continue
        out.append(_format_new_span(a, b, sample_span))
        occupied.append((a, b))

    return out

# --- Параметры правила для реестра группы g5 ---
RULE_ID: str = 'phone'
GROUP: str = "g5"
STAGE: str = 'B20'
STAGE_STEP: int = 6
ORDER_IDX: int = 42
ENV_FLAG: str = 'PII_B20_PHONE'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '3ffdcb13d57f06d83389ecca325dd47a9968cf38d537e55904b44a833cdb8a96'
AFFECTED_TYPES: tuple[str, ...] = ('ТЕЛЕФОН',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b20:phone'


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
        a_in, b_in, typ_in = int(sp.start), int(sp.end), str(sp.type)
        if not (0 <= a_in < b_in <= text_len):
            continue
        key = (a_in, b_in, typ_in)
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

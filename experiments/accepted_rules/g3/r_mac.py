"""Правило постобработки для поля MAC.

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
"""Постобработка для класса MAC.

Три независимых компонента, выведенных из стандарта IEEE 802 (MAC-48):
- A (validate): снимает предсказания MAC, не соответствующие ни одной из пяти
  канонических 48-битных записей (hh:hh:hh:hh:hh:hh, hh-hh-hh-hh-hh-hh,
  hhhh.hhhh.hhhh, hh hh hh hh hh hh, hhhhhhhhhhhh) либо вырезанные из более
  длинной цепочки hex-октетов (отпечатки SHA/TLS, IPv6, обрезанные UUID).
- B (spaced): добавляет MAC на свободные места для записи из 6 пар hex-символов
  через пробел (единый регистр, есть цифра и буква a-f, не часть более длинного
  hex-дампа; чисто цифровой вариант допускается только при явной подписи MAC).
- C (compact_labeled): добавляет MAC на свободные места для слитной 12-значной
  hex-записи (единый регистр, есть цифра и буква a-f) только при однозначной
  подписи MAC/аппаратного/сетевого адреса в той же фразе слева.

Другие классы не изменяются; новые спаны не пересекают существующие.
"""

import re

_NORM = str.maketrans({
    '\u00a0': ' ', '\u202f': ' ', '\u205f': ' ',
    '\u2002': ' ', '\u2003': ' ', '\u2004': ' ', '\u2005': ' ',
    '\u2006': ' ', '\u2007': ' ', '\u2008': ' ', '\u2009': ' ', '\u200a': ' ',
    '\u2011': '-', '\u2013': '-', '\u2212': '-',
})

_HEX_CHARS = frozenset('0123456789abcdefABCDEF')

# Пять канонических форм 48-битного MAC-адреса
_RE_COLON = re.compile(r'^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$')
_RE_DASH = re.compile(r'^[0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5}$')
_RE_CISCO = re.compile(r'^[0-9a-fA-F]{4}(?:\.[0-9a-fA-F]{4}){2}$')
_RE_SPACE = re.compile(r'^[0-9a-fA-F]{2}(?: [0-9a-fA-F]{2}){5}$')
_RE_COMPACT = re.compile(r'^[0-9a-fA-F]{12}$')

# Проверка продолжения более длинной цепочки hex-октетов (SHA/TLS, IPv6, UUID)
_CONT_COLON_L = re.compile(r'(?:^|[^0-9A-Za-zА-Яа-яЁё_])(?:[0-9a-fA-F]{1,4}:|:)\Z')
_CONT_COLON_R = re.compile(r'^:(?:[0-9a-fA-F]{1,4}(?:$|[^0-9A-Za-zА-Яа-яЁё_])|:)')
_CONT_DASH_L = re.compile(r'(?:^|[^0-9A-Za-zА-Яа-яЁё_])[0-9a-fA-F]{2,8}-\Z')
_CONT_DASH_R = re.compile(r'^-[0-9a-fA-F]{2,8}(?:$|[^0-9A-Za-zА-Яа-яЁё_])')
_CONT_DOT_L = re.compile(r'[0-9a-fA-F]\.\Z')
_CONT_DOT_R = re.compile(r'^\.[0-9a-fA-F]')

# Кандидат B: 6 пар hex-символов через пробел
_SPACED_CAND = re.compile(
    r'(?<![0-9A-Za-zА-Яа-яЁё])([0-9a-fA-F]{2}(?: [0-9a-fA-F]{2}){5})(?![0-9A-Za-zА-Яа-яЁё])'
)
_EXT_BYTE_L = re.compile(r'(?:^|[^0-9A-Za-zА-Яа-яЁё])[0-9a-fA-F]{2} \Z')
_EXT_BYTE_R = re.compile(r'^ [0-9a-fA-F]{2}(?:$|[^0-9A-Za-zА-Яа-яЁё])')

# Кандидат C: слитная 12-значная hex-запись
_COMPACT_CAND = re.compile(
    r'(?<![0-9A-Za-zА-Яа-яЁё_-])([0-9a-fA-F]{12})(?![0-9A-Za-zА-Яа-яЁё_-])'
)

# Граница фразы при поиске подписи слева
_CLAUSE_SPLIT = re.compile(r'[\n\r;]|(?<=\D)\.\s+')

# Однозначная подпись MAC / аппаратного / сетевого адреса (без «голого» английского Mac)
_EXPLICIT_MAC_LABEL = re.compile(
    r'(?<![0-9A-Za-zА-Яа-яЁё])(?:'
    r'(?:mac|мас|мак)[-_ ]?(?:адрес\w*|addr(?:ess)?)'
    r'|(?:mac|мас|мак)\s*[:=]'
    r'|hwaddr|lladdr|bssid|ether(?:net)?\s+addr(?:ess)?'
    r'|phys(?:ical)?\s+addr(?:ess)?'
    r'|(?:физическ\w+|аппаратн\w+)\s+адрес\w*'
    r')(?![0-9A-Za-zА-Яа-яЁё])',
    re.I,
)

_NET_ADDR_LABEL = re.compile(
    r'(?<![0-9A-Za-zА-Яа-яЁё])(?:'
    r'сетев\w+\s+адрес\w*'
    r'|адрес\w*\s+(?:сетев\w+\s+(?:карт\w*|адаптер\w*|интерфейс\w*|оборудован\w*|устройств\w*)'
    r'|(?:wi-?fi|ethernet|bluetooth)\s*(?:адаптер\w*|модул\w*|интерфейс\w*)?)'
    r'|(?:сетев\w+\s+(?:карт\w*|адаптер\w*|интерфейс\w*)|маршрутизатор\w*|роутер\w*|коммутатор\w*)'
    r'[^.,;\n]{0,30}?(?:адрес\w*|идентификатор\w*)'
    r')(?![0-9A-Za-zА-Яа-яЁё])',
    re.I,
)

# Исключающие подписи других сущностей/идентификаторов в той же фразе
_CONFLICT_LABEL = re.compile(
    r'(?<![0-9A-Za-zА-Яа-яЁё])(?:'
    r'sha\d*|md5|hash|digest|checksum|fingerprint|отпечаток|thumbprint'
    r'|uuid|guid|commit|token|токен|password|пароль'
    r'|iban|swift|vin|инн|огрн|снилс|паспорт\w*|договор\w*|заказ\w*|артикул\w*'
    r')(?![0-9A-Za-zА-Яа-яЁё])',
    re.I,
)


def _is_uniform_hex_with_digit_and_letter(val: str) -> bool:
    has_digit = False
    has_upper = False
    has_lower = False
    for ch in val:
        if '0' <= ch <= '9':
            has_digit = True
        elif 'A' <= ch <= 'F':
            has_upper = True
        elif 'a' <= ch <= 'f':
            has_lower = True
    return has_digit and (has_upper != has_lower)


def _left_clause(norm_text: str, pos: int, max_len: int = 75) -> str:
    chunk = norm_text[max(0, pos - max_len):pos]
    parts = _CLAUSE_SPLIT.split(chunk)
    return parts[-1] if parts else ''


def is_valid_mac(norm_text: str, start: int, end: int) -> bool:
    """Проверяет, что span является каноническим 48-битным MAC-адресом,
    а не обрезком отпечатка SHA/TLS, IPv6, UUID или другого формата."""
    if not (0 <= start < end <= len(norm_text)):
        return False
    val = norm_text[start:end]
    # Не допускаем обрезки прямо внутри ASCII hex-последовательности
    if start > 0 and norm_text[start - 1] in _HEX_CHARS:
        return False
    if end < len(norm_text) and norm_text[end] in _HEX_CHARS:
        return False

    if _RE_COLON.match(val):
        left = norm_text[max(0, start - 6):start]
        right = norm_text[end:min(len(norm_text), end + 6)]
        if _CONT_COLON_L.search(left) or _CONT_COLON_R.match(right):
            return False
        return True
    if _RE_DASH.match(val):
        left = norm_text[max(0, start - 10):start]
        right = norm_text[end:min(len(norm_text), end + 10)]
        if _CONT_DASH_L.search(left) or _CONT_DASH_R.match(right):
            return False
        return True
    if _RE_CISCO.match(val):
        left = norm_text[max(0, start - 3):start]
        right = norm_text[end:min(len(norm_text), end + 3)]
        if _CONT_DOT_L.search(left) or _CONT_DOT_R.match(right):
            return False
        return True
    if _RE_SPACE.match(val):
        return True
    if _RE_COMPACT.match(val):
        return True
    return False


def _overlaps_any(s: int, e: int, spans: list[tuple[int, int, str]]) -> bool:
    for ps, pe, _ in spans:
        if ps < e and s < pe:
            return True
    return False


def apply_variant(
    text: str,
    spans: list[tuple[int, int, str]],
    variant: str = 'ABC',
) -> list[tuple[int, int, str]]:
    """Применяет выбранное подмножество компонентов ('A', 'AB', 'ABC')."""
    if not text:
        return list(spans)
    norm = text.translate(_NORM)
    out: list[tuple[int, int, str]] = []

    use_a = 'A' in variant
    use_b = 'B' in variant
    use_c = 'C' in variant

    # Компонент A: строгая проверка существующих MAC-спанов
    for s, e, t in spans:
        if use_a and t == 'MAC' and not is_valid_mac(norm, s, e):
            continue
        out.append((s, e, t))

    # Компонент B: 6 пар hex-символов через пробел на свободных местах
    if use_b:
        for m in _SPACED_CAND.finditer(norm):
            s, e = m.span(1)
            if _overlaps_any(s, e, out):
                continue
            if _EXT_BYTE_L.search(norm[max(0, s - 6):s]) or _EXT_BYTE_R.match(norm[e:min(len(norm), e + 6)]):
                continue
            val = m.group(1)
            if _is_uniform_hex_with_digit_and_letter(val):
                out.append((s, e, 'MAC'))
            elif all(ch.isdigit() or ch == ' ' for ch in val):
                clause = _left_clause(norm, s, max_len=75)
                if _EXPLICIT_MAC_LABEL.search(clause) and not _CONFLICT_LABEL.search(clause):
                    out.append((s, e, 'MAC'))

    # Компонент C: слитный 12-значный MAC только при однозначной подписи в той же фразе слева
    if use_c:
        for m in _COMPACT_CAND.finditer(norm):
            s, e = m.span(1)
            if _overlaps_any(s, e, out):
                continue
            val = m.group(1)
            if not _is_uniform_hex_with_digit_and_letter(val):
                continue
            clause = _left_clause(norm, s, max_len=75)
            if _CONFLICT_LABEL.search(clause):
                continue
            if _EXPLICIT_MAC_LABEL.search(clause) or _NET_ADDR_LABEL.search(clause):
                out.append((s, e, 'MAC'))

    out.sort(key=lambda x: (x[0], x[1], x[2]))
    return out


def apply(text: str, spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """Постобработка для MAC (компоненты A + B + C)."""
    return apply_variant(text, spans, variant='ABC')

# --- Подключение к общему контракту Span ---
RULE_ID: str = 'mac'
GROUP: str = "g3"
STAGE: str = 'B15'
STAGE_STEP: int = 7
ORDER_IDX: int = 28
ENV_FLAG: str = 'PII_B19_MAC'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '0a9f3ce6a4fbf9fe3e41cd1ef2a322541a074b2b428d882d89f78ee964384370'
AFFECTED_TYPES: tuple[str, ...] = ('MAC',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b19:mac'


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

"""Правило для поля ЭСП (номера электронных кошельков).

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
"""ЭСП: правила последнего шага по общей форме электронных средств платежа (кошельков).

Контракт: apply(text, spans) -> spans.
- Остальные 50 типов не изменяются, не удаляются и не сдвигаются.
- Новые ответы ЭСП добавляются на свободные для типа ЭСП интервалы по стандартным
  формам ЭСП и кошельков (200 XXXXXXXXXX, ЮMoney 41001..., WebMoney/Payeer с пробелами,
  Payeer P########, 13-значный XXX-XXXXXXXXXX / XXX XXXXXXXXXX с контекстом кошелька/ЭСП).
- Снимаются только явно ошибочные прописные ответы ЭСП (без цифр, без буквенного кода
  кошелька, короче 9 слов и без упоминания кошелька/ЭСП в контексте: БИК и фрагменты номеров).
- Работает без моделей и без сети, только на общих объяснимых правилах формы.
"""
import re
from typing import Iterable

TARGET_TYPE = 'ЭСП'

# ---------- Контекстные маркеры и защитные шаблоны ----------
_ESP_CTX_RE = re.compile(
    r'(?:\bк?эсп\b|\besp\b|электронн\w*\s+средств\w*\s+платеж\w*|кошел[её]к\w*|кошельк\w*|'
    r'юmoney|юмани|yoomoney|яндекс[.\s-]?деньг\w*|yandex[.\s-]?money|webmoney|вебмани|'
    r'payeer|пэйер|qiwi|киви|\bwallet\b|номэс|nom[ _]?es)',
    re.I,
)
_HTTP_LOG_LEFT_RE = re.compile(r'(?:HTTP/[12]\.\d\s*$|status\s*[:=]\s*$|code\s*[:=]\s*$)', re.I)
_DATE_RIGHT_RE = re.compile(r'^[ \t]+\d{4}[./-]\d\d[./-]\d\d\b')
_MASK_LEFT_RE = re.compile(r'[*xх•][ -]?$', re.I)
_MASK_RIGHT_RE = re.compile(r'^(?:[ -]?[*xх•]|[.-]\d)', re.I)
_WORD_RE = re.compile(r'[А-Яа-яЁёA-Za-z]+')
_LAT_PREFIX_WORD_RE = re.compile(r'^[A-Za-z]\s')

# ---------- Шаблоны стандартных форм ЭСП / кошельков ----------
# 1. E_P200_SPACE: формат ЭСП «200 XXXXXXXXXX» с пробелом (зеркало «200-XXXXXXXXXX» из finance.py)
_RE_P200_SPACE = re.compile(r'(?<![\d/+-])(?<!\d\.)200[ ]\d{10}(?!\d|[./-]\d)')

# 2. E_D3_D10_CTX: 13-значный ЭСП формата «XXX-XXXXXXXXXX» или «XXX XXXXXXXXXX» рядом с контекстом кошелька/ЭСП
_RE_D3_D10 = re.compile(r'(?<![\d/+-])(?<!\d\.)\d{3}[ -]\d{10}(?!\d|[./-]\d)')

# 3. E_YOOMONEY_41001: кошелек ЮMoney (41001 + 6..11 цифр, слитно или с пробелами/дефисами)
_RE_YOOMONEY = re.compile(r'(?<![\d/+-])(?<!\d\.)41001(?:[ -]?\d){6,11}(?!\d|[./-]\d)')

# 4. E_WM_SPACED: кошельки WebMoney (R/Z/E/P/U/B/G/K/X/W/T + 12 цифр группами по 4) и Payeer (P + 8-10 цифр группами)
_RE_WM_SPACED_12 = re.compile(r'(?<![A-Za-z0-9/-])([RZEPUBGKXWT][ ]\d{4}[ ]\d{4}[ ]\d{4})(?![\dA-Za-z]|[./-]\d)')
_RE_PAYEER_SPACED = re.compile(r'(?<![A-Za-z0-9/-])(P[ ]\d{4}[ ]\d{4}(?:[ ]\d{1,2})?)(?![\dA-Za-z]|[./-]\d)')

# 5. E_PAYEER_CTX: кошелек Payeer (P + 8..10 цифр слитно) рядом с контекстом кошелька/ЭСП
_RE_PAYEER_COMPACT = re.compile(r'(?<![A-Za-z0-9/-])(P\d{8,10})(?![\dA-Za-z]|[./-]\d)')


def _span_tuple(s) -> tuple[int, int, str]:
    if isinstance(s, (tuple, list)):
        return int(s[0]), int(s[1]), str(s[2])
    return int(s.start), int(s.end), str(s.type)


def _is_short_verbal_fp(text: str, a: int, b: int) -> bool:
    """E_DROP_SHORT_VERBAL: ложный прописной ответ ЭСП (0 цифр, без буквенного префикса, <= 8 слов, без контекста ЭСП)."""
    val = text[a:b]
    if any(c.isdigit() for c in val):
        return False
    if _LAT_PREFIX_WORD_RE.match(val):
        return False
    words = _WORD_RE.findall(val)
    if len(words) > 8:
        return False
    win = text[max(0, a - 120):min(len(text), b + 60)]
    if _ESP_CTX_RE.search(win):
        return False
    return True


def _find_p200_space(text: str) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for m in _RE_P200_SPACE.finditer(text):
        a, b = m.span()
        left = text[max(0, a - 32):a]
        right = text[b:min(len(text), b + 24)]
        if _HTTP_LOG_LEFT_RE.search(left) or _DATE_RIGHT_RE.match(right):
            continue
        if _MASK_LEFT_RE.search(left) or _MASK_RIGHT_RE.match(right):
            continue
        out.append((a, b))
    return out


def _find_d3_d10_ctx(text: str) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for m in _RE_D3_D10.finditer(text):
        a, b = m.span()
        left = text[max(0, a - 32):a]
        right = text[b:min(len(text), b + 24)]
        if _HTTP_LOG_LEFT_RE.search(left) or _DATE_RIGHT_RE.match(right):
            continue
        if _MASK_LEFT_RE.search(left) or _MASK_RIGHT_RE.match(right):
            continue
        win = text[max(0, a - 220):min(len(text), b + 80)]
        if _ESP_CTX_RE.search(win):
            out.append((a, b))
    return out


def _find_yoomoney(text: str) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for m in _RE_YOOMONEY.finditer(text):
        a, b = m.span()
        left = text[max(0, a - 32):a]
        right = text[b:min(len(text), b + 24)]
        if _MASK_LEFT_RE.search(left) or _MASK_RIGHT_RE.match(right):
            continue
        # Не вырезаем префикс из более длинного числа с пробелами
        if re.match(r'^[ -]\d', right):
            continue
        out.append((a, b))
    return out


def _find_wm_spaced(text: str) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for rx in (_RE_WM_SPACED_12, _RE_PAYEER_SPACED):
        for m in rx.finditer(text):
            a, b = m.span(1)
            right = text[b:min(len(text), b + 12)]
            if re.match(r'^[ ]\d', right):
                continue
            out.append((a, b))
    return out


def _find_payeer_ctx(text: str) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for m in _RE_PAYEER_COMPACT.finditer(text):
        a, b = m.span(1)
        win = text[max(0, a - 220):min(len(text), b + 80)]
        if _ESP_CTX_RE.search(win):
            out.append((a, b))
    return out


ALL_RULES = (
    'E_P200_SPACE',
    'E_D3_D10_CTX',
    'E_YOOMONEY_41001',
    'E_WM_SPACED',
    'E_PAYEER_CTX',
    'E_DROP_SHORT_VERBAL',
)
DEFAULT_RULES = ALL_RULES


def apply(text: str, spans: list, *, enabled: Iterable[str] | None = None) -> list:
    """Добирает пропущенные ЭСП по стандартным формам и снимает короткие ложные прописные ЭСП.
    Остальные 50 типов не изменяются.
    """
    active = tuple(DEFAULT_RULES if enabled is None else enabled)
    drop_verbal = 'E_DROP_SHORT_VERBAL' in active

    out: list = []
    occupied_esp: list[tuple[int, int]] = []

    for s in spans:
        a, b, t = _span_tuple(s)
        if t == TARGET_TYPE and drop_verbal and _is_short_verbal_fp(text, a, b):
            continue
        out.append(s)
        if t == TARGET_TYPE:
            occupied_esp.append((a, b))

    candidates: list[tuple[int, int, int]] = []
    if 'E_P200_SPACE' in active:
        for a, b in _find_p200_space(text):
            candidates.append((1, a, b))
    if 'E_YOOMONEY_41001' in active:
        for a, b in _find_yoomoney(text):
            candidates.append((2, a, b))
    if 'E_WM_SPACED' in active:
        for a, b in _find_wm_spaced(text):
            candidates.append((3, a, b))
    if 'E_PAYEER_CTX' in active:
        for a, b in _find_payeer_ctx(text):
            candidates.append((4, a, b))
    if 'E_D3_D10_CTX' in active:
        for a, b in _find_d3_d10_ctx(text):
            candidates.append((5, a, b))

    if not candidates:
        return out

    candidates.sort(key=lambda x: (x[0], -(x[2] - x[1]), x[1]))
    for _, a, b in candidates:
        if not (0 <= a < b <= len(text)):
            continue
        if any(max(a, os_) < min(b, oe_) for os_, oe_ in occupied_esp):
            continue
        occupied_esp.append((a, b))
        out.append((int(a), int(b), TARGET_TYPE))

    return out

# --- Параметры правила для реестра группы g5 ---
RULE_ID: str = 'esp'
GROUP: str = "g5"
STAGE: str = 'B20'
STAGE_STEP: int = 7
ORDER_IDX: int = 43
ENV_FLAG: str = 'PII_B20_ESP'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '9826a88f010f7453d11f5ed91fb60f6881ebf96f9dc64c926475a563ade96344'
AFFECTED_TYPES: tuple[str, ...] = ('ЭСП',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b20:esp'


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

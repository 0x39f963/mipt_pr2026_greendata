"""Правило ОРГАНИЗАЦИЯ-FP группы reserve: снимает лишние ответы ОРГАНИЗАЦИЯ.

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети.
Признаки снятия (L, F, S) описаны в функциях ниже.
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
"""ОРГАНИЗАЦИЯ-FP: правила последнего шага против лишних ответов ОРГАНИЗАЦИЯ (поверх базовых правил ОРГАНИЗАЦИЯ и БАНК).

Span: (start, end, type, ...); прочие поля сохраняются. Только стандартная библиотека, без моделей и сети.

L  lower   Ответ ОРГАНИЗАЦИЯ, у которого каждое слово начинается со строчной буквы, снимается: название организации
           пишется с большой буквы или в кавычках, а строчные слова — нарицательные («поставщик», «отдел продаж»).
           Не трогаются строчные записи с кавычками, ОПФ (ооо, ао ...) или знаками составного бренда (- . &):
           так пишут настоящие названия в переписке (ооо «ромашка», ozon.ru).
           Дополняет базовое правило ОРГАНИЗАЦИЯ (одно латинское слово со строчной), кириллицу и несколько слов оно не брало.
F  finbank Ответ ОРГАНИЗАЦИЯ с организационно-правовой формой (АО, ПАО, ООО, КБ ...) и корнем «кредит» в названии
           (кредитная организация по 395-1 — это банк: «Кредит Урал», «Кредитный дом») становится БАНК;
           корни «финанс», «капитал», «инвест» не берутся: так называют и небанковские компании;
           если на месте уже есть БАНК, ОРГАНИЗАЦИЯ просто снимается. Дополняет базовое правило ОРГАНИЗАЦИЯ (слово «банк» в названии).
S  chain   Ответ ОРГАНИЗАЦИЯ в кавычках сразу после слова «сеть»/«платформа» (сеть «…», платформа «…») снимается:
           это название торговой марки (сети точек, площадки), а не наименование организации.
"""

import re

ORG = 'ОРГАНИЗАЦИЯ'
BANK = 'БАНК'
RE_OPF = re.compile(r'(?<![А-ЯЁA-Z])(?:ООО|ОАО|ЗАО|ПАО|НАО|АО|НКО|АКБ|КБ)(?![А-ЯЁA-Z])')
RE_FIN = re.compile(r'(?i)кредит')
RE_LOW_KEEP = re.compile(r'(?i)[«»"„“”\-.&]|(?<!\w)(?:ооо|оао|зао|пао|нао|ао|ип)(?!\w)')
RE_LETTER = re.compile(r'[^\W\d_]')
QUOTES = '«»"„“”'
RE_CHAIN_LEFT = re.compile(r'(?i)(?<![\w-])(?:сет(?:ь|и|ью|ей|ям|ями|ях)|платформ(?:а|ы|е|у|ой|ам|ами|ах)?)\s*[«"„“]?\s*$')


def _overlap(a, b):
    return a[0] < b[1] and b[0] < a[1]


def is_lower(v):
    """L: каждое слово с буквой начинается со строчной буквы."""
    ws = [w for w in v.split() if RE_LETTER.search(w)]
    if not ws or RE_LOW_KEEP.search(v):
        return False
    return all(RE_LETTER.search(w).group(0).islower() for w in ws)


def is_finbank(v):
    """F: ОПФ и банковский корень в одном ответе."""
    return bool(RE_OPF.search(v)) and bool(RE_FIN.search(v))


def is_chain(text, s):
    """S: ответ в кавычках, перед открывающей кавычкой слово «сеть»/«платформа»."""
    a, b = s[0], s[1]
    v = text[a:b]
    if v[:1] in QUOTES:
        qa = a
    elif a > 0 and text[a - 1] in QUOTES:
        qa = a - 1
    else:
        return False
    closed = v[-1:] in QUOTES or text[b:b + 1] in QUOTES
    if not closed:
        return False
    return bool(RE_CHAIN_LEFT.search(text[max(0, qa - 20):qa + 1]))


def apply(text, spans, enabled=('L', 'F', 'S')):
    enabled = set(enabled)
    spans = [tuple(s) for s in spans]
    out = []
    for s in spans:
        if s[2] != ORG:
            out.append(s)
            continue
        v = text[s[0]:s[1]]
        if 'L' in enabled and is_lower(v):
            continue
        if 'S' in enabled and is_chain(text, s):
            continue
        if 'F' in enabled and is_finbank(v):
            if not any(x[2] == BANK and _overlap(x, s) for x in spans):
                out.append((s[0], s[1], BANK, *s[3:]))
            continue
        out.append(s)
    return out

# --- Паспорт правила для реестра группы reserve ---
RULE_ID: str = 'organization_fp'
GROUP: str = "reserve"
STAGE: str = "RESERVE"
STAGE_STEP: int = 1
ORDER_IDX: int = 56
ENV_FLAG: str = 'PII_RESERVE_ORGANIZATION_FP'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '70ff77f5a6f0d74b03044686bc60254ec52443cf7eddb058a861521fa870695c'
AFFECTED_TYPES: tuple[str, ...] = ('ОРГАНИЗАЦИЯ', 'БАНК')
VENDORED_DEPS: tuple[tuple[str, str], ...] = ()
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'reserve:organization_fp'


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

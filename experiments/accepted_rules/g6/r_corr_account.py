"""Правило добора пропущенных ответов для поля КОРР_СЧЕТ (корреспондентский счет банка).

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
"""КОРР_СЧЕТ: строгое однотиповое правило по форме значения для корреспондентского счета банка РФ.

Без моделей, сети и подгонки под набор данных.

Обоснование по стандарту (Положение Банка России № 809-П, классы GreenData):
- Корреспондентский счет банка РФ — 20-значный цифровой номер, начинающийся с
  балансового счета 2-го порядка `30101` (корреспондентские счета кредитных
  организаций в Банке России) или иных корреспондентских счетов `30102`, `30103`,
  `30109`, `30110`, `30111`, `30114`, `30122`, `30123` (тот же набор префиксов,
  что в штатном детекторе `pii/rules/finance.py`).
- В штатном детекторе `pii/rules/finance.py` шаблон `ACCOUNT` допускает разделители
  `[ .-]` только после первых пяти цифр, поэтому пропускает печатную запись 20-значного
  счета с разделителем внутри первых пяти цифр:
  1) пять групп по 4 цифры (`3010 1810 4000 0000 0225`, также через `-` или `.`);
  2) балансовую группировку `3-2-...` (`301 01 810 4 0000 0000225` или
     `301 01 810 4 00000000225`, также через `-` или `.`).

Инварианты строгого правила формы:
- Ни один существующий спан (ни `КОРР_СЧЕТ`, ни любой из остальных 50 типов, включая
  `КАРТА_PAN`, `СЧЕТ`, `РАСЧЕТНЫЙ_СЧЕТ`) никогда не удаляется, не изменяется и не
  переставляется.
- Новый спан `КОРР_СЧЕТ` добавляется строго на свободный интервал (при любом
  пересечении с любым существующим спаном любого типа кандидат пропускается).
"""

import re

TARGET = "КОРР_СЧЕТ"

# Сохраняющая 1-к-1 смещения нормализация пробелов и тире (как в pii/rules/core.py)
_NORMALIZE = str.maketrans({
    **dict.fromkeys("\u00a0\u202f\u205f" + "".join(map(chr, range(0x2002, 0x200b))), " "),
    **dict.fromkeys("\u2011\u2013\u2212", "-"),
})

# 20-значный корреспондентский счет с единообразным разделителем внутри первых 5 цифр:
# 1) 4-4-4-4-4 (пять четверок цифр): 3010 1810 4000 0000 0225
_CORR_4X5 = re.compile(
    r"(?<![\w+])301(?:"
    r"0([ .-])[1239]\d{3}\1\d{4}\1\d{4}\1\d{4}|"
    r"1([ .-])[014]\d{3}\2\d{4}\2\d{4}\2\d{4}|"
    r"2([ .-])[23]\d{3}\3\d{4}\3\d{4}\3\d{4}"
    r")(?![\w])"
)

# 2) 3-2-3-1-4-7 или 3-2-3-1-11 (балансовый счет 1-го и 2-го порядка раздельно)
_CORR_3_2 = re.compile(
    r"(?<![\w+])301([ .-])(?:0[1239]|1[014]|2[23])"
    r"(?:\1\d{3}\1\d\1\d{4}\1\d{7}|\1\d{3}\1\d\1\d{11})(?![\w])"
)

# Служебные подписи слева (версия, сборка, релиз — как в pii/rules/core.py)
_SERVICE_LEFT = re.compile(
    r"(?<!\w)(?:верси\w*(?: (?:по|программы|приложения|прошивки))?|сборк\w*|релиз\w*|"
    r"v|ver|version|build)[\s\"'«»:№#=.,*()–—-]{0,12}\Z",
    re.I,
)


def _unpack(span):
    if hasattr(span, "start"):
        return span.start, span.end, span.type
    return span[0], span[1], span[2]


def _make_span(template, start: int, end: int, kind: str):
    if template is not None and hasattr(template, "start"):
        return type(template)(start, end, kind)
    return (start, end, kind)


def _overlaps(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return a_start < b_end and b_start < a_end


def _find_candidates(text: str) -> list[tuple[int, int]]:
    norm = text.translate(_NORMALIZE)
    found: list[tuple[int, int]] = []
    seen: set[tuple[int, int]] = set()
    for rx in (_CORR_4X5, _CORR_3_2):
        for m in rx.finditer(norm):
            s, e = m.span()
            if (s, e) in seen:
                continue
            left = norm[max(0, s - 64):s]
            if _SERVICE_LEFT.search(left):
                continue
            seen.add((s, e))
            found.append((s, e))
    found.sort()
    return found


def apply(
    text: str,
    spans: list[tuple[int, int, str]],
) -> list[tuple[int, int, str]]:
    """Добирает 20-значные КОРР_СЧЕТ строго на свободные (непересекающиеся) интервалы.

    Существующие спаны любого типа (включая КАРТА_PAN и КОРР_СЧЕТ) не удаляются,
    не изменяются и не переставляются. Кандидат, пересекающийся с любым
    существующим или уже добавленным спаном, пропускается.
    """
    if not text:
        return list(spans)

    candidates = _find_candidates(text)
    if not candidates:
        return list(spans)

    occupied: list[tuple[int, int]] = []
    for sp in spans:
        ps, pe, _ = _unpack(sp)
        occupied.append((ps, pe))

    added: list[tuple[int, int]] = []
    for s, e in candidates:
        if any(_overlaps(s, e, ps, pe) for ps, pe in occupied):
            continue
        added.append((s, e))
        occupied.append((s, e))

    if not added:
        return list(spans)

    template = spans[0] if spans else None
    added_spans = [_make_span(template, s, e, TARGET) for s, e in added]

    # Вставляем новые КОРР_СЧЕТ по порядку координат, не переставляя существующие спаны
    result = []
    add_idx = 0
    n_add = len(added_spans)
    for sp in spans:
        ps, pe, pt = _unpack(sp)
        while add_idx < n_add and (added[add_idx][0], added[add_idx][1], TARGET) <= (ps, pe, pt):
            result.append(added_spans[add_idx])
            add_idx += 1
        result.append(sp)
    if add_idx < n_add:
        result.extend(added_spans[add_idx:])
    return result


# --- Параметры правила для реестра группы g6 ---
RULE_ID: str = "corr_account"
GROUP: str = "g6"
STAGE: str = "B23"
STAGE_STEP: int = 1
ORDER_IDX: int = 47
ENV_FLAG: str = "PII_B23_CORR_ACCOUNT"
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = "0494061c31fafc58dc8eb009019bfd5b8d2eb9fe86f4469199d495a66665088f"
AFFECTED_TYPES: tuple[str, ...] = ("КОРР_СЧЕТ",)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = "b23:corr_account"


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

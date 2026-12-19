"""Правило R2: необязательная правка границ ГОРОД и МЕСТОПОЛОЖЕНИЕ в конце конвейера (по умолчанию выключена).

Что делает:
- у ГОРОД сдвигает начало влево через цепочку маркеров населённого пункта («г.», «город», «пос.» и т. п.)
  в пределах строки, если новая граница не задевает соседнюю находку;
- у МЕСТОПОЛОЖЕНИЕ добавляет маркер региона («Респ.»/«Республика») слева и точку сокращения
  справа («обл.»/«респ.»/«р-н.» и т. п.), без пересечения с соседями;
- ответы не добавляются и не удаляются, остальные типы и уверенности/источники сохраняются.
"""
from __future__ import annotations

import re
from dataclasses import replace

from pii.contracts import Span

# Маркеры типа населенного пункта перед названием (входят в ГОРОД по примеру заказчика «г. ...»).
CITY_MARKERS = frozenset({
    "г", "гор", "город", "п", "пос", "поселок", "посёлок", "пгт", "с", "село", "д", "дер", "деревня",
    "ст", "ст-ца", "станица", "рп", "р.п", "х", "хутор", "аул", "нп", "н.п", "к", "сл", "мкр",
})
# Маркеры региона перед названием (входят в МЕСТОПОЛОЖЕНИЕ: «Респ. ...»).
REGION_PREFIX = frozenset({"респ", "республика"})
# Сокращения, у которых точка - часть слова («обл.»), а не знак препинания после значения.
ABBR_WITH_DOT = frozenset({"обл", "респ", "р-н", "г", "пос", "дер", "ст", "ао"})

_LEFT_TOKEN = re.compile(r"([^\W\d_][\w\-]*(?:\.[^\W\d_]+)?)(\.?)([ \t\u00a0]*)\Z")
_PAREN_ABBR = re.compile(r"^[ \t\u00a0]?\([^\W\d_]{2,8}\.\)")
_PASSPORT_TAIL = re.compile(
    r"^[ \t\u00a0]+в[ \t\u00a0]+(?:[^\W\d_][\w\-]*[ \t\u00a0]+){1,2}"
    r"(?:(?:" + "|".join(sorted((re.escape(m) for m in CITY_MARKERS), key=len, reverse=True)) + r")\.?[ \t\u00a0]*)+"
    r"[^\W\d_][\w]*(?:-[^\W\d_][\w]*)*",
    re.IGNORECASE,
)


def extend_left(text: str, start: int, markers: frozenset[str], max_chain: int = 3) -> int:
    """Сдвигает начало влево через цепочку маркеров («г. п. », «город »), не переходя строку."""
    pos = start
    for _ in range(max_chain):
        window = text[max(0, pos - 24):pos]
        m = _LEFT_TOKEN.search(window)
        if not m:
            break
        tok, dot, sp = m.group(1), m.group(2), m.group(3)
        if tok.lower() not in markers:
            break
        if not dot and not sp:  # «гМосква» - не маркер
            break
        tok_start = pos - len(window) + m.start(1)
        if tok_start > 0 and (text[tok_start - 1].isalnum() or text[tok_start - 1] in "-_"):
            break
        pos = tok_start
    return pos


def extend_abbr_dot(text: str, start: int, end: int) -> int:
    """Добавляет точку сокращения в конце («... обл» -> «... обл.»)."""
    if end < len(text) and text[end] == ".":
        m = re.search(r"([^\W\d_][\w\-]*)$", text[start:end])
        if m and m.group(1).lower() in ABBR_WITH_DOT:
            return end + 1
    return end


def _overlaps(a: int, b: int, spans, skip_idx: int) -> bool:
    return any(i != skip_idx and min(b, s[1]) > max(a, s[0]) for i, s in enumerate(spans))


def fix_bounds(
    text: str,
    spans: list,
    *,
    city_paren: bool = False,
    passport_tail: bool = False,
    location: bool = True,
    city: bool = True,
) -> list:
    """Правит границы ответов ГОРОД, МЕСТОПОЛОЖЕНИЕ и (по флагу) ПАСПОРТ_КЕМ_ВЫДАН.

    spans: список [start, end, type, ...]; хвост элемента (балл, источник) сохраняется.
    Другие типы не меняются. Ответы не добавляются и не удаляются. Если новая граница
    задевает соседний ответ, правка этого ответа отменяется (сущности не пересекаются).
    """
    out = [list(s) for s in spans]
    for i, s in enumerate(out):
        a, b, t = s[0], s[1], s[2]
        na, nb = a, b
        if t == "ГОРОД" and city:
            na = extend_left(text, a, CITY_MARKERS)
            if city_paren:
                m = _PAREN_ABBR.match(text[b:])
                if m:
                    nb = b + m.end()
        elif t == "МЕСТОПОЛОЖЕНИЕ" and location:
            na = extend_left(text, a, REGION_PREFIX, max_chain=1)
            nb = extend_abbr_dot(text, na, b)
        elif t == "ПАСПОРТ_КЕМ_ВЫДАН" and passport_tail:
            m = _PASSPORT_TAIL.match(text[b:])
            if m:
                nb = b + m.end()
        if (na, nb) != (a, b) and 0 <= na < nb <= len(text) and not _overlaps(na, nb, out, i):
            s[0], s[1] = na, nb
    return [type(sp)(s) if isinstance(sp, tuple) else s for sp, s in zip(spans, out)]


def apply(text: str, found: list[Span]) -> list[Span]:
    """Применяет правку границ ГОРОД и МЕСТОПОЛОЖЕНИЕ к списку Span конвейера."""
    if not found:
        return []
    triples = [(s.start, s.end, s.type) for s in found]
    fixed = fix_bounds(text, triples)
    out: list[Span] = []
    for span, (na, nb, _) in zip(found, fixed, strict=True):
        if na == span.start and nb == span.end:
            out.append(span)
        else:
            out.append(replace(span, start=na, end=nb))
    return out

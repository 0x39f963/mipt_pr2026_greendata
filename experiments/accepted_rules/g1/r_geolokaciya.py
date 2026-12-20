"""Правило для поля ГЕОЛОКАЦИЯ (координаты).

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети.
"""
from __future__ import annotations

import re
from typing import Sequence

from pii.contracts import Span

RULE_ID = "ГЕОЛОКАЦИЯ"
GROUP = "g1"
ORDER_IDX = 3
ENV_FLAG = "PII_B19_GEOLOKACIYA"
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256 = "c4b560baa5e36f8d02e11ebe441dada1dcb2d3471688f9edea202bdd5984845f"
AFFECTED_TYPES: tuple[str, ...] = ("ГЕОЛОКАЦИЯ",)

T = 'ГЕОЛОКАЦИЯ'

_NUM = r'-?\d{1,3}[.]\d{1,8}'
_HEMI = re.compile(
    r'(?<![\w.,-])'
    r'(?P<lat>' + _NUM + r')\s?°?\s?(?P<ns>[NSСЮ])'
    r'\s?[,;]\s?'
    r'(?P<lon>' + _NUM + r')\s?°?\s?(?P<ew>[EWВЗ])'
    r'(?![\w])'
)
_INTLIST = re.compile(r'\d+(?:,\d+){3,}')


def _get(s):
    if hasattr(s, 'start'):
        return s.start, s.end, s.type
    return s[0], s[1], s[2]


def find_hemi(text):
    out = []
    for m in _HEMI.finditer(text):
        try:
            la, lo = abs(float(m.group('lat'))), abs(float(m.group('lon')))
        except ValueError:
            continue
        if la > 90 or lo > 180:
            continue
        out.append((m.start(), m.end()))
    return out


def rule_hemi(text, spans):
    occ = [_get(s)[:2] for s in spans]
    add = []
    for a, b in find_hemi(text):
        if any(min(b, y) > max(a, x) for x, y in occ):
            continue
        if spans and hasattr(spans[0], 'start'):
            add.append(type(spans[0])(a, b, T))
        else:
            add.append([a, b, T, 0.9, 'tc_geo:hemi'])
        occ.append((a, b))
    return list(spans) + add


def rule_intlist(text, spans):
    out = []
    for s in spans:
        a, b, t = _get(s)
        if t == T and _INTLIST.fullmatch(text[a:b]):
            continue
        out.append(s)
    return out


def apply(text, spans, names=('hemi', 'intlist')):
    if 'intlist' in names:
        spans = rule_intlist(text, spans)
    if 'hemi' in names:
        spans = rule_hemi(text, spans)
    return spans


def apply_spans(text: str, spans: Sequence[Span]) -> list[Span]:
    """Применяет правило ГЕОЛОКАЦИЯ (intlist + hemi) к списку Span."""
    text_len = len(text)
    if text_len == 0:
        return []
    raw_in = [[s.start, s.end, s.type, s.confidence, s.source] for s in spans if 0 <= s.start < s.end <= text_len]
    raw_out = apply(text, raw_in)
    out: list[Span] = []
    for item in raw_out:
        a, b, typ = int(item[0]), int(item[1]), str(item[2])
        if not (0 <= a < b <= text_len):
            continue
        conf = float(item[3]) if len(item) >= 4 else 0.9
        src = str(item[4]) if len(item) >= 5 else "tc_geo:hemi"
        out.append(Span(a, b, typ, conf, src))
    return out

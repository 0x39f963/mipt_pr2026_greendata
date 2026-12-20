"""Правило для поля УЛИЦА.

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети.
"""
from __future__ import annotations

import re
from typing import Sequence

from pii.contracts import Span

RULE_ID = "УЛИЦА"
GROUP = "g1"
ORDER_IDX = 9
ENV_FLAG = "PII_B19_ULICA"
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256 = "b2a1d59e845f81e967d9da7cd50b24276236eee92f7d84cdb429163ee552eeaa"
AFFECTED_TYPES: tuple[str, ...] = ("УЛИЦА",)

T = 'УЛИЦА'
_ULICA = r'улиц(?:а|ы|е|у|ей|ею)'
_FULL = (
    r'проспект\w{0,3}|переул\w{1,4}|бульвар\w{0,3}|набережн\w{1,4}|шоссе|площад\w{1,4}'
    r'|проезд\w{0,3}|тупик\w{0,3}|алле\w{1,3}'
)
_LEFT = re.compile(r'(?i)(?<![\w\-])(' + _ULICA + r')[ \t\u00a0]+\Z')
_LEFT_FULL = re.compile(r'(?i)(?<![\w\-])(' + _ULICA + '|' + _FULL + r')[ \t\u00a0]+\Z')


def _overlaps(a, b, spans, skip):
    return any(i != skip and min(b, s[1]) > max(a, s[0]) for i, s in enumerate(spans))


def apply(text, spans, *, use_marker=True, full_markers=False, use_edge=True):
    out = [list(s) for s in spans]
    if use_edge:
        def cut(s):
            a, b = s[0], s[1]
            return (a > 0 and text[a - 1].isalpha()) or (b < len(text) and text[b].isalpha())
        out = [s for s in out if not (s[2] == T and cut(s))]
    if use_marker:
        rx = _LEFT_FULL if full_markers else _LEFT
        for i, s in enumerate(out):
            if s[2] != T:
                continue
            a = s[0]
            w = text[max(0, a - 16):a]
            m = rx.search(w)
            if not m:
                continue
            na = a - len(w) + m.start(1)
            if not _overlaps(na, s[1], out, i):
                s[0] = na
    out.sort(key=lambda x: (x[0], x[1]))
    return out


def apply_spans(text: str, spans: Sequence[Span]) -> list[Span]:
    """Применяет правило УЛИЦА (use_edge=True, use_marker=True, full_markers=False) к списку Span."""
    text_len = len(text)
    if text_len == 0:
        return []
    raw_in = [
        [s.start, s.end, s.type, s.confidence, s.source, s.start, s.end]
        for s in spans
        if 0 <= s.start < s.end <= text_len
    ]
    raw_out = apply(text, raw_in)
    out: list[Span] = []
    for item in raw_out:
        a, b, typ = int(item[0]), int(item[1]), str(item[2])
        if not (0 <= a < b <= text_len):
            continue
        conf = float(item[3])
        src = str(item[4]) if (a, b) == (item[5], item[6]) else "tc_ulica:marker"
        out.append(Span(a, b, typ, conf, src))
    return out

"""Правило для поля VIN: 17 знаков без I, O, Q, с буквами и цифрами.

Опирается на подпись VIN, «вин» или «кузов» перед номером и на повтор уже найденного номера.
Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети.
"""
from __future__ import annotations

import re
from typing import Sequence

from pii.contracts import Span

RULE_ID = "VIN"
GROUP = "g1"
ORDER_IDX = 4
ENV_FLAG = "PII_B19_VIN"
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256 = "dd16e9335ceac3113172ee4e4761504648f5371b1adffdc70cf713bbf723e14f"
AFFECTED_TYPES: tuple[str, ...] = ("VIN",)

TOKEN = re.compile(
    r'(?<![0-9A-Za-zА-Яа-яЁё])'
    r'(?=[A-HJ-NPR-Za-hj-npr-z0-9]*[0-9])'
    r'(?=[A-HJ-NPR-Za-hj-npr-z0-9]*[A-HJ-NPR-Za-hj-npr-z])'
    r'[A-HJ-NPR-Za-hj-npr-z0-9]{17}'
    r'(?![0-9A-Za-zА-Яа-яЁё])'
)
LABEL = re.compile(r'(?i)(?<![0-9A-Za-zА-Яа-яЁё])(?:vin|вин|кузов\w*)(?![0-9A-Za-zА-Яа-яЁё])[^\n\d]{0,30}\Z')
T = 'VIN'


def _iou(a, b):
    i = max(0, min(a[1], b[1]) - max(a[0], b[0]))
    u = max(a[1], b[1]) - min(a[0], b[0])
    return i / u if u else 0.0


def _labeled(text, s):
    return LABEL.search(text[max(0, s - 40):s]) is not None


def apply(text, spans, *, use_label=True, use_extend=True, use_repeat=True):
    spans = [list(x) for x in spans]
    known = {text[x[0]:x[1]] for x in spans if x[2] == T} if use_repeat else set()
    for m in TOKEN.finditer(text):
        s, e = m.start(), m.end()
        tok = m.group(0)
        if tok != tok.upper() and tok != tok.lower():
            continue
        vins = [x for x in spans if x[2] == T and x[0] < e and x[1] > s]
        if any(_iou((s, e), x) >= 0.5 for x in vins):
            continue
        if use_extend and vins and all(x[0] >= s and x[1] <= e for x in vins):
            spans = [x for x in spans if not (x[2] == T and x[0] >= s and x[1] <= e)]
            spans.append([s, e, T, 1.0, 'tc_vin:extend'])
            continue
        if any(x[2] != T and x[0] <= s and x[1] >= e and (x[1] - x[0]) > (e - s) for x in spans):
            continue
        if use_repeat and tok in known and not any(x[0] < e and x[1] > s for x in spans):
            spans.append([s, e, T, 1.0, 'tc_vin:repeat'])
            continue
        if use_label and tok == tok.upper() and _labeled(text, s):
            spans = [x for x in spans if not (x[0] < e and x[1] > s)]
            spans.append([s, e, T, 1.0, 'tc_vin:label'])
    spans.sort(key=lambda x: (x[0], x[1]))
    return spans


def apply_spans(text: str, spans: Sequence[Span]) -> list[Span]:
    """Применяет правило VIN (label + extend + repeat) к списку Span."""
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
        conf = float(item[3]) if len(item) >= 4 else 1.0
        src = str(item[4]) if len(item) >= 5 else "tc_vin"
        out.append(Span(a, b, typ, conf, src))
    return out

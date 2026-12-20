"""Правило для поля ДОМ_КВАРТИРА.

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети.
"""
from __future__ import annotations

import re
from dataclasses import is_dataclass, replace
from typing import Any, Sequence

from pii.contracts import Span

RULE_ID = "ДОМ_КВАРТИРА"
GROUP = "g1"
ORDER_IDX = 8
ENV_FLAG = "PII_B19_DOM_KVARTIRA"
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256 = "639616ef8a6cf545b544401ae1e2deeb003b776a4720deadc66b6efd609f0b31"
AFFECTED_TYPES: tuple[str, ...] = ("ДОМ_КВАРТИРА",)

TARGET = 'ДОМ_КВАРТИРА'

_LEADING_STRIP = ' \t\xa0/,;:—–-•·"\'«»([{'
_TRAILING_STRIP_NO_DOT = ' \t\xa0/,;:—–-•·"\'«»)]}'
_ABBR_DOT_END = re.compile(
    r'(?i)(?:^|[\s,;])(?:д|кв|корп|к|стр|ст|лит|вл|пом|помещ|комн|ком|оф|эт|под|уч|зд|соор|apt|ste|bldg|no)\.$'
)

_SPLIT_DOT_SENT = re.compile(
    r'\d[а-яА-ЯёЁ]?(\.\s+)(?=(?:д\.|дом\b|кв\.?|кварт(?:ира)?\b))',
    re.IGNORECASE,
)
_DOM_MARK = re.compile(r'(?i)(?<![а-яёa-z])(?:д\.|дом\b)\s*[№#]?\s*\d')
_KV_MARK = re.compile(r'(?i)(?<![а-яёa-z])(?:кв\.?|кварт(?:ира)?\b)\s*[№#]?\s*\d')
_SEP_BEFORE_DOM = re.compile(r'(?i)[,;.]\s+(?=(?:д\.|дом\b)\s*[№#]?\s*\d)')
_SEP_BEFORE_KV = re.compile(r'(?i)[,;.]\s+(?=(?:кв\.?|кварт(?:ира)?\b)\s*[№#]?\s*\d)')

_SEMI_SEP = re.compile(r'^[ \t\xa0]*;[ \t\xa0]*$')
_ONLY_KV = re.compile(
    r'(?i)^(?:кв\.?|кварт(?:ира)?)\s*[№#]?\s*\d{1,5}[а-яА-ЯёЁa-zA-Z]?(?:/\d{1,3})?$'
)

_RE_HOUSE_WORD = re.compile(
    r'(?i)(?<![а-яёa-z])(?:д\.|дом\b|кв\.|кварт(?:ира)?\b|корп(?:ус)?\.?|стр(?:оен(?:ие)?)?\.?|'
    r'лит(?:ера)?\.?|пом(?:ещ)?\.?|комн?\.?|apt\b|flat\b|unit\b|building\b)'
)
_RE_IPV4 = re.compile(r'(?<!\d)(?:25[0-5]|2[0-4]\d|1?\d{1,2})(?:\.(?:25[0-5]|2[0-4]\d|1?\d{1,2})){3}(?!\d)')
_RE_PORT_LEFT = re.compile(r'(?i)(?<![а-яёa-z])(?:порт|port)\s*[:=#]?\s*\d*$')
_PLATE_LETTERS = 'АВЕКМНОРСТУХавекмнорстухABEKMHOPCTYXabekmhopctyx'
_RE_GOSNOMER = re.compile(
    rf'(?<![A-Za-zА-Яа-яЁё0-9])[{_PLATE_LETTERS}]\s*\d{{3}}\s*[{_PLATE_LETTERS}]{{2}}\s*\d{{2,3}}(?![A-Za-zА-Яа-яЁё0-9])'
)
_RE_PLATE_FRAG = re.compile(rf'^[{_PLATE_LETTERS}]?\d{{1,3}}[{_PLATE_LETTERS}]{{0,2}}$')

_TRAIL_LETTER = re.compile(r'^[а-яА-ЯёЁ](?![а-яА-ЯёЁa-zA-Z0-9])')
_TRAIL_DASH_NUM = re.compile(r'^-\d{1,4}[а-яА-ЯёЁ]?(?![а-яА-ЯёЁa-zA-Z0-9])')
_BARE_OR_DOM_NUM = re.compile(r'(?i)^(?:(?:д\.|дом)\s*)?\d{1,4}$')
_STREET_LEFT = re.compile(
    r'(?i)(?:ул\.|улица|пр-т|просп(?:ект)?\.?|пер\.|переулок|бул(?:ьвар)?\.?|'
    r'ш\.|шоссе|наб\.|набережная|пл\.|площадь|проезд|аллея|туп\.|мкр\.|д\.|дом)'
)

_STRICT_LABEL = re.compile(
    r'(?i)(?<![а-яёa-z])(?:квартира|номер\s+дома|номер\s+квартиры|дом\s+и\s+квартира)\s*[:—–-]\s*'
    r'(\d{1,4}[а-яА-ЯёЁ]?(?:\s*/\s*\d{1,3}[а-яА-ЯёЁ]?)?'
    r'(?:\s*(?:,|\s)\s*(?:корп\.?|к\.|стр\.?|кв\.?)\s*\d{1,4}[а-яА-ЯёЁ]?)?)'
    r'(?![а-яА-ЯёЁa-zA-Z0-9/])'
)


def _unpack(sp: Any) -> tuple[int, int, str]:
    if hasattr(sp, 'start') and hasattr(sp, 'end') and hasattr(sp, 'type'):
        return int(sp.start), int(sp.end), str(sp.type)
    return int(sp[0]), int(sp[1]), str(sp[2])


def _repack(proto: Any, a: int, b: int, t: str) -> Any:
    if is_dataclass(proto):
        return replace(proto, start=a, end=b, type=t)
    if isinstance(proto, tuple) and hasattr(proto, '_replace'):
        return proto._replace(start=a, end=b, type=t)
    if isinstance(proto, tuple):
        return (a, b, t, *proto[3:])
    if isinstance(proto, list):
        return [a, b, t, *proto[3:]]
    return (a, b, t)


def _make_new(sample: Any, a: int, b: int, t: str) -> Any:
    if sample is None:
        return (a, b, t)
    if is_dataclass(sample):
        fields = getattr(sample, '__dataclass_fields__', {})
        kwargs = {'start': a, 'end': b, 'type': t}
        if 'confidence' in fields:
            kwargs['confidence'] = 0.95
        if 'score' in fields:
            kwargs['score'] = 0.95
        if 'source' in fields:
            kwargs['source'] = 'tc_domkv'
        return type(sample)(**kwargs)
    if isinstance(sample, tuple) and hasattr(sample, '_fields'):
        if len(sample._fields) == 3:
            return type(sample)(a, b, t)
        if len(sample._fields) == 5:
            return type(sample)(a, b, t, 0.95, 'tc_domkv')
        return (a, b, t)
    if isinstance(sample, list):
        if len(sample) >= 5:
            return [a, b, t, 0.95, 'tc_domkv']
        return [a, b, t]
    if isinstance(sample, tuple):
        if len(sample) >= 5:
            return (a, b, t, 0.95, 'tc_domkv')
        return (a, b, t)
    return (a, b, t)


def _trim_edges(text: str, a: int, b: int) -> tuple[int, int] | None:
    while a < b and text[a] in _LEADING_STRIP:
        a += 1
    while b > a:
        if text[b - 1] in _TRAILING_STRIP_NO_DOT:
            b -= 1
        elif text[b - 1] == '.' and not _ABBR_DOT_END.search(text[a:b]):
            b -= 1
        else:
            break
    return (a, b) if a < b else None


def _apply_cuts(text: str, pieces: list[tuple[int, int]], finder) -> list[tuple[int, int]]:
    nxt: list[tuple[int, int]] = []
    for pa, pb in pieces:
        sub = text[pa:pb]
        cuts = sorted(finder(sub))
        if not cuts:
            nxt.append((pa, pb))
            continue
        cur = 0
        for cs, ce in cuts:
            if cs < cur:
                continue
            tp = _trim_edges(text, pa + cur, pa + cs)
            if tp:
                nxt.append(tp)
            cur = ce
        tp = _trim_edges(text, pa + cur, pb)
        if tp:
            nxt.append(tp)
    return nxt


def _split_merged(text: str, a: int, b: int) -> list[tuple[int, int]]:
    pieces = [(a, b)]
    pieces = _apply_cuts(
        text, pieces, lambda sub: [(m.start(1), m.end(1)) for m in _SPLIT_DOT_SENT.finditer(sub)]
    )

    def _dup_dom(sub: str):
        m0 = _DOM_MARK.search(sub)
        return [] if not m0 else [(m.start(), m.end()) for m in _SEP_BEFORE_DOM.finditer(sub, m0.end())]

    pieces = _apply_cuts(text, pieces, _dup_dom)

    def _kv_then_dom(sub: str):
        m0 = _KV_MARK.search(sub)
        return [] if not m0 else [(m.start(), m.end()) for m in _SEP_BEFORE_DOM.finditer(sub, m0.end())]

    pieces = _apply_cuts(text, pieces, _kv_then_dom)

    def _dup_kv(sub: str):
        m0 = _KV_MARK.search(sub)
        return [] if not m0 else [(m.start(), m.end()) for m in _SEP_BEFORE_KV.finditer(sub, m0.end())]

    pieces = _apply_cuts(text, pieces, _dup_kv)
    return pieces or [(a, b)]


def _is_false_numeric_fp(text: str, a: int, b: int) -> bool:
    val = text[a:b]
    if _RE_HOUSE_WORD.search(val):
        return False
    v_strip = val.strip()
    win_l = max(0, a - 25)
    win_r = min(len(text), b + 25)
    win = text[win_l:win_r]
    rel_a, rel_b = a - win_l, b - win_l

    if re.fullmatch(r'\d{1,3}', v_strip):
        if any(m.start() <= rel_a and rel_b <= m.end() for m in _RE_IPV4.finditer(win)):
            return True
    if re.fullmatch(r'\d{1,5}', v_strip):
        if _RE_PORT_LEFT.search(text[max(0, a - 25):a]):
            return True
    if _RE_PLATE_FRAG.fullmatch(v_strip):
        if any(m.start() <= rel_a and rel_b <= m.end() for m in _RE_GOSNOMER.finditer(win)):
            return True
    return False


def apply(text: str, spans: list) -> list:
    sample = spans[0] if spans else None
    n_len = len(text)

    items: list[list[Any]] = []
    for sp in spans:
        a, b, t = _unpack(sp)
        if t != TARGET:
            items.append([a, b, t, sp, False])
            continue
        if a < 0 or b > n_len or a >= b:
            continue
        trimmed = _trim_edges(text, a, b)
        if trimmed is None:
            continue
        parts = _split_merged(text, trimmed[0], trimmed[1])
        for pa, pb in parts:
            if _is_false_numeric_fp(text, pa, pb):
                continue
            items.append([pa, pb, t, sp, (pa, pb) != (a, b)])

    target_indices = sorted(
        (i for i, it in enumerate(items) if it[2] == TARGET),
        key=lambda i: (items[i][0], items[i][1]),
    )
    drop_idx: set[int] = set()
    for pos in range(len(target_indices) - 1):
        i1 = target_indices[pos]
        if i1 in drop_idx:
            continue
        i2 = target_indices[pos + 1]
        a1, b1 = items[i1][0], items[i1][1]
        a2, b2 = items[i2][0], items[i2][1]
        if b1 > a2:
            continue
        between = text[b1:a2]
        if not _SEMI_SEP.fullmatch(between):
            continue
        if any(j not in (i1, i2) and j not in drop_idx and min(a2, it[1]) > max(b1, it[0]) for j, it in enumerate(items)):
            continue
        if not _KV_MARK.search(text[a1:b1]) and _ONLY_KV.fullmatch(text[a2:b2].strip()):
            items[i1][1] = b2
            items[i1][4] = True
            drop_idx.add(i2)

    if drop_idx:
        items = [it for i, it in enumerate(items) if i not in drop_idx]

    for i, it in enumerate(items):
        if it[2] != TARGET:
            continue
        a, b = it[0], it[1]
        nb = b
        if b > a and text[b - 1].isdigit():
            m = _TRAIL_LETTER.match(text[b:b + 4])
            if m:
                nb = b + m.end()
        if _BARE_OR_DOM_NUM.fullmatch(text[a:nb].strip()):
            m = _TRAIL_DASH_NUM.match(text[nb:nb + 10])
            if m:
                left_ctx = text[max(0, a - 60):a]
                has_street_span = any(
                    o[2] == 'УЛИЦА' and 0 <= a - o[1] <= 30
                    for o in items
                )
                if has_street_span or _STREET_LEFT.search(left_ctx):
                    nb = nb + m.end()
        if nb != b:
            if not any(j != i and min(nb, o[1]) > max(a, o[0]) for j, o in enumerate(items)):
                it[1] = nb
                it[4] = True

    added: list[list[Any]] = []
    for m in _STRICT_LABEL.finditer(text):
        a, b = m.start(1), m.end(1)
        if any(min(b, o[1]) > max(a, o[0]) for o in items) or any(min(b, o[1]) > max(a, o[0]) for o in added):
            continue
        added.append([a, b, TARGET, None, True])

    out: list[Any] = []
    for a, b, t, proto, mod in items:
        if not mod:
            out.append(proto)
        else:
            out.append(_repack(proto, a, b, t))
    for a, b, t, _, _ in added:
        out.append(_make_new(sample, a, b, t))
    return out


def apply_spans(text: str, spans: Sequence[Span]) -> list[Span]:
    """Применяет правило ДОМ_КВАРТИРА к списку Span."""
    text_len = len(text)
    if text_len == 0:
        return []
    raw_in = [
        (s.start, s.end, s.type, s.confidence, s.source, s.start, s.end)
        for s in spans
        if 0 <= s.start < s.end <= text_len
    ]
    raw_out = apply(text, raw_in)
    out: list[Span] = []
    for item in raw_out:
        a, b, typ = int(item[0]), int(item[1]), str(item[2])
        if not (0 <= a < b <= text_len):
            continue
        if len(item) == 7:
            conf = float(item[3])
            src = str(item[4]) if (a, b) == (item[5], item[6]) else "tc_dom_kvartira:bounds"
            out.append(Span(a, b, typ, conf, src))
        else:
            out.append(Span(a, b, typ, 0.95, "tc_dom_kvartira:label"))
    return out

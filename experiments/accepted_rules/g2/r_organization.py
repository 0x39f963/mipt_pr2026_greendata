"""Правило постобработки для поля ОРГАНИЗАЦИЯ.

Автономная копия исходного правила без внешних зависимостей и сетевых вызовов, чтобы его можно
было подключить в образе без сети.
Сохраняет confidence и source на нетронутых Span и гарантирует 0 <= start < end <= len(text).
"""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Sequence

from pii.contracts import Span

RULE_ID: str = 'b13_organization'
GROUP: str = 'g2'
STAGE: str = 'B13'
ORDER_IDX: int = 11
ENV_FLAG: str = 'PII_B19_ORGANIZATION'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = 'b3a9fd891e6bf5d8d2fc5c2559632cfed6bb0bf43a2d133c3caa1b32eb44190e'
AFFECTED_TYPES: tuple[str, ...] = ('ОРГАНИЗАЦИЯ', 'БАНК', 'ФАМИЛИЯ', 'ИМЯ')
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = f'tc:{RULE_ID}'

# --- Код исходного правила ---

import re

ORG = 'ОРГАНИЗАЦИЯ'
NYM = ('ФАМИЛИЯ', 'ИМЯ')
# Организационно-правовые формы по ГК РФ и распространенные сокращения учреждений.
OPF = r'(?:ООО|ОАО|ЗАО|ПАО|НАО|АО|ИП|ГУП|МУП|ФГУП|ФГБУ|ФГБОУ|ФГАОУ|ГБУ|ГКУ|ГАУ|МБУ|МКУ|МАУ|АНО|НКО|ТОО|ОДО|СПАО|КФХ|ТСЖ|СНТ)'
RE_OPF_TAIL = re.compile(r'(?<![А-ЯЁA-Z])' + OPF + r'\s*$')
RE_CAP_TAIL = re.compile(r'(?<![\w-])[А-ЯЁA-Z][\w-]*\s*$')
RE_QUOTED = [re.compile(p) for p in (r'«[^«»\n]{1,80}»', r'"[^"\n]{1,80}"', r'„[^„“”\n]{1,80}[“”]')]
RE_LOGIN = re.compile(r'[a-z0-9][A-Za-z0-9._\-]*')
RE_BANK = re.compile(r'(?i)банк|bank')


def _overlap(a, b):
    return a[0] < b[1] and b[0] < a[1]


def rule_quoted(text, spans, prefix='opf'):
    """A. Название в кавычках с фамилией/именем внутри -> ОРГАНИЗАЦИЯ на всё название."""
    out = list(spans)
    for rx in RE_QUOTED:
        for m in rx.finditer(text):
            qs, qe = m.start(), m.end()
            left = text[max(0, qs - 30):qs]
            start = qs
            mo = RE_OPF_TAIL.search(left)
            if mo:
                start = qs - (len(left) - mo.start())
            elif prefix == 'cap':
                mc = RE_CAP_TAIL.search(left)
                if mc:
                    start = qs - (len(left) - mc.start())
            if start == qs:
                continue  # голые кавычки без ОПФ и слова слева: прямая речь, ФИО в кавычках — не трогаем
            inner = [s for s in out if s[2] in NYM and s[0] >= qs and s[1] <= qe]
            if not inner:
                continue
            if any(s[2] == ORG and _overlap(s, (start, qe)) for s in out):
                continue
            drop = {id(s) for s in out if s[2] in NYM and s[0] >= start and s[1] <= qe}
            tmpl = inner[0]
            out = [s for s in out if id(s) not in drop]
            out.append((start, qe, ORG, *tmpl[3:]))
    return sorted(out, key=lambda s: (s[0], s[1]))


def rule_login(text, spans, mode='drop'):
    """B. ОРГАНИЗАЦИЯ вида логина (одно слово латиницей со строчной буквы или цифры)."""
    out = []
    for s in spans:
        if s[2] == ORG and RE_LOGIN.fullmatch(text[s[0]:s[1]]):
            if mode == 'retype':
                out.append((s[0], s[1], 'ЛОГИН', *s[3:]))
            continue
        out.append(s)
    return out


def rule_bank(text, spans):
    """C. ОРГАНИЗАЦИЯ со словом «банк» внутри -> БАНК."""
    out = []
    for s in spans:
        if s[2] == ORG and RE_BANK.search(text[s[0]:s[1]]):
            if not any(x[2] == 'БАНК' and _overlap(x, s) for x in spans):
                out.append((s[0], s[1], 'БАНК', *s[3:]))
            continue
        out.append(s)
    return out


def apply(text, spans, quoted='cap', login='drop', bank=True):
    """Основной вариант: A (prefix='cap') + B (drop) + C. Любую часть можно отключить значением None/False."""
    out = [tuple(s) for s in spans]
    if bank:
        out = rule_bank(text, out)
    if login:
        out = rule_login(text, out, login)
    if quoted:
        out = rule_quoted(text, out, quoted)
    return out

# --- Единый адаптер контракта Span ---


def apply_spans(text: str, spans: Sequence[Span]) -> list[Span]:
    """Применяет правило к списку Span с сохранением confidence/source нетронутых спанов."""
    text_len = len(text)
    if text_len == 0:
        return []

    orig_by_key: dict[tuple[int, int, str], deque[Span]] = defaultdict(deque)
    raw_in: list[tuple[int, int, str]] = []
    for sp in spans:
        a, b, typ = int(sp.start), int(sp.end), str(sp.type)
        if not (0 <= a < b <= text_len):
            continue
        key = (a, b, typ)
        orig_by_key[key].append(sp)
        raw_in.append(key)

    raw_out = apply(text, raw_in)

    result: list[Span] = []
    for item in raw_out:
        a, b, typ = int(item[0]), int(item[1]), str(item[2])
        if not (0 <= a < b <= text_len):
            continue
        key = (a, b, typ)
        bucket = orig_by_key.get(key)
        if bucket:
            result.append(bucket.popleft())
        else:
            result.append(Span(a, b, typ, DEFAULT_CONFIDENCE, DEFAULT_SOURCE))
    return result

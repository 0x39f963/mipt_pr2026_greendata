"""Правила R4: цепочка rule_login_label -> rule_birthplace -> rule_division_code.

A ставит ЛОГИН после подписи из закрытого списка, C ставит МЕСТО_РОЖДЕНИЯ после слов о рождении,
D ставит ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ вида ddd-ddd рядом с подписью.
Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети.
"""
from __future__ import annotations

import re
from typing import Sequence

from pii.contracts import Span

RULE_ID = "R4"
GROUP = "g1"
ORDER_IDX = 2
ENV_FLAG = "PII_B19_R4"
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256 = "7d9a5cb94cd0d6be60aabf68782fd426fe1e7d90ddfd89e4e549577fbd9b09ee"
AFFECTED_TYPES: tuple[str, ...] = (
    "ГОРОД",
    "ЛОГИН",
    "МЕСТОПОЛОЖЕНИЕ",
    "МЕСТО_РОЖДЕНИЯ",
    "ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ",
    "СТРАНА",
)


def _overlaps(a0: int, a1: int, spans) -> bool:
    return any(s[0] < a1 and a0 < s[1] for s in spans)


# --- Правило A. ЛОГИН после подписи из закрытого списка -----------------------------------------------
_LOGIN_LABEL = (
    r'(?:логин|login|username|user[\s_-]?name|user[\s_-]?id|userid|user|имя\s+пользователя|'
    r'учетн(?:ая|ой)\s+запис(?:ь|и)|учётн(?:ая|ой)\s+запис(?:ь|и)|учетк[аи]|account|аккаунт|'
    r'ник(?:нейм)?|nick(?:name)?|handle|пользовател[ья])'
)
_LOGIN_RX = re.compile(
    r'(?<![\w])' + _LOGIN_LABEL + r'(?![\w])'
    r'(?P<gap>[ \t]*(?:\([^()\n]{0,20}\))?[ \t]*(?:[:=|\-–—]+|\bis\b|\bwas\b|\bравен\b|\bэто\b)?[ \t]*(?:[|][ \t]*)?["\'«`]?)'
    r'(?P<val>[A-Za-z0-9][A-Za-z0-9._\-]{1,40}[A-Za-z0-9]|[A-Za-z]{2,3})'
    r'(?![\w@.\-]*[@])(?![A-Za-z0-9_])',
    re.IGNORECASE,
)
_LOGIN_STOP = {
    'is', 'was', 'the', 'and', 'or', 'not', 'for', 'name', 'id', 'login', 'password', 'pass', 'none',
    'null', 'admin_panel', 'here', 'your', 'my', 'this', 'that', 'with', 'from', 'to', 'of', 'in', 'on',
    'at', 'by', 'as', 'be', 'it', 'an', 'a', 'has', 'have', 'will', 'can', 'must', 'should', 'please',
    'xxx', 'n/a', 'na', 'tbd', 'unknown', 'user', 'username', 'account', 'email', 'mail', 'e-mail',
}


def _login_value_ok(v: str) -> bool:
    if v.lower() in _LOGIN_STOP:
        return False
    if v.isdigit():
        return False
    if not re.search(r'[A-Za-z]', v):
        return False
    return 3 <= len(v) <= 40


_LOGIN_LOOSE_OK = re.compile(
    r'^(?:логин|user[\s_-]?name|user[\s_-]?id|userid|имя\s+пользователя|учетн\w*\s+запис\w*|'
    r'учётн\w*\s+запис\w*|ник(?:нейм)?|nickname|пользовател[ья])$',
    re.IGNORECASE,
)


def rule_login_label(text: str, spans: list, *, retype: bool = False, strict: bool = True) -> list:
    out = [list(s) for s in spans]
    add = []
    for m in _LOGIN_RX.finditer(text):
        if '\n' in m.group('gap'):
            continue
        v0, v1 = m.start('val'), m.end('val')
        v = m.group('val')
        if not _login_value_ok(v):
            continue
        if strict:
            label = m.group(0)[:m.start('gap') - m.start()]
            gap = m.group('gap')
            if not (
                re.search(r'[:=|]', gap)
                or (_LOGIN_LOOSE_OK.match(re.sub(r'\s+', ' ', label)) and not re.search(r'[-–—]', gap))
            ):
                continue
        hit = [s for s in out if s[0] < v1 and v0 < s[1]]
        if not hit:
            if not _overlaps(v0, v1, add):
                add.append([v0, v1, 'ЛОГИН', 0.9, 'r4:login_label'])
        elif (
            retype
            and len(hit) == 1
            and hit[0][2] in ('ИМЯ', 'ФАМИЛИЯ', 'ОРГАНИЗАЦИЯ', 'ДОЛЖНОСТЬ')
            and hit[0][0] >= v0 - 1
            and hit[0][1] <= v1 + 1
        ):
            hit[0][2] = 'ЛОГИН'
            hit[0][0], hit[0][1] = v0, v1
            if len(hit[0]) >= 5:
                hit[0][4] = 'r4:login_label_retype'
    return sorted(out + add, key=lambda s: (s[0], s[1]))


# --- Правило C. МЕСТО_РОЖДЕНИЯ: топоним сразу после слов о рождении -----------------------------------
_BIRTH_RX = re.compile(
    r'(?<![\w])(место\s+рождения|мест[ао]\s+рожд\.?|м\.\s?р\.|родил(?:ся|ась)|уроженец|уроженка|'
    r'родом\s+из|place\s+of\s+birth|born\s+in|birthplace)(?![\w])',
    re.IGNORECASE,
)
_GEO = ('ГОРОД', 'МЕСТОПОЛОЖЕНИЕ', 'СТРАНА')


def rule_birthplace(text: str, spans: list, *, mode: str = 'retype', window: int = 40, merge: bool = True) -> list:
    out = [list(s) for s in spans]
    if any(s[2] == 'МЕСТО_РОЖДЕНИЯ' for s in out):
        busy = [s for s in out if s[2] == 'МЕСТО_РОЖДЕНИЯ']
    else:
        busy = []
    add = []
    for m in _BIRTH_RX.finditer(text):
        le = text.find('\n', m.end())
        lim = min(len(text) if le < 0 else le, m.end() + window)
        geo = sorted([s for s in out if s[2] in _GEO and m.end() <= s[0] < lim], key=lambda s: s[0])
        if not geo:
            continue
        first = geo[0]
        if any(m.end() <= s[0] < first[0] and s not in geo for s in out):
            continue
        group = [first]
        if merge:
            for g in geo[1:]:
                gap = text[group[-1][1]:g[0]]
                if len(gap) <= 3 and re.fullmatch(r'[\s,]*', gap):
                    group.append(g)
                else:
                    break
        s0, s1 = group[0][0], group[-1][1]
        mm = re.search(
            r'(?<![\w])((?:г|гор|город|с|д|п|пос|дер|ст|рп|пгт|х|аул)\.?\s+)+$',
            text[max(m.end(), s0 - 16):s0],
            re.IGNORECASE,
        )
        if mm:
            s0 = max(m.end(), s0 - 16) + mm.start()
        if _overlaps(s0, s1, busy) or _overlaps(s0, s1, add):
            continue
        if mode == 'retype':
            for g in group:
                out.remove(g)
        add.append([s0, s1, 'МЕСТО_РОЖДЕНИЯ', 0.85, 'r4:birthplace'])
    return sorted(out + add, key=lambda s: (s[0], s[1]))


# --- Правило D. ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ: «ddd-ddd» рядом с подписью --------------------------------
_DIV_LABEL = re.compile(
    r'(?<![\w])(код\s+подразд\w*|к\.?\s?/\s?п\.?|код\s+подр\.?|подразделени\w*|division\s+code|'
    r'department\s+code|subdivision\s+code)(?![\w])',
    re.IGNORECASE,
)
_DIV_RX = re.compile(r'(?<![\d\w-])(\d{3})\s?[-–]\s?(\d{3})(?![\d\w-])')


def rule_division_code(text: str, spans: list, *, window: int = 40) -> list:
    out = [list(s) for s in spans]
    add = []
    for m in _DIV_RX.finditer(text):
        s, e = m.start(), m.end()
        left = text[max(0, s - window):s]
        if not _DIV_LABEL.search(left):
            continue
        if _overlaps(s, e, out) or _overlaps(s, e, add):
            continue
        add.append([s, e, 'ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ', 0.9, 'r4:division_code'])
    return sorted(out + add, key=lambda s: (s[0], s[1]))


def apply_spans(text: str, spans: Sequence[Span]) -> list[Span]:
    """Применяет цепочку правил R4 (A -> C -> D) к списку Span."""
    text_len = len(text)
    if text_len == 0:
        return []
    cur = [[s.start, s.end, s.type, s.confidence, s.source] for s in spans if 0 <= s.start < s.end <= text_len]
    cur = rule_login_label(text, cur)
    cur = rule_birthplace(text, cur)
    cur = rule_division_code(text, cur)
    out: list[Span] = []
    for item in cur:
        a, b, typ = int(item[0]), int(item[1]), str(item[2])
        if not (0 <= a < b <= text_len):
            continue
        conf = float(item[3]) if len(item) >= 4 else 0.9
        src = str(item[4]) if len(item) >= 5 else "r4:acd_main"
        out.append(Span(a, b, typ, conf, src))
    return out

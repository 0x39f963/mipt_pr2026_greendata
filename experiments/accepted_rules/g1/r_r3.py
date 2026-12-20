"""Фильтр ложных ответов R3 для полей ПАРОЛЬ, ТОКЕН, ТЕЛЕФОН, ЭСП, EMAIL, КАРТА_PAN и URL.

Каждое правило проверяет найденный фрагмент и его окружение; если хоть одно включенное
правило срабатывает, ответ снимается. Новых ответов модуль не добавляет.
Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети.
"""
from __future__ import annotations

import re
from typing import Sequence

from pii.contracts import Span

RULE_ID = "R3"
GROUP = "g1"
ORDER_IDX = 1
ENV_FLAG = "PII_B19_R3"
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256 = "a462c09868ad1b587a06c4ffde691a716298de42cc31098e44343798efc6cd2d"
AFFECTED_TYPES: tuple[str, ...] = (
    "EMAIL",
    "URL",
    "КАРТА_PAN",
    "ПАРОЛЬ",
    "ТЕЛЕФОН",
    "ТОКЕН",
    "ЭСП",
)

LEFT, RIGHT = 60, 40


def ctx(text, a, b):
    """value, 60 знаков слева, 40 справа, начало строки до ответа ."""
    return text[a:b], text[max(0, a - LEFT):a], text[b:b + RIGHT], text[text.rfind('\n', 0, a) + 1:a]


_PASS_KEY = re.compile(r'(pass(word|wd|phrase)?|pwd|пароль)["\'`]?\s*[:=]\s*["\'`]?$', re.I)
_TOKEN_KEY = re.compile(r'(bearer|token|токен|api[_-]?key|secret|authorization:?\s*\w*)["\'`]?\s*[:=]?\s*["\'`]?$', re.I)
_PHONE_WORD = re.compile(r'(тел|phone|доб|внутр|ext\b|моб|факс|fax)', re.I)


# ---------- ПАРОЛЬ ----------
def P1(text, a, b):
    """Только знаки # = - * _ ~ (линейка, маркер заголовка)."""
    v, l, r, s = ctx(text, a, b)
    return re.fullmatch(r'[#=*\-_~]+', v) is not None


def P2(text, a, b):
    """Решетки в начале строки, дальше пробел, скобка или конец (заголовок Markdown, комментарий)."""
    v, l, r, s = ctx(text, a, b)
    return re.fullmatch(r'\s*#*', s) is not None and re.match(r'#{1,6}(\s|\[|$)', v) is not None


def _whole_value_after_key(text, a, b):
    """Контрпример PASS=$: знак стоит сразу после ключа пароля и за ним конец значения."""
    v, l, r, s = ctx(text, a, b)
    return len(v.strip()) == 1 and _PASS_KEY.search(l) is not None and (r == '' or r[0] in ' \t\r\n"\'`;,')


def P3_raw(text, a, b):
    v, l, r, s = ctx(text, a, b)
    return v in ('$', '%') or re.match(r'\$\{\w+\}?$|\$\{\{', v) is not None


def P3(text, a, b):
    """Один знак $ или %, ссылка ${ИМЯ}, ${{ }}; кроме случая, когда знак и есть значение пароля."""
    return P3_raw(text, a, b) and not _whole_value_after_key(text, a, b)


def P4(text, a, b):
    """# и цифры: номер задачи."""
    v, l, r, s = ctx(text, a, b)
    return re.fullmatch(r'#\d*', v) is not None


def P5_raw(text, a, b):
    v, l, r, s = ctx(text, a, b)
    return len(v.strip()) < 2


def P5(text, a, b):
    """Один знак; кроме случая, когда знак и есть значение пароля после ключа."""
    return P5_raw(text, a, b) and not _whole_value_after_key(text, a, b)


# ---------- ТОКЕН ----------
def K1_raw(text, a, b):
    v, l, r, s = ctx(text, a, b)
    return len(v) < 6


def K1(text, a, b):
    """Короче 6 знаков; кроме значения сразу после Bearer, token=, api_key: и т. п."""
    v, l, r, s = ctx(text, a, b)
    return len(v) < 6 and _TOKEN_KEY.search(l) is None


def K2(text, a, b):
    """Кусок слова: вплотную слева или справа буква, цифра или _."""
    v, l, r, s = ctx(text, a, b)
    return bool(re.search(r'\w\Z', l) and re.match(r'\w', v) or re.match(r'\w', r) and re.search(r'\w\Z', v))


def K3(text, a, b):
    """Сам флаг командной строки (-c, --no-...). Значение флага --api-key=... не трогается."""
    v, l, r, s = ctx(text, a, b)
    return re.search(r'(^|\s)--?([\w-]*-)?$', l) is not None


def K4(text, a, b):
    """Слева ключ hash, trace_id, span_id, request_id, req, cursor, data, _id, ssdeep, Sec-WebSocket-Key, GHSA."""
    v, l, r, s = ctx(text, a, b)
    return re.search(
        r'(hash|md5|sha\d*|ssdeep|tlsh|trace_?id|span_?id|request_?id|req|cursor|data|"_id|'
        r'sec-websocket-(key|accept))["\'`]*\s*[:=]\s*["\'`\[]*$|GHSA-?$',
        l,
        re.I,
    ) is not None


def K5(text, a, b):
    """Версия вида имя/1.2dev3."""
    v, l, r, s = ctx(text, a, b)
    return re.search(r'/[\d.]+$', l) is not None


# ---------- ТЕЛЕФОН ----------
def T1_raw(text, a, b):
    v, l, r, s = ctx(text, a, b)
    return len(re.findall(r'\d', v)) < 5 and not re.search(r'[а-яё]{3}', v, re.I)


def T1(text, a, b):
    """Меньше 5 цифр и нет русских слов; кроме номера рядом со словом «телефон», «доб.», «внутр.»."""
    v, l, r, s = ctx(text, a, b)
    return T1_raw(text, a, b) and _PHONE_WORD.search(text[max(0, a - 30):a]) is None


def T2(text, a, b):
    """Unix-время: 9-10 цифр в начале строки, дальше дата ГГГГ.ММ.ДД."""
    v, l, r, s = ctx(text, a, b)
    return (
        re.fullmatch(r'\d{9,10}', v) is not None
        and re.fullmatch(r'\W*', s) is not None
        and re.match(r'\s+\d{4}\.\d\d\.\d\d', r) is not None
    )


def T3(text, a, b):
    """Число без + как значение ключа JSON о времени, памяти, счетчике."""
    v, l, r, s = ctx(text, a, b)
    return (
        re.fullmatch(r'\d+', v) is not None
        and re.search(
            r'"\w*(bytes|time|timeout|stagger|interval|deadline|count|size|duration|capacity)\w*"\s*:\s*$',
            l,
            re.I,
        )
        is not None
    )


# ---------- ЭСП ----------
def E1(text, a, b):
    """Unix-время: 9-10 цифр в начале строки, дальше дата ГГГГ.ММ.ДД."""
    v, l, r, s = ctx(text, a, b)
    return (
        re.fullmatch(r'\d{9,10}', v.strip('- ')) is not None
        and re.fullmatch(r'\W*', s) is not None
        and re.match(r'\s+\d{4}\.\d\d\.\d\d', r) is not None
    )


# ---------- EMAIL ----------
def M1(text, a, b):
    """Нет @ и нет словесной записи («собака», at, dog)."""
    v, l, r, s = ctx(text, a, b)
    return '@' not in v and not re.search(r'собак|\bat\b|\(at\)|\[at\]|dog|эт\b', v, re.I)


def M2(text, a, b):
    """Слева от @ пусто: упоминание человека."""
    v, l, r, s = ctx(text, a, b)
    return v.startswith('@')


def M3(text, a, b):
    """После @ версия, ветка или имя файла, а не домен."""
    v, l, r, s = ctx(text, a, b)
    return (
        '@' in v
        and not re.search(r'@[\w-]+(\.[\w-]+)*\.[^\W\d_]{2,}$', v)
        and ' ' not in v
        or re.search(r'@\S*\.(png|jpe?g|svg|js|ts|css|ya?ml)$', v, re.I) is not None
    )


# ---------- Признак журнала или техтекста по строению текста ----------
WIN_LINES = 3
_TS_LINE = re.compile(r'^\W{0,3}(\d{2,4}[-./]\d{1,2}[-./]\d{1,4}|\d{1,2}:\d{2}:\d{2}|\d{9,13}\b|[A-Z][a-z]{2} +\d{1,2} )')
_LEVEL = re.compile(r'\b(INFO|WARN|WARNING|ERROR|DEBUG|TRACE|FATAL|CRITICAL)\b')
_KV = re.compile(r'\w[\w.-]*[=:][^\s=:]')
_JSONK = re.compile(r'"[\w.-]+"\s*:')
_CODE = re.compile(r'[{}\[\]();=<>/\\|`$_]')
_RU_WORD = re.compile(r'[а-яё]{3}', re.I)


def tech_line(ln):
    st = ln.lstrip()
    if _TS_LINE.search(ln) or _LEVEL.search(ln) or len(_KV.findall(ln)) >= 2:
        return True
    if st[:1] in ('{', '[', '"', '<') or _JSONK.search(ln):
        return True
    return len(_CODE.findall(ln)) >= 3 and not _RU_WORD.search(ln)


def looks_technical(text, a, b):
    lo = text.rfind('\n', 0, a) + 1
    hi = text.find('\n', b)
    hi = len(text) if hi < 0 else hi
    lines = [text[lo:hi]]
    p = lo - 1
    up = 0
    while p > 0 and up < WIN_LINES:
        q = text.rfind('\n', 0, p) + 1
        ln = text[q:p]
        if ln.strip():
            lines.append(ln)
            up += 1
        p = q - 1
    p = hi + 1
    dn = 0
    while p < len(text) and dn < WIN_LINES:
        q = text.find('\n', p)
        q = len(text) if q < 0 else q
        ln = text[p:q]
        if ln.strip():
            lines.append(ln)
            dn += 1
        p = q + 1
    lines = [x for x in lines if x.strip()]
    if len(lines) < 2:
        return False
    return 2 * sum(map(tech_line, lines)) >= len(lines)


# ---------- КАРТА_PAN ----------
_PAN_SEP_OK = re.compile(r'[\d\s\-\u2010-\u2015]+')


def PAN1_all(text, a, b):
    v = text[a:b]
    return _PAN_SEP_OK.fullmatch(v) is None


def PAN1(text, a, b):
    """PAN1 только внутри журнала или техтекста (looks_technical по строкам вокруг ответа)."""
    return PAN1_all(text, a, b) and looks_technical(text, a, b)


def PAN2(text, a, b):
    v = text[a:b]
    if _PAN_SEP_OK.fullmatch(v) is None:
        return False
    groups = [len(g) for g in re.findall(r'\d+', v)]
    if len(groups) == 1:
        return not 13 <= groups[0] <= 19
    if groups[:3] == [4, 4, 4] and len(groups) in (4, 5) and all(1 <= g <= 4 for g in groups[3:]):
        return False
    if groups in ([4, 6, 5], [4, 6, 4]):
        return False
    return True


# ---------- URL ----------
_SCHEME = re.compile(r'[A-Za-z][A-Za-z0-9+.-]*://|www\.', re.I)


def URL1_all(text, a, b):
    v = text[a:b]
    if _SCHEME.match(v):
        return False
    return a > 0 and (text[a - 1].isalnum() or text[a - 1] in '/_.-:@\\')


def URL1(text, a, b):
    """URL1 только внутри журнала или техтекста (looks_technical по строкам вокруг ответа)."""
    return URL1_all(text, a, b) and looks_technical(text, a, b)


def URL2(text, a, b):
    return _SCHEME.match(text[a:b]) is None


RULES = {
    'P1': P1, 'P2': P2, 'P3': P3, 'P3_raw': P3_raw, 'P4': P4, 'P5': P5, 'P5_raw': P5_raw,
    'K1': K1, 'K1_raw': K1_raw, 'K2': K2, 'K3': K3, 'K4': K4, 'K5': K5,
    'T1': T1, 'T1_raw': T1_raw, 'T2': T2, 'T3': T3,
    'E1': E1, 'M1': M1, 'M2': M2, 'M3': M3,
    'PAN1': PAN1, 'PAN1_all': PAN1_all, 'PAN2': PAN2,
    'URL1': URL1, 'URL1_all': URL1_all, 'URL2': URL2,
}
RULE_TYPE = {k: {'P': 'ПАРОЛЬ', 'K': 'ТОКЕН', 'T': 'ТЕЛЕФОН', 'E': 'ЭСП', 'M': 'EMAIL'}.get(k[0], None) for k in RULES}
RULE_TYPE.update({
    'PAN1': 'КАРТА_PAN', 'PAN1_all': 'КАРТА_PAN', 'PAN2': 'КАРТА_PAN',
    'URL1': 'URL', 'URL1_all': 'URL', 'URL2': 'URL',
})

# Включенный по умолчанию набор: 14 правил, T1 и вспомогательные варианты *_raw, *_all не входят.
KEPT = ('P1', 'P2', 'P3', 'P4', 'K3', 'K4', 'T2', 'T3', 'E1', 'M1', 'M2', 'M3', 'PAN1', 'URL1')


def apply(text, spans, names=None):
    """Снимает ответы, на которых срабатывает хоть одно правило из names (по умолчанию KEPT)."""
    names = KEPT if names is None else names
    by_type = {}
    for n in names:
        by_type.setdefault(RULE_TYPE[n], []).append(RULES[n])
    out = []
    for s in spans:
        fs = by_type.get(s.type)
        if fs and any(f(text, s.start, s.end) for f in fs):
            continue
        out.append(s)
    return out


def apply_spans(text: str, spans: Sequence[Span]) -> list[Span]:
    """Применяет фильтр R3 (набор KEPT) к списку Span.

    Сохраняет confidence и source всех оставшихся спанов без изменений.
    """
    text_len = len(text)
    if text_len == 0 or not spans:
        return []
    valid = [s for s in spans if 0 <= s.start < s.end <= text_len]
    if not valid:
        return []
    return list(apply(text, valid))

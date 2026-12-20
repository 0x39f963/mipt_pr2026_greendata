"""Правило постобработки для поля URL.

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети. Ниже встроен код исходного правила, в конце модуля -
подключение к общему контракту Span.
"""
from __future__ import annotations

from collections import defaultdict as _defaultdict, deque as _deque
from dataclasses import dataclass as _dataclass

try:
    from pii.contracts import Span
except ImportError:  # pragma: no cover - запасной вариант для чтения метаданных вне репозитория
    @_dataclass(frozen=True, slots=True)
    class Span:  # type: ignore[no-redef]
        start: int
        end: int
        type: str
        confidence: float
        source: str = ""

# --- Код исходного правила ---
"""Постобработка для класса URL (без моделей и сети).

Все три правила выводятся строго из синтаксиса RFC 3986 и правил разметки (описание класса URL),
без списков доменов и без подбора констант по данным:

1. Правило A (отсечение ложных URL без схемы и без «www.»):
   По RFC 3986 абсолютный URL начинается со схемы (http://, https://, ftp://, ws://, wss:// и др.);
   в неформальном тексте допускается явный веб-префикс «www.». Штатный шаблон network.py
   сопоставляет конструкцию DOMAIN(?=/), из-за чего в логах и коде срабатывает на пути,
   пакеты и модули без схемы (например, pkg.mod/file, build.dist/app, repo.example/org/app).
   Спан типа URL без схемы и без префикса «www.» снимается.

2. Правило B (добор обрезанного правого хвоста URL со схемой):
   Штатный детектор обрывает URL со схемой (http/https/ws/wss/ftp), если в authority
   встречаются процентные подстановки/кодирование (например, http://host.%VAR:%PORT/path)
   либо userinfo@однословный-хост (например, http://user:pass@backend:8080/api).
   Если сразу за правой границей такого спана без пробелов продолжается фрагмент допустимых
   символов URL, начинающийся с «.», «:», «@», «%» или буквы/цифры и содержащий «%», «@» или «/»,
   правая граница продлевается до конца фрагмента (с обрезкой хвостовой пунктуации и
   несбалансированных закрывающих скобок). Не пересекает другие спаны.

3. Правило C (URL со схемой и однословным внутренним хостом):
   По RFC 3986 §3.2.2 имя хоста (reg-name) не обязано содержать точку (внутренние сервисы
   и контейнеры: http://service:8080/api, http://internal-api/health). Штатный детектор
   допускает без точки только localhost. Правило добавляет пропущенные URL вида
   схема://[userinfo@]однословный-хост(:порт[/путь] | /путь) с валидным портом 1..65535;
   требование наличия порта или пути защищает от пустых заглушек вида http://word.
   Не пересекает ни один существующий спан (остальные 50 типов не затрагиваются).
"""

import re
from typing import Sequence

TARGET = 'URL'

# Схема по RFC 3986 или явный веб-префикс www.
_HAS_SCHEME_OR_WWW = re.compile(r'^(?:[A-Za-z][A-Za-z0-9+.-]*://|www\.)', re.I)

# Веб-схемы, для которых выполняется добор хвоста и поиск однословного хоста.
_WEB_SCHEME = re.compile(r'^(?:https?|wss?|ftp)://', re.I)

# Непрерывное продолжение URL без пробелов и ограничителей (как в pii/rules/network.py).
_URL_CONT = re.compile(r'^[^\s"\'<>«»\]})]+')

# Однословный внутренний хост (без точки) со схемой и обязательным портом или путем/query/hash.
_SINGLE_HOST_URL = re.compile(
    r'(?<![\w@.-])(?P<scheme>https?|wss?|ftp)://(?:[^\s/@]{1,80}@)?'
    r'(?P<host>[A-Za-z][A-Za-z0-9-]{0,62})(?![.\w-])'
    r'(?:(?::(?P<port>\d{1,5}))(?![:\d])(?P<rest1>[/?#][^\s"\'<>«»\]}]*)?'
    r'|(?P<rest2>[/?#][^\s"\'<>«»\]}]*))',
    re.I,
)

# Подпись веб-адреса слева (опциональная защита для режима keep_cued_domain).
_URL_CUE_LEFT = re.compile(
    r'(?i)(?<![A-Za-zА-Яа-яЁё])(?:url|сайт\w*|веб[- ]?сайт\w*|web|ссылк\w*|link|портал\w*)'
    r'[\s:=-]{1,8}$'
)
_PUBLIC_TLDS = frozenset({
    'ru', 'su', 'рф', 'by', 'kz', 'ua', 'com', 'org', 'net', 'edu', 'gov', 'mil',
    'info', 'biz', 'pro', 'io', 'ai', 'dev', 'app', 'me', 'co', 'uk', 'de', 'fr',
    'it', 'es', 'us', 'ca', 'au', 'jp', 'cn', 'nl', 'ch', 'pl', 'eu', 'se', 'fi',
    'online', 'site', 'tech', 'store', 'shop', 'cloud', 'xyz', 'tv', 'cc', 'gg',
})


def _trim_url_tail(val: str) -> str:
    """Снимает хвостовую пунктуацию и несбалансированные закрывающие скобки (как network.py)."""
    val = val.rstrip('.,;:!?')
    while val.endswith(')') and val.count(')') > val.count('('):
        val = val[:-1]
    return val.rstrip('.,;:!?')


def _overlaps_any(s: int, e: int, spans: Sequence[tuple[int, int, str]], skip_idx: int = -1) -> bool:
    for i, sp in enumerate(spans):
        if i == skip_idx:
            continue
        if sp[0] < e and s < sp[1]:
            return True
    return False


def _is_cued_public_domain(text: str, s: int, e: int) -> bool:
    """Проверяет, стоит ли домен с известным TLD сразу после явной подписи веб-адреса."""
    if s > 0 and (text[s - 1].isalnum() or text[s - 1] in '/_.-:@\\'):
        return False
    val = text[s:e]
    host = re.split(r'[:/?#]', val, 1)[0].lower()
    if '.' not in host:
        return False
    tld = host.rsplit('.', 1)[1]
    if tld not in _PUBLIC_TLDS:
        return False
    return _URL_CUE_LEFT.search(text[max(0, s - 32):s]) is not None


def apply(
    text: str,
    spans: list[tuple[int, int, str]],
    *,
    use_drop_noscheme: bool = True,
    keep_cued_domain: bool = False,
    use_extend_tail: bool = True,
    use_single_host: bool = True,
) -> list[tuple[int, int, str]]:
    """Постобработка для класса URL.

    Принимает текст и список спанов (start, end, type); возвращает новый список
    спанов (start, end, type) без изменения спанов остальных 50 типов.
    """
    n = len(text)
    out: list[tuple[int, int, str]] = []

    # Шаг 1 (правило A): снимаем ложные URL без схемы и без www.
    for sp in spans:
        s, e, t = int(sp[0]), int(sp[1]), sp[2]
        if t == TARGET and use_drop_noscheme and 0 <= s < e <= n:
            val = text[s:e]
            if not _HAS_SCHEME_OR_WWW.match(val):
                if not (keep_cued_domain and _is_cued_public_domain(text, s, e)):
                    continue
        out.append((s, e, t))

    # Шаг 2 (правило B): добираем обрезанный правый хвост URL со схемой.
    if use_extend_tail:
        for i, (s, e, t) in enumerate(out):
            if t != TARGET or not (0 <= s < e < n):
                continue
            val = text[s:e]
            if not _WEB_SCHEME.match(val):
                continue
            m_cont = _URL_CONT.match(text[e:])
            if not m_cont:
                continue
            full_trimmed = _trim_url_tail(val + m_cont.group(0))
            if len(full_trimmed) <= len(val):
                continue
            ext = full_trimmed[len(val):]
            if not (ext[0] in '.:@%' or ext[0].isalnum()):
                continue
            if not ('%' in ext or '@' in ext or '/' in ext):
                continue
            new_e = s + len(full_trimmed)
            if not _overlaps_any(e, new_e, out, skip_idx=i):
                out[i] = (s, new_e, t)

    # Шаг 3 (правило C): добавляем пропущенные URL со схемой и однословным внутренним хостом.
    if use_single_host and '://' in text:
        added: list[tuple[int, int, str]] = []
        for m in _SINGLE_HOST_URL.finditer(text):
            host = m.group('host').lower()
            if host == 'localhost':
                continue
            port = m.group('port')
            if port is not None and not (0 < int(port) <= 65535):
                continue
            trimmed = _trim_url_tail(m.group(0))
            cs = m.start()
            ce = cs + len(trimmed)
            if ce <= cs:
                continue
            if _overlaps_any(cs, ce, out) or _overlaps_any(cs, ce, added):
                continue
            added.append((cs, ce, TARGET))
        if added:
            out.extend(added)
            out.sort(key=lambda x: (x[0], x[1]))

    return out

# --- Подключение к общему контракту Span ---
RULE_ID: str = 'url'
GROUP: str = "g3"
STAGE: str = 'B16'
STAGE_STEP: int = 1
ORDER_IDX: int = 29
ENV_FLAG: str = 'PII_B19_URL'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = 'aef7c31fc4f7bcd14aeca42a080562a40e955d5f637d726acc1b4ae71f0e85f7'
AFFECTED_TYPES: tuple[str, ...] = ('URL',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b19:url'


def apply_spans(text: str, spans: list[Span]) -> list[Span]:
    """Применяет правило к списку Span с сохранением confidence/source нетронутых спанов."""
    text_len = len(text)
    in_spans = list(spans)
    triplets: list[tuple[int, int, str]] = []
    by_key: dict[tuple[int, int, str], _deque[Span]] = _defaultdict(_deque)
    for sp in in_spans:
        key = (int(sp.start), int(sp.end), str(sp.type))
        triplets.append(key)
        by_key[key].append(sp)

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
            result.append(Span(a, b, typ, DEFAULT_CONFIDENCE, DEFAULT_SOURCE))
    return result

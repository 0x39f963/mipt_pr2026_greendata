"""Правило добора пропущенных ответов для поля COOKIE.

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
"""COOKIE-FN: аддитивный добор пропусков COOKIE строго на свободных местах.

Автономный модуль последнего шага `apply(text, spans) -> spans` (без моделей и сети):
- соблюдает правило разметки без вложений и пересечений спанов;
- не удаляет и не изменяет ни один существующий спан (0 изменений остальных 50 типов);
- добавляет `COOKIE` строго на свободные интервалы, проверяя отсутствие любого пересечения
  (`s < oe and os < e`) со всеми существующими спанами любого типа (включая ТОКЕН, URL, COOKIE
  и прочие типы) и со всеми уже добавленными спанами;
- покрывает 3 общих формата HTTP RFC 6265 / веб-фреймворков:
  1. пары `name=value` с >= 2 атрибутами RFC 6265 Set-Cookie справа (в т. ч. сильным атрибутом);
  2. пары `name=value` после слова `cookie`/`set-cookie`/`куки` на той же строке (окно 60 зн.)
     или на следующей строке сразу после строки с упоминанием `cookie`/`set-cookie`/`куки`;
  3. стандартные имена сессионных/CSRF/аналитических cookie, включая числовые и точечно-числовые
     значения аналитических cookie (`_ga`, `_gid`, `_ym_uid`, `_ym_d`, `_fbp`, `_fbc`, `yandexuid` и др.).
"""

import re

TARGET = 'COOKIE'

_YO = '\u0451\u0401'
_CYR_WORD = r'\wа-яА-Я' + _YO

RFC_ATTR_NAMES = frozenset({
    'path', 'domain', 'expires', 'max-age', 'samesite',
    'secure', 'httponly', 'priority', 'partitioned', 'version', 'comment',
})

EMPTY_VAL = re.compile(
    r'^(?:null|none|empty|true|false|redacted|deleted|changeme|placeholder|undefined|nan|[*•хx.-]+)$',
    re.I,
)

RFC_ATTR_ONE = re.compile(
    r'(?:Path|Domain|Expires|Max-Age|SameSite|Priority)\s*='
    r'|(?:HttpOnly|Secure|Partitioned)(?![\w-])',
    re.I,
)
RFC_ATTR_FOLLOW = re.compile(
    r'^[ \t]*;[ \t]*(?:'
    r'(?:Path|Domain|Expires|Max-Age|SameSite|Priority)\s*='
    r'|(?:HttpOnly|Secure|Partitioned)(?![\w-])'
    r')',
    re.I,
)
RFC_ATTR_STRONG = re.compile(
    r';[ \t]*(?:HttpOnly|SameSite\s*=|Max-Age\s*=|Expires\s*=|Secure(?![\w-])|Path\s*=/|Domain\s*=)',
    re.I,
)

COOKIE_CUE_WORD = re.compile(
    rf'(?:(?<![\w-])(?:set-)?cookies?(?![\w-])'
    rf'|(?<![{_CYR_WORD}])кук(?:и|а|у|ов|ам|ами|ах|ис\w*)?(?![{_CYR_WORD}]))',
    re.I,
)

COOKIE_HEADER_PREV_LINE = re.compile(
    rf'(?:(?<![\w-])(?:set-)?cookies?(?![\w-])'
    rf'|(?<![{_CYR_WORD}])кук(?:и|а|у|ов|ам|ами|ах|ис\w*)?(?![{_CYR_WORD}]))'
    r'[^\n.!?]{0,45}$',
    re.I,
)

NON_COOKIE_KEYS = RFC_ATTR_NAMES | frozenset({
    'http', 'https', 'host', 'port', 'url', 'uri', 'src', 'dst', 'ip', 'method',
    'status', 'code', 'type', 'level', 'time', 'timestamp', 'date', 'msg', 'message',
    'error', 'err', 'len', 'length', 'size', 'count', 'timeout', 'ttl', 'age',
    'name', 'value', 'key', 'val', 'field', 'header', 'headers', 'body', 'data',
    'content-type', 'user-agent', 'accept', 'referer', 'origin', 'cache-control',
    'charset', 'encoding', 'format', 'lang', 'language', 'locale', 'version', 'ver',
    'env', 'mode', 'debug', 'enabled', 'disabled', 'active', 'valid', 'ok',
    'file', 'line', 'func', 'module', 'class', 'service', 'app',
    'cookie', 'set-cookie', 'cookies',
})

COOKIE_PAIR_RE = re.compile(
    r'(?<![\w.-])([A-Za-z_][A-Za-z0-9._-]{0,63})=([A-Za-z0-9_.~%+=:/-]{1,1024})'
)
TRAILING_PUNCT_ALL = '.,;:!?)]}\'"»`>'

STD_COOKIE_KEYS = re.compile(
    r'^(?:'
    r'session_?id|sessionid2?|sess_?id|jsessionid|phpsessid|aspsessionid|asp\.net_sessionid'
    r'|laravel_session|rack\.session|django_session|user_session|web_session|app_session|auth_session'
    r'|session_token|session_key|sess_token|auth_sid|user_sid|sid_token'
    r'|csrf_?token|xsrf_?token|csrf-token|xsrf-token|_csrf'
    r'|auth_cookie|session_cookie|remember_token|remember_me|rememberme'
    r'|connect\.sid|__(?:Host|Secure|cf)-[A-Za-z0-9._-]+'
    r'|_(?:ga|gid|gat|gcl_au|ym_uid|ym_d|ym_isad|fbp|fbc|clck|clsk)'
    r'|cf_clearance|__cfduid|__cf_bm|yandexuid|bx_user_id'
    r')$',
    re.I,
)

NUMERIC_ANALYTICS_KEYS = re.compile(
    r'^(?:_(?:ga|gid|gat|gcl_au|ym_uid|ym_d|fbp|fbc|clck|clsk)|yandexuid|bx_user_id)$',
    re.I,
)
_NUMERIC_ANALYTICS_VAL = re.compile(r'^(?:\d{10,32}|\d+(?:\.\d+){2,6})$')


def _clean_right_end(text: str, s: int, e: int) -> int:
    while e > s and text[e - 1] in TRAILING_PUNCT_ALL:
        e -= 1
    return e


def _looks_like_cookie_val(val: str, min_len: int = 6) -> bool:
    if len(val) < min_len or EMPTY_VAL.match(val):
        return False
    if val.startswith(('http://', 'https://', '/', './', '../')):
        return False
    if val.isalpha() and (val.islower() or val.istitle()):
        return False
    return True


def _overlaps_any(a: int, b: int, intervals: list[tuple[int, int]]) -> bool:
    for s, e in intervals:
        if a < e and s < b:
            return True
    return False


def apply(text: str, spans: list) -> list:
    """Добавляет пропущенные COOKIE строго на свободные интервалы без любых пересечений."""
    out = list(spans)
    occupied: list[tuple[int, int]] = [(int(sp[0]), int(sp[1])) for sp in out]

    for m in COOKIE_PAIR_RE.finditer(text):
        s = m.start()
        if s > 0 and text[s - 1] in ('?', '&'):
            continue
        key = m.group(1)
        key_l = key.lower()
        if key_l in RFC_ATTR_NAMES:
            continue
        e = _clean_right_end(text, s, m.end())
        eq_pos = s + len(key)
        if e <= eq_pos + 1:
            continue
        val = text[eq_pos + 1:e]
        if EMPTY_VAL.match(val):
            continue

        # Жесткий запрет любого пересечения со всеми существующими и уже добавленными спанами
        if _overlaps_any(s, e, occupied):
            continue

        ls = text.rfind('\n', 0, s) + 1
        le = text.find('\n', e)
        if le == -1:
            le = len(text)
        left_line = text[ls:s]
        right_line = text[e:le]

        matched = False

        # 1. RFC 6265 Set-Cookie атрибуты справа на той же строке
        if len(val) >= 3 and RFC_ATTR_FOLLOW.match(right_line):
            n_attrs = len(RFC_ATTR_ONE.findall(right_line))
            if n_attrs >= 2 and RFC_ATTR_STRONG.search(right_line):
                matched = True

        # 2a. Слово cookie / set-cookie / куки на той же строке слева (в пределах 60 зн.)
        if not matched and key_l not in NON_COOKIE_KEYS and _looks_like_cookie_val(val, 6):
            cues = list(COOKIE_CUE_WORD.finditer(left_line))
            if cues:
                between = left_line[cues[-1].end():]
                if len(between) <= 60 and '. ' not in between and not re.search(r'[?!]\s', between):
                    matched = True

        # 2b. Упоминание cookie / set-cookie / куки на непосредственно предыдущей строке
        if not matched and ls > 0 and key_l not in NON_COOKIE_KEYS and _looks_like_cookie_val(val, 12):
            if not left_line.strip(' \t\u00a0-*•`"\'«'):
                prev_end = ls - 1
                if prev_end > 0 and text[prev_end - 1] == '\r':
                    prev_end -= 1
                prev_start = text.rfind('\n', 0, prev_end) + 1
                prev_line = text[prev_start:prev_end]
                if COOKIE_HEADER_PREV_LINE.search(prev_line):
                    if (any(c.isdigit() for c in val) and any(c.isalpha() for c in val)) or _NUMERIC_ANALYTICS_VAL.match(val):
                        matched = True

        # 3. Стандартные имена сессионных/CSRF/аналитических cookie (включая числовые аналитические)
        if not matched and STD_COOKIE_KEYS.match(key):
            if _looks_like_cookie_val(val, 6):
                if any(c.isdigit() for c in val) and any(c.isalpha() for c in val):
                    matched = True
                elif NUMERIC_ANALYTICS_KEYS.match(key) and _NUMERIC_ANALYTICS_VAL.match(val):
                    matched = True

        if not matched:
            continue

        out.append((int(s), int(e), TARGET))
        occupied.append((int(s), int(e)))

    return out


apply_rules = apply

# --- Параметры правила для реестра группы g6 ---
RULE_ID: str = 'cookie_fn'
GROUP: str = "g6"
STAGE: str = 'B26'
STAGE_STEP: int = 1
ORDER_IDX: int = 51
ENV_FLAG: str = 'PII_B23_COOKIE_FN'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = 'f38cca45cb556f0640b5f5cc9b58a8774a1643c8f355cd62d5a7305d71a079d4'
AFFECTED_TYPES: tuple[str, ...] = ('COOKIE',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b26:cookie_fn'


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

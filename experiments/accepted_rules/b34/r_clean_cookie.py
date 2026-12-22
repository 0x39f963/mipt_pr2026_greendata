"""Правило для COOKIE группы b34: снимает ложные ответы COOKIE в журналах и технических
текстах и поправляет границы оставшихся.

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети.
"""
from __future__ import annotations

from collections import defaultdict as _defaultdict, deque as _deque
from dataclasses import dataclass as _dataclass
from typing import Sequence

try:
    from pii.contracts import Span
except ImportError:  # pragma: no cover - запасной класс, если пакета pii нет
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
"""Правило постобработки COOKIE: снимает ложные ответы и чинит границы.

Построено только на HTTP RFC 6265, синтаксисе структурных журналов, командной строки, URL
и переменных окружения, а также на открытых обучающих документах и синтетических журналах.
Без зависимостей вне стандартной библиотеки Python; детерминированно, идемпотентно, меняет ТОЛЬКО ответы COOKIE.
"""

import re

# Префикс заголовка HTTP Cookie (RFC 6265) на той же строке
_HEADER_RE = re.compile(r"\b(?:set-)?cookie\s*[:=]", re.I)
# Общая подсказка о cookie в ближнем окне слева
_COOKIE_WORD_RE = re.compile(r"(?:cookie|куки|set-cookie)", re.I)
# URL прямо перед ответом на той же строке (без пробела между ними)
_URL_PREFIX_RE = re.compile(r"[a-z][a-z0-9+.-]{1,15}://[^\s\"'<>`()\[\]{}]+$", re.I)
# Продолжение значения cookie по RFC 6265 (без пробелов, кавычек, ';', ',', '\', скобок и разметки Markdown '`', '*')
_VAL_CONT_RE = re.compile(r'[^\s"\';,\\<>«»`()\[\]{}*]+')

# Имена атрибутов Set-Cookie по RFC 6265 (это не значения cookie)
_COOKIE_ATTRS = frozenset({
    "path", "domain", "expires", "max-age", "max_age",
    "samesite", "same_site", "secure", "httponly", "http_only",
    "priority", "partitioned", "version", "comment", "commenturl",
    "discard", "port",
})

# Ключи конфигурации и метаданных, которые описывают поведение cookie, а не хранят секрет
_COOKIE_META_KEYS = frozenset({
    "cookie_policy", "cookie_domain", "cookie_path", "cookie_secure",
    "cookie_httponly", "cookie_samesite", "cookie_name", "cookie_prefix",
    "cookie_max_age", "cookie_expires", "cookie_ttl", "cookie_flags",
    "cookie_jar", "cookie_file", "cookie_store", "cookie_enabled",
    "cookie_mode", "cookie_version", "cookie_header", "cookie_secret",
})

# Общие ключи сессии, которыми в системных журналах часто называют числовые ID сессий ОС, СУБД и процессов
_GENERIC_SESSION_KEYS = frozenset({
    "session", "sid", "session_id", "sessionid", "sessid",
})

# Имена cookie, в которых точка законна
_ALLOWED_DOTTED_COOKIE_KEYS = frozenset({
    "connect.sid", "asp.net_sessionid",
})

# Известные имена cookie (считаются cookie даже вне строки заголовка Cookie:)
_STANDALONE_COOKIE_KEY_RE = re.compile(
    r"^(?:session_?id|session|sessid|sid|jsessionid|phpsessid|asp\.net_sessionid|"
    r"csrf_?token|csrf-token|xsrf_?token|xsrf-token|auth_?token|auth-token|"
    r"remember_?token|remember-token|session_?token|session-token|"
    r"connect\.sid|_ga|_gid|_ym_uid|_fbp|__(?:Host|Secure)-.+)$",
    re.I,
)

# Идентификатор сессии (решение владельца: в журнале это COOKIE): части sid, sess, session, sessid, sessionid
# (auth.sid, laravel_session) или семейство PHPSESSID/JSESSIONID/ASPSESSIONID…
_SESSION_PARTS = frozenset("sid sess session sessid sessionid".split())
_SESSION_FAMILY_RE = re.compile(r"[a-z]{0,8}sess(?:ion)?id[a-z]{0,12}", re.I)
_NOT_SESSION_PARTS = frozenset((
    "token key secret cookie timeout ttl duration expires expiry lifetime length count state status start end "
    "time name store").split())
# Части имени, которые не идентифицируют человека или сессию: настройки интерфейса и ID запросов.
# Применяются и к имени с частью session (session_trace_id), но не к известным именам cookie (__Host-…).
_NOT_ID_PARTS = frozenset((
    "lang language locale theme ui view sort layout mode currency tz timezone density promo slot ab "
    "banner font color scheme rounding unit ref trace traceid request req rid requestid correlation span txn "
    "transaction etag version build").split())


def _name_parts(key: str) -> list[str]:
    return [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+|[^\W\d_]+", key)]


def _session_key(key: str) -> bool:
    parts = _name_parts(key)
    if _NOT_SESSION_PARTS.intersection(parts):
        return False
    return bool(_SESSION_PARTS.intersection(parts)) or bool(_SESSION_FAMILY_RE.fullmatch(key))


def _not_identifying(key: str) -> bool:
    if _STANDALONE_COOKIE_KEY_RE.fullmatch(key):
        return False
    return bool(_NOT_ID_PARTS.intersection(_name_parts(key)))


# Шаблоны технических значений, которые не являются cookie
_WIN_SID_RE = re.compile(r"^S-\d-\d+(?:-\d+)+$", re.I)
_HEX_INT_RE = re.compile(r"^0[xX][0-9a-fA-F]+$")
_ISO_DATE_RE = re.compile(
    r"^\d{4}[-/]\d{2}[-/]\d{2}(?:[T _]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?Z?)?$"
    r"|^\d{2}\.\d{2}\.\d{4}$"
)
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?:[:/]\d+)?$")
_SEMVER_RE = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][\w.-]+)?$", re.I)
_REPEATED_CHAR_RE = re.compile(r"^(.)\1{5,}$")
_PLACEHOLDER_VAL_RE = re.compile(
    r"^(?:\$\{|\{\{|\{|<|\[|%[^%\s]+%$|\$[A-Z_][A-Z0-9_]*$|\*+$)"
)
_PLACEHOLDER_PREFIX_RE = re.compile(
    r"^(?:your|my|fake|mock|dummy|sample|example|placeholder|replace|insert|enter)[_-]",
    re.I,
)
_DOTTED_ALPHA_RE = re.compile(r"^[A-Za-z]+(?:\.[A-Za-z]+)+$")
_UPPER_SNAKE_RE = re.compile(r"^[A-Z]+(?:_[A-Z]+)+$")
_ALPHA_WORD_NO_DIGIT_RE = re.compile(r"^[A-Za-z]+(?:[-_][A-Za-z]+)*$")
_WIN_DRIVE_PATH_RE = re.compile(r"^[A-Za-z]:\\")

_SENTINEL_VALS = frozenset({
    "null", "none", "nil", "empty", "true", "false", "redacted", "masked", "hidden",
    "omitted", "scrubbed", "sanitized", "changeme", "placeholder", "example", "sample",
    "dummy", "default", "unknown", "undefined", "invalid", "missing", "absent", "present",
    "expired", "revoked", "deleted", "removed", "cleared", "disabled", "enabled",
    "required", "optional", "ignored", "bypassed", "rejected", "accepted", "granted",
    "denied", "verified", "unverified", "opened", "closed", "started", "stopped",
    "created", "destroyed", "terminated", "active", "inactive", "pending", "running",
    "waiting", "failed", "timeout", "established", "disconnected", "authenticated",
    "unauthenticated", "interactive", "background", "desktop", "console", "anonymous",
    "internal", "external", "primary", "secondary", "readonly", "readwrite", "localhost",
    "production", "staging", "development", "testing", "strict", "persistent",
    "same-origin", "strict-origin", "no-referrer", "always", "never", "inherit",
    "manual", "automatic", "success", "failure", "warning", "critical", "healthy",
    "unhealthy", "postgres", "postgresql", "mysql", "oracle", "master", "replica",
    "worker", "client", "server", "browser", "mobile", "systemd", "service", "daemon",
    "kernel", "network", "storage", "memory",
})

_TRAILING_PUNCT = ".,:;!?)]}*`\"'\\"
_MIN_VALUE_LEN = 6
_CONTEXT_WINDOW = 160


def _header_state(left_line: str) -> tuple[bool, bool]:
    """Возвращает (есть ли заголовок на строке, внутри ли значения заголовка) по RFC 6265 и разметке журнала."""
    matches = list(_HEADER_RE.finditer(left_line))
    if not matches:
        return False, False
    between = left_line[matches[-1].end():]
    b_lstrip = between.lstrip(" \t")
    if b_lstrip and b_lstrip[0] in ('"', "'", "`"):
        q = b_lstrip[0]
        rest = b_lstrip[1:]
        if q in rest:
            return True, False
        if rest.strip() and not rest.rstrip().endswith(";"):
            return True, False
        return True, True
    if any(ch in between for ch in ('"', "'", "`", ",", "|", "}", "]", ")", "\t")):
        return True, False
    b_clean = between.strip()
    if not b_clean or b_clean.endswith(";") or b_clean in ("*", "**", "***", "«", "["):
        return True, True
    return True, False


def _trim_right(text: str, start: int, end: int, line_start: int) -> int:
    """Отрезает с конца ответа COOKIE обрамляющую, концевую и Markdown-пунктуацию."""
    cur = end
    while cur > start and text[cur - 1] in _TRAILING_PUNCT:
        if text[cur - 1] == "*":
            is_md = (start > line_start and text[start - 1] == "*") or text[max(start, cur - 2):cur] == "**"
            if not is_md:
                break
        cur -= 1
    return cur


def _apply_with_flags(
    text: str,
    spans: list[tuple[int, int, str]],
    *,
    enable_a: bool = True,
    enable_b: bool = True,
    enable_c: bool = True,
    enable_d: bool = True,
    stats: dict[str, int] | None = None,
) -> list[tuple[int, int, str]]:
    """Внутренняя реализация с переключателями подправил, чтобы проверять их вклад по отдельности."""
    out: list[tuple[int, int, str]] = []
    seen_cookie: set[tuple[int, int]] = set()
    n = len(text)

    def _rec(key: str) -> None:
        if stats is not None:
            stats[key] = stats.get(key, 0) + 1

    for sp in spans:
        s, e, t = int(sp[0]), int(sp[1]), str(sp[2])
        if t != "COOKIE":
            out.append((s, e, t))
            continue
        if s < 0 or e > n or s >= e:
            out.append((s, e, t))
            continue

        ls = text.rfind("\n", 0, s) + 1
        left_line = text[ls:s]
        # «Cookie: prefs=uid=…»: внешнее имя держит пару, состояние заголовка считаем до него
        holder = re.search(r"[A-Za-z_][\w.-]{0,63}=$", left_line)
        has_hdr, in_hdr = _header_state(left_line[:holder.start()] if holder else left_line)
        has_ckw = in_hdr or bool(_COOKIE_WORD_RE.search(text[max(0, s - _CONTEXT_WINDOW):s]))

        prev_ch = text[s - 1] if s > ls else ""
        left_trunc = bool(prev_ch and (prev_ch.isalnum() or prev_ch in "_."))

        # Восстанавливаем начало полного ключа (для разбора синтаксиса, пока ничего не меняя)
        ks = s
        while ks > ls and (text[ks - 1].isalnum() or text[ks - 1] in "_.-"):
            ks -= 1
        full_prefix_char = text[ks - 1] if ks > ls else ""

        # Восстанавливаем конец полного значения (сначала расширяем, потом обрезаем)
        te = _trim_right(text, s, e, ls)
        if te == e:
            m_ext = _VAL_CONT_RE.match(text, e)
            ext_e = m_ext.end() if m_ext else e
            ve = _trim_right(text, s, ext_e, ls)
        else:
            ve = te

        clean_raw = text[s:te]
        full_tok = text[ks:max(te, ve)]

        has_eq = "=" in clean_raw and not any(c.isspace() for c in clean_raw)
        if has_eq:
            raw_k, raw_v = clean_raw.split("=", 1)
            full_k, full_v = full_tok.split("=", 1) if "=" in full_tok else (raw_k, raw_v)
        else:
            raw_k, raw_v = "", clean_raw
            full_k, full_v = "", full_tok
        fk_low = full_k.lower()
        rk_low = raw_k.lower()

        # --- Подправило A: битые значения, URL, команды, атрибуты RFC и значения, не похожие на cookie ---
        if enable_a:
            if not has_eq or not raw_k or not full_v:
                _rec("A_malformed")
                continue
            if (
                prev_ch in ("?", "&", "%", "/", "@")
                or _URL_PREFIX_RE.search(left_line)
                or "://" in full_v
                or "\\" in full_v
                or "@" in full_v
                or full_v.startswith(("/", "./", "../", "~/"))
                or _WIN_DRIVE_PATH_RE.match(full_v)
            ):
                _rec("A_url_or_path")
                continue
            if full_k.startswith("-") or full_prefix_char == "-":
                _rec("A_cli_flag")
                continue
            if fk_low in _COOKIE_ATTRS or rk_low in _COOKIE_ATTRS:
                _rec("A_cookie_attr")
                continue
            if fk_low in _COOKIE_META_KEYS:
                _rec("A_cookie_meta")
                continue
            if _not_identifying(full_k):
                _rec("A_not_identifying")
                continue
            if fk_low in ("cookie", "set-cookie", "cookies") and "=" not in full_v:
                _rec("A_cookie_config")
                continue
            if len(full_v) < _MIN_VALUE_LEN:
                _rec("A_short_val")
                continue
            fv_low = full_v.lower()
            if (
                _WIN_SID_RE.fullmatch(full_v)
                or _HEX_INT_RE.fullmatch(full_v)
                or _ISO_DATE_RE.fullmatch(full_v)
                or _IPV4_RE.fullmatch(full_v)
                or _SEMVER_RE.fullmatch(full_v)
                or _REPEATED_CHAR_RE.fullmatch(full_v)
                or _PLACEHOLDER_VAL_RE.search(full_v)
                or _PLACEHOLDER_PREFIX_RE.match(full_v)
                or fv_low in _SENTINEL_VALS
            ):
                _rec("A_non_cookie_val")
                continue
            if not in_hdr:
                if _DOTTED_ALPHA_RE.fullmatch(full_v) or _UPPER_SNAKE_RE.fullmatch(full_v):
                    _rec("A_ident_or_enum_val")
                    continue
                if len(full_v) <= 22 and _ALPHA_WORD_NO_DIGIT_RE.fullmatch(full_v):
                    _rec("A_word_val")
                    continue
                if "." in full_k and fk_low not in _ALLOWED_DOTTED_COOKIE_KEYS and not _session_key(full_k):
                    _rec("A_dotted_prop_key")
                    continue
                if fk_low in _GENERIC_SESSION_KEYS and full_v.isdigit() and not has_ckw:
                    _rec("A_generic_sess_digits")
                    continue

        # --- Подправило B: фильтр захвата самого заголовка Cookie (RFC 6265, структурные журналы) ---
        if enable_b:
            if has_hdr and not in_hdr and not _STANDALONE_COOKIE_KEY_RE.fullmatch(full_k) and not _session_key(full_k):
                _rec("B_header_leak")
                continue

        # --- Подправило C: фильтр ложных ответов NER на переменных окружения, кусках токенов и коротких значениях ---
        if enable_c:
            if full_k.isupper() and "_" in full_k and not in_hdr:
                _rec("C_upper_env")
                continue
            if left_trunc and not has_ckw:
                _rec("C_left_trunc_no_ctx")
                continue
            if len(raw_v) < _MIN_VALUE_LEN and not has_ckw:
                _rec("C_raw_short_no_ctx")
                continue

        # --- Подправило D: идемпотентная починка границ оставшихся COOKIE (расширить, потом обрезать) ---
        new_s, new_e = s, e
        if enable_d and has_eq:
            # Расширяем вправо по сплошным знакам значения RFC 6265, затем обрезаем обрамляющую и концевую пунктуацию
            new_e = max(te, ve)
            if new_e <= new_s:
                new_e = e
            # Расширяем влево настоящие ключи cookie, обрезанные посреди имени, если контекст cookie явный
            if left_trunc and has_ckw and prev_ch != ".":
                ls_ext = s
                while ls_ext > ls and (text[ls_ext - 1].isalnum() or text[ls_ext - 1] in "_-"):
                    ls_ext -= 1
                if ls_ext < s and not text[ls_ext].startswith("-"):
                    new_s = ls_ext
            if (new_s, new_e) != (s, e):
                _rec("D_boundary_repaired")

        key_pair = (new_s, new_e)
        if key_pair in seen_cookie:
            _rec("D_dedup")
            continue
        seen_cookie.add(key_pair)
        out.append((new_s, new_e, t))

    return out


def apply(text: str, spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """Снимает ложные COOKIE в журналах и технических текстах и чинит границы COOKIE.

    Args:
        text: текст документа.
        spans: список ответов (start, end, entity_type).

    Returns:
        Обновленный список (start, end, entity_type); ответы других типов не меняются.
    """
    return _apply_with_flags(text, spans)


# --- Паспорт правила для реестра группы b34 ---
RULE_ID: str = 'b34_clean_cookie'
GROUP: str = "b34"
STAGE: str = "B34"
STAGE_STEP: int = 1
ORDER_IDX: int = 66
ENV_FLAG: str = 'PII_B34_CLEAN_COOKIE'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = 'bd5ff67e1d3750975386f46bfb575206c712bbe3a2cbd990f3ba2febea4cd2a1'
AFFECTED_TYPES: tuple[str, ...] = ('COOKIE',)
VENDORED_DEPS: tuple[tuple[str, str], ...] = ()
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b34:b34_clean_cookie'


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

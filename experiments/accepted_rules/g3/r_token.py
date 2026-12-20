"""Правило постобработки для поля ТОКЕН.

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
"""Добор пропусков (FN) типа ТОКЕН.

Контракт: apply(text, spans) -> spans.
- Никогда не удаляет и не изменяет существующие ответы (включая ТОКЕН и все прочие типы),
  чтобы не пересекаться с фильтром ложных ответов r_r3 и гарантировать 0 потерь верных.
- Новые ответы ТОКЕН добавляются только на свободные интервалы, не пересекающиеся
  ни с одним существующим ответом.
- Работает без моделей и без сети, только на общих объяснимых правилах.
"""

import re
from typing import Iterable

TARGET_TYPE = 'ТОКЕН'

# ---------- Признак технического текста / журнала (по строению строк вокруг ответа) ----------
_WIN_LINES = 3
_TS_LINE = re.compile(r'^\W{0,3}(\d{2,4}[-./]\d{1,2}[-./]\d{1,4}|\d{1,2}:\d{2}:\d{2}|\d{9,13}\b|[A-Z][a-z]{2} +\d{1,2} )')
_LEVEL = re.compile(r'\b(INFO|WARN|WARNING|ERROR|DEBUG|TRACE|FATAL|CRITICAL)\b')
_KV_PAIR = re.compile(r'\w[\w.-]*[=:][^\s=:]')
_JSONK = re.compile(r'"[\w.-]+"\s*:')
_CODE_CHAR = re.compile(r'[{}\[\]();=<>/\\`$_]')
_LOG_STRONG_LINE = re.compile(
    r'^\W{0,3}(\d{9,13}\b|[A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2})'
    r'|(?:^|[\s\[(|])(INFO|WARN|WARNING|ERROR|DEBUG|TRACE|FATAL|CRITICAL)(?:[\s\]:|]|$)'
    r'|\b(HTTP/[12]\.\d|GET /|POST /|PUT /|DELETE /|curl\s+-|diff --git|@@ -\d+,\d+ \+\d+,\d+ @@)\b'
)
_RU_WORD = re.compile(r'[а-яё]{3}', re.I)


def _tech_line(ln: str) -> bool:
    st = ln.lstrip()
    if _TS_LINE.search(ln) or _LEVEL.search(ln) or len(_KV_PAIR.findall(ln)) >= 2:
        return True
    if st[:1] in ('{', '[', '"', '<') or _JSONK.search(ln):
        return True
    return len(_CODE_CHAR.findall(ln)) >= 3 and not _RU_WORD.search(ln)


def _window_lines(text: str, a: int, b: int) -> list[str]:
    lo = text.rfind('\n', 0, a) + 1
    hi = text.find('\n', b)
    hi = len(text) if hi < 0 else hi
    lines = [text[lo:hi]]
    p = lo - 1
    up = 0
    while p > 0 and up < _WIN_LINES:
        q = text.rfind('\n', 0, p) + 1
        ln = text[q:p]
        if ln.strip():
            lines.append(ln)
            up += 1
        p = q - 1
    p = hi + 1
    dn = 0
    while p < len(text) and dn < _WIN_LINES:
        q = text.find('\n', p)
        q = len(text) if q < 0 else q
        ln = text[p:q]
        if ln.strip():
            lines.append(ln)
            dn += 1
        p = q + 1
    return [x for x in lines if x.strip()]


def looks_technical(text: str, a: int, b: int) -> bool:
    lines = _window_lines(text, a, b)
    if len(lines) < 2:
        return False
    return 2 * sum(_tech_line(x) for x in lines) >= len(lines)


def looks_log_stream(text: str, a: int, b: int) -> bool:
    """Строгий признак системного журнала / git-диффа / HTTP-трассы (в отличие от таблиц и .env)."""
    lines = _window_lines(text, a, b)
    if not lines:
        return False
    return any(_LOG_STRONG_LINE.search(x) for x in lines)


# ---------- Общие фильтры значения и контекста ----------
_PLACEHOLDER_RE = re.compile(
    r'^(?:null|none|empty|true|false|redacted|changeme|placeholder|example|sample|dummy|test|token|secret|'
    r'your[_-].+|my[_-].+|insert[_-].+|replace[_-].+|[*•xXхХ._-]+)$',
    re.I,
)
_FILE_EXT_RE = re.compile(
    r'\.(?:js|ts|jsx|tsx|py|rb|go|rs|java|kt|cpp|hpp|c|h|cs|php|json|ya?ml|toml|ini|cfg|conf|xml|html?|css|scss|'
    r'png|jpe?g|gif|svg|webp|ico|pdf|docx?|xlsx?|pptx?|txt|md|log|csv|tsv|sql|zip|gz|bz2|xz|tar|7z|rar|sh|bash|'
    r'exe|dll|so|dylib|jar|war|whl|deb|rpm|apk|ipa|iso|bin|dat|db|sqlite)$',
    re.I,
)
_DATE_OR_VER_RE = re.compile(
    r'^(?:\d{4}[-./_]\d{2}[-./_]\d{2}(?:[T _-]\d{2}[:.-]\d{2}(?:[:.-]\d{2})?(?:Z|[+-]\d{2}:?\d{2})?)?|'
    r'v?\d+\.\d+(?:\.\d+){0,3}(?:[-._]?(?:alpha|beta|rc|dev|pre|post|rev|build|final|release)\w*)?)$',
    re.I,
)
_IPV4_RE = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?$')
_MAC_RE = re.compile(r'^[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}$', re.I)
_URL_PREFIX_RE = re.compile(r'^(?:https?://|ftp://|ssh://|ws://|wss://|www\.)', re.I)

_STOP_KEY_RE = re.compile(
    r'(?:^|[_.-])(?:hash|md5|sha\d*|ssdeep|tlsh|trace|span|request|req|correlation|transaction|tx|'
    r'order|user|account|session|client_id|app_id|tenant|org|project|object|event|message|doc|record|'
    r'cursor|etag|checksum|digest|fingerprint|commit|parent|tree|blob|ref|branch|tag|version|build|'
    r'public|pub|ssh|gpg|pgp|cert|pem|rsa|ecdsa|ed25519|idempotency|cache|redis|routing|partition|'
    r'primary|foreign|sort|search|query|index|bucket|file|path|dir|url|uri|host|domain|addr|ip|port|'
    r'locale|lang|color|icon|label|name|type|group|row|col|table|schema|db|database|pass|password|passwd|pwd|'
    r'login|username|email|mail|phone|sec-websocket)(?:$|[_.-])',
    re.I,
)
_STOP_CTX_LEFT_RE = re.compile(
    r'(?:hash|md5|sha\d*|ssdeep|tlsh|trace_?id|span_?id|request_?id|correlation_?id|transaction_?id|'
    r'order_?id|user_?id|session_?id|client_?id|account_?id|tenant_?id|project_?id|sec-websocket-(?:key|accept)|'
    r'etag|checksum|digest|fingerprint|commit|git\b|public[\s_-]?key|ssh[\s_-]?key|gpg|pgp|'
    r'хэш|хеш|отпечат|коммит|публичн\w*\s+ключ|открыт\w*\s+ключ|идентификатор|ghsa-?)',
    re.I,
)
_CLI_FLAG_LEFT_RE = re.compile(r'(?:^|\s)--?(?:[\w-]*-)?$')
_TRAIL_STRIP = '.,;)]}\'"`»*'


def _clean_right_bound(text: str, a: int, b: int) -> int:
    while b > a and text[b - 1] in _TRAIL_STRIP:
        b -= 1
    return b


def _is_valid_token_value(val: str, *, min_len: int = 12, require_digit: bool = True, allow_special: bool = False) -> bool:
    if len(val) < min_len or len(val) > 512:
        return False
    if _PLACEHOLDER_RE.fullmatch(val):
        return False
    if _URL_PREFIX_RE.match(val) or '://' in val or '@' in val:
        return False
    if _FILE_EXT_RE.search(val) or _DATE_OR_VER_RE.fullmatch(val):
        return False
    if _IPV4_RE.fullmatch(val) or _MAC_RE.fullmatch(val):
        return False
    if '/' in val and not ('+' in val or val.endswith('=')):
        # Исключаем пути каталогов вроде a/b/c, допуская только base64 с '+' или '='
        if val.count('/') >= 2 or re.search(r'/[a-z]{2,}', val):
            return False
    if not allow_special:
        if not re.fullmatch(r'[A-Za-z0-9_+./~=-]+', val):
            return False
    else:
        if not re.fullmatch(r'[A-Za-z0-9_+./~=!#$%-]+', val):
            return False
    has_alpha = any('A' <= c <= 'Z' or 'a' <= c <= 'z' for c in val)
    has_digit = any('0' <= c <= '9' for c in val)
    if not has_alpha:
        return False
    if require_digit and not has_digit:
        return False
    # Отсекаем строки из одного повторяющегося символа или тривиальных повторов
    if len(set(val)) < 5:
        return False
    return True


def _left_not_attached_to_path_or_flag(text: str, a: int) -> bool:
    if a > 0 and text[a - 1] in '/\\':
        return False
    left = text[max(0, a - 40):a]
    if _CLI_FLAG_LEFT_RE.search(left):
        return False
    return True


# ---------- Правило 1: K_PREFIX (известные промышленные префиксы токенов) ----------
_KNOWN_PREFIX_PATTERNS = (
    # OpenAI / Anthropic / стандартные sk- ключи
    re.compile(r'(?<![A-Za-z0-9_/-])sk-(?:proj-|ant-|live-|test-|svcacct-)?[A-Za-z0-9_-]{20,128}(?![A-Za-z0-9_/-])'),
    # GitLab PAT / runner / oauth / deploy
    re.compile(r'(?<![A-Za-z0-9_/-])gl(?:pat|rt|oas|cbt)-[A-Za-z0-9_-]{16,64}(?![A-Za-z0-9_/-])'),
    # Yandex OAuth / IAM
    re.compile(r'(?<![A-Za-z0-9_/-])(?:y0_[A-Za-z0-9_-]{20,128}|(?:AQVN|AQAA)[A-Za-z0-9_-]{20,128}|t1\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_/-])'),
    # VK access token
    re.compile(r'(?<![A-Za-z0-9_./-])vk1\.a\.[A-Za-z0-9_-]{20,256}(?![A-Za-z0-9_/-])'),
    # Telegram Bot token
    re.compile(r'(?<![A-Za-z0-9_/-])\d{7,12}:AA[A-Za-z0-9_-]{25,50}(?![A-Za-z0-9_/-])'),
    # GitHub fine-grained PAT / HuggingFace / Google AIza / npm / PyPI / Stripe-extended
    re.compile(r'(?<![A-Za-z0-9_/-])(?:github_pat_[A-Za-z0-9_]{20,120}|hf_[A-Za-z0-9]{20,64}|AIza[A-Za-z0-9_-]{30,45}|npm_[A-Za-z0-9]{20,64}|pypi-[A-Za-z0-9_-]{20,128}|(?:sk|pk|rk|whsec)_(?:live|test|proj|dev|prod)_[A-Za-z0-9_-]{12,128})(?![A-Za-z0-9_/-])'),
)


def _find_known_prefix(text: str) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for rx in _KNOWN_PREFIX_PATTERNS:
        for m in rx.finditer(text):
            a, b = m.span()
            b = _clean_right_bound(text, a, b)
            val = text[a:b]
            if not _left_not_attached_to_path_or_flag(text, a):
                continue
            # Для sk- и glpat- требуем наличие и букв, и цифр (защита от обычных слов с дефисами)
            if val.startswith(('sk-', 'gl')):
                body = val.split('-', 1)[1]
                if not (any(c.isdigit() for c in body) and any(c.isalpha() for c in body)):
                    continue
            if len(val) >= 16 and len(set(val)) >= 6:
                out.append((a, b))
    return out


# ---------- Правило 2: K_ENV_KV (переменные окружения, конфиги, JSON, HTTP-заголовки, обратные кавычки) ----------
_ENV_TOKEN_KEY_SUFFIX = re.compile(
    r'(?:^|[_.-])(?:token|api[_-]?key|apikey|client[_-]?secret|api[_-]?secret|app[_-]?secret|'
    r'webhook[_-]?secret|signing[_-]?secret|auth[_-]?secret|jwt[_-]?secret|oauth[_-]?secret|'
    r'bot[_-]?secret|service[_-]?secret|secret[_-]?key|access[_-]?key|private[_-]?key|'
    r'signing[_-]?key|auth[_-]?key|master[_-]?key|encryption[_-]?key|service[_-]?key|'
    r'bot[_-]?key|consumer[_-]?key|consumer[_-]?secret|bearer)$',
    re.I,
)
_ENV_UPPER_KEY_SUFFIX = re.compile(r'^[A-Z][A-Z0-9_]{2,40}_KEY$')

_KV_ASSIGN_RE = re.compile(
    r'(?<![A-Za-z0-9_.-])["\'`]?([A-Za-z][A-Za-z0-9_.-]{1,48})["\'`]?'
    r'[ \t]*([:=])[ \t]*(?:(?:Bearer|Token|OAuth|ApiKey)[ \t]+)?(["\'`«]?)'
    r'([^\s"\'`«»|,;<>()\[\]{}]{12,512})',
    re.I,
)


def _find_env_kv(text: str, *, allow_upper_key: bool = True) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for m in _KV_ASSIGN_RE.finditer(text):
        key = m.group(1)
        sep = m.group(2)
        a, b = m.span(4)
        b = _clean_right_bound(text, a, b)
        if b <= a:
            continue
        is_strong_key = bool(_ENV_TOKEN_KEY_SUFFIX.search(key))
        is_upper_key = allow_upper_key and sep == '=' and bool(_ENV_UPPER_KEY_SUFFIX.match(key))
        if not (is_strong_key or is_upper_key):
            continue
        if _STOP_KEY_RE.search(key):
            continue
        # В техтекстах/логах допускаем только сильные ключи, а в системных журналах/диффах требуем len>=16
        tech = looks_technical(text, a, b)
        log_stream = looks_log_stream(text, a, b)
        if tech and not is_strong_key and log_stream:
            continue
        val = text[a:b]
        allow_spec = (sep == '=' and key.isupper() and not log_stream)
        min_l = 16 if log_stream else 12
        if not _is_valid_token_value(val, min_len=min_l, require_digit=True, allow_special=allow_spec):
            continue
        # Для коротких (12-15) требуем и заглавные, и строчные, и цифры (или префикс с '_')
        if len(val) < 16:
            has_u = any('A' <= c <= 'Z' for c in val)
            has_l = any('a' <= c <= 'z' for c in val)
            if not (has_u and has_l):
                continue
        if not _left_not_attached_to_path_or_flag(text, a):
            continue
        out.append((a, b))
    return out


# ---------- Правило 3: K_COLON_TABLE (подписанные строки с ':' и ячейки таблиц '|') ----------
_LABEL_RU_EN_STRONG = re.compile(
    r'(?:токен\w*|api[-_\s]?ключ\w*|'
    r'ключ\w*\s+(?:доступа|api|апи|интеграц\w*|авториз\w*|аутентиф\w*|прилож\w*|бот\w*|сервис\w*|клиент\w*|подпис\w*|вебхук\w*|безопасн\w*)|'
    r'(?:секретн\w*|приватн\w*|клиентск\w*|сервисн\w*)\s+ключ\w*|'
    r'\b[\w-]*token\b|\bapi[-_\s]?key\b|\bapikey\b|'
    r'\b(?:access|secret|private|client|app|auth|signing|webhook)[-_ ]?(?:key|secret)\b|'
    r'\bauthorization\b)',
    re.I,
)
_OTHER_FIELD_CLOSER_RE = re.compile(
    r'(?:парол\w*|password|passwd|pwd|логин\w*|login|username|e-?mail|почт\w*|телефон\w*|phone|'
    r'адрес\w*|url|ссылк\w*|сайт\w*|хост\w*|host|сервер\w*|порт\w*|port|баз[аы]|имя\b|фамили\w*)',
    re.I,
)
_COLON_OR_PIPE_VAL_RE = re.compile(
    r'([:|])[ \t]*(?:(?:Bearer|Token|OAuth|ApiKey)[ \t]+)?(?:["\'`«*]{0,2})'
    r'([A-Za-z0-9_+./~=!#$%-]{12,512})'
)


def _find_colon_table(text: str) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for m in _COLON_OR_PIPE_VAL_RE.finditer(text):
        sep = m.group(1)
        a, b = m.span(2)
        b = _clean_right_bound(text, a, b)
        if b <= a:
            continue
        val = text[a:b]
        # Не берем URL после http: / https:
        if sep == ':' and a < len(text) and text[a:a + 2] == '//':
            continue
        if sep == ':' and m.start() >= 4 and text[m.start() - 4:m.start()].lower() in ('http', 'ttps'):
            continue
        line_start = text.rfind('\n', 0, m.start()) + 1
        # Если в строке несколько '|', берем ячейку непосредственно слева от текущего '|'
        if sep == '|':
            prev_pipe = text.rfind('|', line_start, m.start())
            label_seg = text[(prev_pipe + 1) if prev_pipe >= 0 else line_start:m.start()]
        else:
            label_seg = text[max(line_start, m.start() - 100):m.start()]
            # Отрезаем до конца предыдущего предложения внутри строки
            cut = max(label_seg.rfind('. '), label_seg.rfind('; '), label_seg.rfind('! '), label_seg.rfind('? '))
            if cut >= 0:
                label_seg = label_seg[cut + 2:]

        if len(label_seg) > 100:
            label_seg = label_seg[-100:]
        matches = list(_LABEL_RU_EN_STRONG.finditer(label_seg))
        if not matches:
            continue
        last_kw = matches[-1]
        tail_after_kw = label_seg[last_kw.end():]
        # Не больше 6 слов-уточнений между ключевым словом и ':' / '|'
        if len(re.findall(r'\w+', tail_after_kw)) > 6:
            continue
        # Если в хвосте после ключевого слова стоит другой тип поля (пароль/логин/почта/URL), пропускаем
        if _OTHER_FIELD_CLOSER_RE.search(tail_after_kw):
            continue
        if _STOP_CTX_LEFT_RE.search(label_seg):
            continue
        if looks_log_stream(text, a, b):
            continue
        if sep == ':' and looks_technical(text, a, b):
            continue
        if not _left_not_attached_to_path_or_flag(text, a):
            continue
        allow_spec = (sep == ':' and not looks_technical(text, a, b))
        if not _is_valid_token_value(val, min_len=12, require_digit=True, allow_special=allow_spec):
            continue
        if len(val) < 16:
            has_u = any('A' <= c <= 'Z' for c in val)
            has_l = any('a' <= c <= 'z' for c in val)
            if not (has_u and has_l):
                continue
        out.append((a, b))
    return out


# ---------- Правило 4: K_UUID_CUE (UUID рядом с маркером токена/ключа) ----------
_UUID_RE = re.compile(
    r'(?<![0-9A-Za-z_-])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?![0-9A-Za-z_-])'
)
_UUID_STRONG_CUE = re.compile(
    r'(?:\bbearer\b|токен\w*|\b[\w-]*token\b|\bapi[-_\s]?key\b|\bapikey\b|api[-_\s]?ключ\w*|'
    r'ключ\w*\s+(?:доступа|api|апи|интеграц\w*|авториз\w*|аутентиф\w*|прилож\w*|бот\w*|сервис\w*|клиент\w*|подпис\w*|безопасн\w*)|'
    r'(?:секретн\w*|приватн\w*|личн\w*)\s+ключ\w*|'
    r'\b(?:secret|access|private|auth|client|app|signing|webhook)[-_ ]?(?:key|secret)\b|'
    r'\bauthorization\b|\bapi[-_\s]?credentials?\b)',
    re.I,
)
_UUID_SOFT_RU_KEY = re.compile(r'\bключ(?:а|ом|у|е)?\b', re.I)
_UUID_NEAR_STOP = re.compile(
    r'(?:\b(?:id|uuid|guid|trace|span|request|correlation|transaction|order|user|session|client|account|'
    r'tenant|project|org|object|event|message|job|task|run|doc|record)[_-]?(?:id|uuid|guid)?\b|'
    r'идентификатор\w*|номер\w*\s+(?:заказ|договор|заявк|транзакц|сесси))',
    re.I,
)


def _find_uuid_cue(text: str) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for m in _UUID_RE.finditer(text):
        a, b = m.span()
        if not _left_not_attached_to_path_or_flag(text, a):
            continue
        line_start = text.rfind('\n', 0, a) + 1
        left = text[max(line_start, a - 100):a]
        cut = max(left.rfind('. '), left.rfind('; '), left.rfind('! '), left.rfind('? '))
        if cut >= 0:
            left = left[cut + 2:]
        if _UUID_NEAR_STOP.search(left[-35:]) or _STOP_CTX_LEFT_RE.search(left):
            continue
        tech = looks_technical(text, a, b)
        log_stream = looks_log_stream(text, a, b)
        m_strong = list(_UUID_STRONG_CUE.finditer(left))
        if m_strong:
            tail = left[m_strong[-1].end():]
            n_words = len(re.findall(r'\w+', tail))
            if log_stream or (tech and '|' not in left):
                # В техтекстах/логах только вплотную (Bearer / token= / api_key:)
                if n_words == 0 and re.fullmatch(r'[\s:= "\'`«-]*', tail):
                    out.append((a, b))
            elif n_words <= 7:
                out.append((a, b))
            continue
        if not tech and not log_stream:
            m_ru = list(_UUID_SOFT_RU_KEY.finditer(left))
            if m_ru:
                tail = left[m_ru[-1].end():]
                if len(re.findall(r'\w+', tail)) <= 4:
                    out.append((a, b))
    return out


# ---------- Правило 5: K_PROSE_CUE (высокоэнтропийный токен или 40-hex в прозе рядом с маркером) ----------
_PROSE_CAND_RE = re.compile(r'(?<![A-Za-z0-9_/-])([A-Za-z0-9_-]{16,128})(?![A-Za-z0-9_/-])')
_HEX40_RE = re.compile(r'^[0-9a-f]{40}$', re.I)
_HEX32_RE = re.compile(r'^[0-9a-f]{32}$', re.I)
_PROSE_STRONG_CUE = re.compile(
    r'(?:\bbearer\b|\bapi[-_\s]?key\b|\bapikey\b|api[-_\s]?ключ\w*|токен\w*|'
    r'\b(?:access|refresh|auth|bot|api|oauth|session)[-_ ]?token\b|'
    r'\b(?:secret|access|private|client|app|auth|signing|webhook)[-_ ]?(?:key|secret)\b|'
    r'\bauthorization\b|\bapi[-_\s]?credentials?\b|'
    r'ключ\w*\s+(?:доступа|api|апи|интеграц\w*|авториз\w*|аутентиф\w*|прилож\w*|бот\w*|сервис\w*|клиент\w*|подпис\w*|безопасн\w*)|'
    r'(?:секретн\w*|приватн\w*|личн\w*)\s+ключ\w*)',
    re.I,
)
_PROSE_RU_KEY_CUE = re.compile(r'\bключ(?:а|ом|у|е)?\b', re.I)
_PROSE_RU_KEY_STOP = re.compile(
    r'(?:публичн|открыт|ssh|gpg|pgp|реестр|windows|лиценз|продукт|квартир|авто|машин|гаечн|разводн|'
    r'хэш|хеш|hash|sha\d*|md5|commit|коммит|отпечат|эцп|шифр\w*\s+файл)',
    re.I,
)


def _is_high_entropy_prose_token(val: str) -> tuple[bool, bool]:
    """Возвращает (is_ok, is_very_strong_shape)."""
    if not _is_valid_token_value(val, min_len=16, require_digit=True):
        return (False, False)
    if _UUID_RE.fullmatch(val):
        return (False, False)  # обрабатывается отдельным правилом K_UUID_CUE
    if _HEX40_RE.fullmatch(val):
        # 40-hex с буквами и цифрами (и не все одинаковые)
        n_d = sum(c.isdigit() for c in val)
        n_a = sum(c.isalpha() for c in val)
        return (n_d >= 4 and n_a >= 4, True)
    if _HEX32_RE.fullmatch(val):
        n_d = sum(c.isdigit() for c in val)
        n_a = sum(c.isalpha() for c in val)
        return (n_d >= 4 and n_a >= 4, False)
    n_u = sum('A' <= c <= 'Z' for c in val)
    n_l = sum('a' <= c <= 'z' for c in val)
    n_d = sum('0' <= c <= '9' for c in val)
    has_sep = ('_' in val or '-' in val)
    # Высокая энтропия: смешанный регистр + >=2 цифр, либо префикс+подчеркивание + >=3 цифр
    if n_u >= 2 and n_l >= 2 and n_d >= 2:
        return (True, len(val) >= 24)
    if has_sep and n_d >= 3 and (n_u + n_l) >= 8 and len(val) >= 20:
        return (True, len(val) >= 24)
    return (False, False)


def _find_prose_cue(text: str) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for m in _PROSE_CAND_RE.finditer(text):
        a, b = m.span(1)
        b = _clean_right_bound(text, a, b)
        if b <= a:
            continue
        val = text[a:b]
        ok, very_strong = _is_high_entropy_prose_token(val)
        if not ok:
            continue
        if not _left_not_attached_to_path_or_flag(text, a):
            continue
        if looks_log_stream(text, a, b):
            continue
        tech = looks_technical(text, a, b)
        line_start = text.rfind('\n', 0, a) + 1
        left = text[max(line_start, a - 100):a]
        cut = max(left.rfind('. '), left.rfind('; '), left.rfind('! '), left.rfind('? '))
        if cut >= 0:
            left = left[cut + 2:]
        if _STOP_CTX_LEFT_RE.search(left):
            continue
        m_strong = list(_PROSE_STRONG_CUE.finditer(left))
        if m_strong:
            tail = left[m_strong[-1].end():]
            nw = len(re.findall(r'\w+', tail))
            if tech and nw > 3:
                continue
            if nw <= 6 and not _OTHER_FIELD_CLOSER_RE.search(tail):
                out.append((a, b))
            continue
        if not tech and very_strong and not _PROSE_RU_KEY_STOP.search(left):
            m_ru = list(_PROSE_RU_KEY_CUE.finditer(left))
            if m_ru:
                tail = left[m_ru[-1].end():]
                if len(re.findall(r'\w+', tail)) <= 4 and not _OTHER_FIELD_CLOSER_RE.search(tail):
                    out.append((a, b))
    return out


ALL_RULES = ('K_PREFIX', 'K_ENV_KV', 'K_COLON_TABLE', 'K_UUID_CUE', 'K_PROSE_CUE')
DEFAULT_RULES = ALL_RULES


def _span_bounds(s) -> tuple[int, int]:
    if isinstance(s, (tuple, list)):
        return int(s[0]), int(s[1])
    return int(s.start), int(s.end)


def apply(text: str, spans: list, *, enabled: Iterable[str] | None = None) -> list:
    """Добавляет пропущенные токены на свободные места, не трогая существующие спаны."""
    active = tuple(DEFAULT_RULES if enabled is None else enabled)
    existing = list(spans)
    occupied: list[tuple[int, int]] = [_span_bounds(s) for s in existing]

    candidates: list[tuple[int, int, int]] = []  # (priority, start, end)
    if 'K_PREFIX' in active:
        for a, b in _find_known_prefix(text):
            candidates.append((1, a, b))
    if 'K_ENV_KV' in active:
        for a, b in _find_env_kv(text, allow_upper_key=True):
            candidates.append((2, a, b))
    if 'K_COLON_TABLE' in active:
        for a, b in _find_colon_table(text):
            candidates.append((3, a, b))
    if 'K_UUID_CUE' in active:
        for a, b in _find_uuid_cue(text):
            candidates.append((4, a, b))
    if 'K_PROSE_CUE' in active:
        for a, b in _find_prose_cue(text):
            candidates.append((5, a, b))

    if not candidates:
        return existing

    # Приоритет: номер правила, затем более длинный интервал
    candidates.sort(key=lambda x: (x[0], -(x[2] - x[1]), x[1]))
    added: list[tuple[int, int, str]] = []
    for _, a, b in candidates:
        if not (0 <= a < b <= len(text)):
            continue
        if any(max(a, os_) < min(b, oe_) for os_, oe_ in occupied):
            continue
        occupied.append((a, b))
        added.append((int(a), int(b), TARGET_TYPE))

    if not added:
        return existing
    return existing + added

# --- Подключение к общему контракту Span ---
RULE_ID: str = 'token'
GROUP: str = "g3"
STAGE: str = 'B14'
STAGE_STEP: int = 1
ORDER_IDX: int = 19
ENV_FLAG: str = 'PII_B19_TOKEN'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '69e83584cc7306c938e4a2ead377073d295c8a6a9abc215753fdfc0dfd48351c'
AFFECTED_TYPES: tuple[str, ...] = ('ТОКЕН',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b19:token'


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

"""Правило для поля ЛОГИН.

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети. Ниже встроен код правила и обертка apply_spans,
через которую правило вызывается из реестра группы.
"""
from __future__ import annotations

from collections import defaultdict as _defaultdict, deque as _deque
from dataclasses import dataclass as _dataclass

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
"""Правило последнего шага для типа ЛОГИН. Только стандартная библиотека (re).

Правило работает поверх выходов базового пайплайна (с предыдущими правилами постобработки или без них),
не дублируя уже найденные верные ответы и очищая ложные срабатывания предыдущих стадий.

Состав правила:
  1) Фильтр ложных срабатываний (F_clean) для существующих спанов ЛОГИН:
     - без латинских букв (чистая кириллица, только цифры, пунктуация);
     - длина меньше 3 символов;
     - общие английские и технические служебные слова (the, and, null, status, login, user и т. п.);
     - слова из одних прописных латинских букв (GET, POST, INFO, NULL и т. п.);
     - ячейка строки заголовка Markdown-таблицы (перед строкой-разделителем |---|) или
       отдельное слово с заглавной буквы без признаков идентификатора внутри pipe-таблицы.
  2) Расширенный разбор подписанных логинов с безопасной заменой типа (L_label):
     - пары ключ-значение с разделителями :, =, | и поддержкой Markdown (**Username**: `val`)
       и JSON ("username": "val");
     - русские фразы с падежными формами подписей (логином, учетную запись, именем пользователя,
       аккаунт, пользователь) с до 3 русских слов между строгой подписью и латинским логином;
     - английские подписи через пробел (username val, user val при наличии _, . или цифр);
     - безопасная замена чужих NER-спанов (ОРГАНИЗАЦИЯ, ФАМИЛИЯ, ИМЯ, ДОЛЖНОСТЬ, БАНК, ГОРОД,
       УЛИЦА, МЕСТОПОЛОЖЕНИЕ), если все пересекающиеся спаны лежат внутри найденного логина.
  3) Столбцы Markdown-таблиц с явным заголовком логина (T_table):
     - блок строк с | и строкой-разделителем |---|;
     - строгий заголовок (Username, Login, User ID, Handle, Nickname, Логин, Учетная запись, Аккаунт)
       либо контекстный (User, Account, Profile, Author, Пользователь, Профиль — тогда требуется
       признак идентификатора _, . или цифра).
  4) Восстановление расщепленных NER-идентификаторов (SH_split):
     - строчный латинский идентификатор с точкой, подчеркиванием или суффиксом цифр
       (например, ivan.petrov, alex_99, petrov88), внутри которого NER разметил только часть
       как ИМЯ/ФАМИЛИЯ/ГОРОД/УЛИЦА/МЕСТОПОЛОЖЕНИЕ.
  5) Повтор локальной части корпоративного email в том же документе (EM_local):
     - если в документе есть email со структурированной локальной частью (длина >= 5, содержит
       _, . или цифру, не служебный ящик RFC 2142 вроде noreply/support/info), то отдельно
       стоящее вхождение этой же строки вне email/URL размечается как ЛОГИН.
"""

import re
from typing import Iterable

TARGET = 'ЛОГИН'

# Общие английские и технические слова, которые сами по себе не являются логином.
EN_STOP = frozenset({
    'the', 'and', 'for', 'with', 'from', 'that', 'this', 'have', 'has', 'had', 'was', 'were', 'are', 'not',
    'but', 'you', 'your', 'our', 'their', 'his', 'her', 'its', 'can', 'will', 'would', 'should', 'could',
    'may', 'might', 'must', 'about', 'into', 'over', 'after', 'before', 'between', 'under', 'again', 'then',
    'once', 'here', 'there', 'when', 'where', 'why', 'how', 'all', 'any', 'both', 'each', 'few', 'more',
    'most', 'other', 'some', 'such', 'only', 'own', 'same', 'than', 'too', 'very', 'just', 'now', 'also',
    'true', 'false', 'null', 'none', 'undefined', 'error', 'warning', 'info', 'debug', 'trace', 'fatal',
    'success', 'failed', 'failure', 'denied', 'granted', 'allowed', 'blocked', 'invalid', 'valid', 'unknown',
    'anonymous', 'guest', 'system', 'default', 'public', 'private', 'internal', 'external', 'local', 'remote',
    'service', 'server', 'client', 'host', 'port', 'path', 'file', 'dir', 'data', 'type', 'name', 'value',
    'status', 'code', 'state', 'mode', 'level', 'time', 'date', 'start', 'end', 'count', 'total', 'size',
    'login', 'logout', 'signin', 'signup', 'signout', 'auth', 'token', 'password', 'passwd', 'secret', 'key',
    'user', 'users', 'username', 'account', 'accounts', 'profile', 'session', 'cookie', 'email', 'mail',
    'phone', 'address', 'test', 'demo', 'example', 'sample', 'temp', 'tmp', 'new', 'old',
    'get', 'set', 'post', 'put', 'delete', 'patch', 'head', 'options', 'http', 'https', 'ftp', 'ssh', 'tcp', 'udp',
    'select', 'insert', 'update', 'create', 'drop', 'alter', 'table', 'index', 'view', 'where',
    'id', 'uid', 'gid', 'pid', 'ip', 'url', 'uri', 'api', 'sql', 'xml', 'json', 'yaml', 'html', 'css', 'utf',
    'yes', 'no', 'ok', 'off', 'on', 'in', 'to', 'of', 'at', 'by', 'as', 'is', 'be', 'it', 'an', 'or', 'if', 'do',
    'up', 'out', 'via', 'per', 'use', 'used', 'using', 'non', 'nil', 'nan', 'n/a', 'tbd', 'xxx',
    'been', 'being', 'does', 'did', 'done', 'made', 'make', 'found', 'sent', 'given', 'taken',
    'access', 'request', 'response', 'attempt', 'attempts', 'record', 'entry', 'field', 'form', 'page',
    'link', 'button', 'click', 'enter', 'input', 'output', 'reset', 'change', 'verify', 'check',
    'active', 'inactive', 'enabled', 'disabled', 'locked', 'unlocked', 'expired', 'pending', 'verified',
    'created', 'updated', 'deleted', 'removed', 'added', 'changed', 'logged', 'signed', 'registered',
    'details', 'information', 'settings', 'options', 'config', 'configuration', 'credentials', 'credential',
    'portal', 'panel', 'dashboard', 'console', 'platform', 'application', 'app', 'web', 'site', 'website',
    'company', 'organization', 'department', 'team', 'group', 'role', 'title', 'position', 'manager',
    'number', 'string', 'text', 'list', 'object', 'array', 'boolean', 'integer', 'float', 'bytes',
    'required', 'optional', 'missing', 'empty', 'blank', 'incorrect', 'wrong', 'bad', 'good',
    'full', 'first', 'last', 'middle', 'birth', 'city', 'country', 'street', 'zip', 'postal', 'card',
    'bank', 'salary', 'income', 'amount', 'currency', 'created_at', 'updated_at', 'last_login',
    'contact', 'contacts', 'notes', 'comment', 'comments', 'description', 'summary', 'message', 'subject',
    'action', 'event', 'source', 'target', 'result', 'reason', 'agent', 'browser', 'device', 'os',
    'location', 'region', 'office', 'branch', 'division', 'unit', 'project', 'task', 'ticket', 'issue',
    'please', 'thank', 'thanks', 'hello', 'dear', 'regards', 'sincerely', 'best', 'note', 'see', 'below',
    'above', 'next', 'previous', 'current', 'former', 'general', 'standard', 'basic', 'premium', 'enterprise',
    'personal', 'business', 'corporate', 'work', 'home', 'mobile', 'direct', 'main', 'primary', 'secondary',
})

# Служебные почтовые ящики (RFC 2142 и типовые системные адреса), не считающиеся личным логином.
ROLE_MAILBOXES = frozenset({
    'noreply', 'no-reply', 'no_reply', 'donotreply', 'do-not-reply', 'do_not_reply',
    'support', 'helpdesk', 'servicedesk', 'info', 'sales', 'billing', 'contact', 'office',
    'help', 'admin', 'administrator', 'root', 'webmaster', 'postmaster', 'hostmaster',
    'mailer-daemon', 'newsletter', 'notifications', 'alerts', 'security', 'privacy',
    'hr', 'jobs', 'careers', 'press', 'media', 'marketing', 'legal', 'abuse', 'feedback',
    'hello', 'team', 'service', 'orders', 'shop', 'store', 'accounts', 'finance',
    'devops', 'sysadmin', 'techsupport', 'tech_support', 'customer_service', 'customer.service',
})

EXT_RE = re.compile(
    r'\.(?:py|js|ts|jsx|tsx|java|cpp|c|h|go|rs|rb|php|sh|bash|zsh|bat|cmd|ps1|exe|dll|so|bin|jar|war|apk|'
    r'dmg|iso|zip|tar|gz|bz2|xz|7z|rar|pdf|doc|docx|xls|xlsx|ppt|pptx|csv|tsv|json|yaml|yml|xml|html|htm|'
    r'css|scss|md|txt|log|conf|cfg|ini|env|sql|db|sqlite|png|jpg|jpeg|gif|svg|webp|ico|mp3|mp4|wav|avi|mkv|'
    r'mov|bak|tmp|lock|pid|sock|pem|crt|key|pub|cer)$',
    re.IGNORECASE,
)
DOMAIN_TLD_RE = re.compile(
    r'\.(?:com|ru|org|net|io|gov|edu|info|biz|co|uk|de|fr|cn|jp|su|local|internal|corp|lan|dev|app|ai|'
    r'cloud|tech|site|online|store|shop|pro|me|tv|cc|xyz|ua|by|kz)$',
    re.IGNORECASE,
)
MD_SEP_LINE_RE = re.compile(r'^\s*\|?(?:\s*:?-{2,}:?\s*\|)+\s*:?-{2,}:?\s*\|?\s*$')
HAS_LAT = re.compile(r'[A-Za-z]')
HAS_CYR = re.compile(r'[А-Яа-яЁё]')
HANDLE_MARK = re.compile(r'[._0-9]')
RETYPE_ALLOWED = frozenset({
    'ОРГАНИЗАЦИЯ', 'ФАМИЛИЯ', 'ИМЯ', 'ДОЛЖНОСТЬ', 'БАНК', 'ГОРОД', 'УЛИЦА', 'МЕСТОПОЛОЖЕНИЕ',
})
SPLIT_RETYPE_ALLOWED = frozenset({'ИМЯ', 'ФАМИЛИЯ', 'ГОРОД', 'УЛИЦА', 'МЕСТОПОЛОЖЕНИЕ'})

# --- Подписи для разбора логина ---
_RU_STRICT = (
    r'логин(?:а|у|ом|е|ы|ов)?|'
    r'имя\s+пользовател[яей]|имени\s+пользовател[яей]|именем\s+пользовател[яей]|'
    r'имя\s+входа|'
    r'уч[её]тн(?:ая|ой|ую)\s+запис(?:ь|и|ью)|'
    r'уч[её]тк[аиеуо][йм]?|'
    r'никнейм(?:а|у|ом|е)?|ник(?:а|у|ом|е)?|'
    r'идентификатор(?:а|у|ом|е)?\s+пользовател[яей]'
)
_RU_CONTEXT = r'аккаунт(?:а|у|ом|е)?|пользовател(?:ь|я|ю|ем|е)|профил(?:ь|я|ю|ем|е)'
_EN_STRICT = (
    r'username|user[\s_-]name|user[\s_-]?id|userid|user[\s_-]?login|'
    r'login[\s_-]?(?:id|name)|samaccountname|uname|screen[\s_-]?name|nickname'
)
_EN_CONTEXT = r'login|user|usr|account|acct|uid|handle|nick|logon'

_VAL_PAT = r'(?P<val>[A-Za-z][A-Za-z0-9._\-]{1,38}[A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._\-]*[A-Za-z][A-Za-z0-9._\-]*)'
_VAL_END = r'(?![A-Za-z0-9_@/\-]|(?:\.[A-Za-z0-9_]))'

_KV_RX = re.compile(
    r'(?<![\w])(?P<lbl>' + _RU_STRICT + '|' + _RU_CONTEXT + '|' + _EN_STRICT + '|' + _EN_CONTEXT + r')(?![\w])'
    r'(?P<gap>[\*_`"\'»]{0,3}[ \t]*(?:\([^()\n]{0,24}\))?[ \t]*[\*_`"\']{0,3}[ \t]*[:=|][ \t]*[\*_`"\'«]{0,3}[ \t]*[\*_`"\'«]{0,2}[ \t]*)'
    + _VAL_PAT + _VAL_END,
    re.IGNORECASE,
)
_RU_PHRASE_RX = re.compile(
    r'(?<![\w])(?P<lbl>' + _RU_STRICT + '|' + _RU_CONTEXT + r')(?![\w])'
    r'(?P<gap>[\*_`"\'»]{0,3}(?:[ \t]+(?:[а-яёА-ЯЁ]{1,16}|[-–—:()])){0,4}[ \t]*[-–—:]?[ \t]*[\*_`"\'«]{0,3}[ \t]*)'
    + _VAL_PAT + _VAL_END,
    re.IGNORECASE,
)
_EN_SPACE_RX = re.compile(
    r'(?<![\w])(?P<lbl>' + _EN_STRICT + '|' + _EN_CONTEXT + r')(?![\w])'
    r'(?P<gap>[\*_`"\']{0,3}[ \t]+(?:(?:is|was|as|=|:|-|–|—)[ \t]+)?[\*_`"\'`]{0,3})'
    + _VAL_PAT + _VAL_END,
    re.IGNORECASE,
)
_EN_STRICT_RE = re.compile(r'^(?:' + _EN_STRICT + r')$', re.IGNORECASE)
_RU_STRICT_RE = re.compile(r'^(?:' + _RU_STRICT + r')$', re.IGNORECASE)

# --- Заголовки столбцов Markdown-таблиц ---
_HDR_STRICT = re.compile(
    r'(?i)(?<![\w])(?:username|user[\s_-]name|login(?:[\s_-]?(?:id|name))?|user[\s_-]?id|userid|uname|'
    r'handle|nick(?:name)?|screen[\s_-]?name|логин|имя\s+пользовател\w*|уч[её]тн\w*\s+запис\w*|'
    r'уч[её]тк\w*|никнейм|ник|аккаунт)(?![\w])'
)
_HDR_CTX = re.compile(
    r'(?i)(?<![\w])(?:user|usr|account|acct|profile|member|author|owner|actor|operator|'
    r'пользователь|профиль)(?![\w])'
)
_HDR_NEG = re.compile(
    r'(?i)(?<![\w])(?:email|e-mail|mail|почт\w*|password|passwd|парол\w*|phone|тел\w*|'
    r'full[\s_-]?name|first[\s_-]?name|last[\s_-]?name|фио|фамил\w*|role|роль|status|статус|'
    r'date|дата|time|время|ip|url|agent|group|групп\w*|dept|отдел|type|тип|count|total|sum|id\s+card)(?![\w])'
)
_SINGLE_LOGIN_CELL = re.compile(r'^[ \t*`"\'«]*(' + _VAL_PAT + r')[ \t*`"\'»]*$')

# --- Расщепленные идентификаторы и локальная часть email ---
_HANDLE_DOT_US = re.compile(
    r'(?<![A-Za-z0-9._%+\-/\\@])([a-z][a-z0-9]{1,20}[._][a-z0-9][a-z0-9._]{1,20})(?![A-Za-z0-9_@/\-])'
)
_HANDLE_ALPHA_DIG = re.compile(
    r'(?<![A-Za-z0-9._%+\-/\\@])([a-z]{3,18}\d{1,6})(?![A-Za-z0-9_@/\-])'
)
_EMAIL_RE = re.compile(r'([A-Za-z0-9._%+\-]{4,40})@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}')


def _unpack(span) -> tuple[int, int, str]:
    if isinstance(span, (tuple, list)):
        return int(span[0]), int(span[1]), str(span[2])
    return int(span.start), int(span.end), str(span.type)


def _make_span(sample, s: int, e: int, typ: str, src: str):
    if sample is None or isinstance(sample, tuple):
        if sample is not None and len(sample) >= 5:
            return (s, e, typ, 0.88, src)
        return (s, e, typ)
    if isinstance(sample, list):
        if len(sample) >= 5:
            return [s, e, typ, 0.88, src]
        return [s, e, typ]
    cls = type(sample)
    try:
        return cls(s, e, typ)
    except TypeError:
        return (s, e, typ)


def _is_md_table_header(text: str, s: int, e: int) -> bool:
    ls = text.rfind('\n', 0, s) + 1
    le = text.find('\n', e)
    if le < 0:
        le = len(text)
    if '|' not in text[ls:le]:
        return False
    next_start = le + 1
    if next_start >= len(text):
        return False
    next_end = text.find('\n', next_start)
    if next_end < 0:
        next_end = len(text)
    return bool(MD_SEP_LINE_RE.match(text[next_start:next_end]))


def _login_val_ok(v: str) -> bool:
    if not (3 <= len(v) <= 40):
        return False
    if not HAS_LAT.search(v) or HAS_CYR.search(v):
        return False
    if v.isdigit():
        return False
    if v.lower() in EN_STOP:
        return False
    if v.isalpha() and (v.isupper() or (v[0].isupper() and v[1:].islower())):
        return False
    if EXT_RE.search(v) or DOMAIN_TLD_RE.search(v):
        return False
    if v.startswith(('.', '-', '_')) or v.endswith(('.', '-')):
        return False
    if '..' in v or '--' in v:
        return False
    return True


def _try_add_or_retype(
    items: list,
    added: list,
    v0: int,
    v1: int,
    text: str,
    *,
    allow_retype: bool,
    src: str,
) -> None:
    if _is_md_table_header(text, v0, v1):
        return
    if v1 < len(text) and text[v1] == '@':
        return
    if v0 > 0 and text[v0 - 1] in ('/', '@', '\\'):
        return
    if any(min(v1, a[1]) > max(v0, a[0]) for a in added):
        return
    hits = [i for i, it in enumerate(items) if min(v1, it[1]) > max(v0, it[0])]
    if not hits:
        added.append([v0, v1, TARGET, None, src])
    elif allow_retype:
        if all(
            items[i][2] in RETYPE_ALLOWED and items[i][0] >= v0 - 1 and items[i][1] <= v1 + 1
            for i in hits
        ):
            for i in reversed(hits):
                items.pop(i)
            added.append([v0, v1, TARGET, None, src + '_retype'])


def apply(
    text: str,
    spans: Iterable,
    *,
    use_fp_filter: bool = True,
    use_label: bool = True,
    use_table: bool = True,
    use_split_handle: bool = True,
    use_email_local: bool = True,
    allow_retype: bool = True,
) -> list:
    """Применяет правило последнего шага для типа ЛОГИН к списку спанов."""
    orig_list = list(spans)
    sample = orig_list[0] if orig_list else None
    # Внутреннее представление элемента: [start, end, type, orig_obj_or_None, src_tag]
    items = [[*_unpack(sp), sp, 'orig'] for sp in orig_list]

    # 1. Фильтр ложных срабатываний на существующих спанах ЛОГИН.
    if use_fp_filter:
        filtered = []
        for it in items:
            s, e, t = it[0], it[1], it[2]
            if t == TARGET:
                v = text[s:e]
                if not HAS_LAT.search(v):
                    continue
                if len(v) < 3:
                    continue
                if v.lower() in EN_STOP:
                    continue
                if v.isalpha() and v.isupper():
                    continue
                if _is_md_table_header(text, s, e):
                    continue
                if v.isalpha() and v[0].isupper() and v[1:].islower():
                    ls = text.rfind('\n', 0, s) + 1
                    le = text.find('\n', e)
                    if le < 0:
                        le = len(text)
                    if '|' in text[ls:le]:
                        continue
            filtered.append(it)
        items = filtered

    # 2. Подписанные логины (KV/Markdown/JSON, русские фразы, английские подписи).
    if use_label:
        added: list = []
        for m in _KV_RX.finditer(text):
            gap = m.group('gap')
            if '\n' in gap:
                continue
            v = m.group('val')
            if not _login_val_ok(v):
                continue
            lbl = re.sub(r'\s+', ' ', m.group('lbl').strip())
            if '|' in gap and not _EN_STRICT_RE.match(lbl) and not _RU_STRICT_RE.match(lbl) and not HANDLE_MARK.search(v):
                continue
            _try_add_or_retype(items, added, m.start('val'), m.end('val'), text, allow_retype=allow_retype, src='tc:kv')

        for m in _RU_PHRASE_RX.finditer(text):
            gap = m.group('gap')
            if '\n' in gap:
                continue
            v = m.group('val')
            if not _login_val_ok(v):
                continue
            lbl = re.sub(r'\s+', ' ', m.group('lbl').strip())
            is_strict = bool(_RU_STRICT_RE.match(lbl))
            n_words = len(re.findall(r'[а-яёА-ЯЁ]+', gap))
            if not is_strict and n_words > 1:
                continue
            if not is_strict and not (v.islower() or HANDLE_MARK.search(v)):
                continue
            _try_add_or_retype(items, added, m.start('val'), m.end('val'), text, allow_retype=allow_retype, src='tc:ru_phrase')

        for m in _EN_SPACE_RX.finditer(text):
            gap = m.group('gap')
            if '\n' in gap:
                continue
            v = m.group('val')
            if not _login_val_ok(v):
                continue
            lbl = re.sub(r'\s+', ' ', m.group('lbl').strip())
            is_strict = bool(_EN_STRICT_RE.match(lbl))
            if not is_strict and not HANDLE_MARK.search(v):
                continue
            _try_add_or_retype(items, added, m.start('val'), m.end('val'), text, allow_retype=allow_retype, src='tc:en_space')

        if added:
            items.extend(added)

    # 3. Столбцы Markdown-таблиц с явным заголовком логина.
    if use_table and '|' in text:
        added = []
        lines = text.splitlines(keepends=True)
        offsets = []
        pos = 0
        for ln in lines:
            offsets.append(pos)
            pos += len(ln)
        i, n = 0, len(lines)
        while i < n:
            if '|' not in lines[i]:
                i += 1
                continue
            blk_start = i
            while i < n and '|' in lines[i]:
                i += 1
            blk_end = i
            if blk_end - blk_start < 2:
                continue
            if not MD_SEP_LINE_RE.match(lines[blk_start + 1]):
                continue
            hdr_cells = lines[blk_start].rstrip('\r\n').split('|')
            strict_cols = set()
            ctx_cols = set()
            for ci, hc in enumerate(hdr_cells):
                hcs = hc.strip(' *_`"\'')
                if not hcs or len(hcs) > 40 or _HDR_NEG.search(hcs):
                    continue
                if _HDR_STRICT.search(hcs):
                    strict_cols.add(ci)
                elif _HDR_CTX.search(hcs):
                    ctx_cols.add(ci)
            if not strict_cols and not ctx_cols:
                continue
            for ri in range(blk_start + 2, blk_end):
                ln_raw = lines[ri].rstrip('\r\n')
                if MD_SEP_LINE_RE.match(ln_raw):
                    continue
                cell_starts = [0]
                for idx_ch, ch in enumerate(ln_raw):
                    if ch == '|':
                        cell_starts.append(idx_ch + 1)
                cell_ends = [s - 1 for s in cell_starts[1:]] + [len(ln_raw)]
                for ci in strict_cols | ctx_cols:
                    if ci >= len(cell_starts):
                        continue
                    cs, ce = cell_starts[ci], cell_ends[ci]
                    m = _SINGLE_LOGIN_CELL.match(ln_raw[cs:ce])
                    if not m:
                        continue
                    v = m.group('val')
                    if not _login_val_ok(v):
                        continue
                    if ci in ctx_cols and not HANDLE_MARK.search(v):
                        continue
                    v0 = offsets[ri] + cs + m.start('val')
                    v1 = offsets[ri] + cs + m.end('val')
                    _try_add_or_retype(items, added, v0, v1, text, allow_retype=allow_retype, src='tc:table_col')
        if added:
            items.extend(added)

    # 4. Восстановление расщепленных NER-идентификаторов (ivan.petrov, alex_99, petrov88).
    if use_split_handle and allow_retype:
        added = []
        for rx in (_HANDLE_DOT_US, _HANDLE_ALPHA_DIG):
            for m in rx.finditer(text):
                v0, v1 = m.start(1), m.end(1)
                v = m.group(1)
                if not _login_val_ok(v):
                    continue
                if v1 < len(text) and text[v1] == '@':
                    continue
                if v0 > 0 and text[v0 - 1] in ('/', '@', '\\'):
                    continue
                if any(min(v1, a[1]) > max(v0, a[0]) for a in added):
                    continue
                hits = [i for i, it in enumerate(items) if min(v1, it[1]) > max(v0, it[0])]
                if not hits:
                    continue
                if all(
                    items[i][2] in SPLIT_RETYPE_ALLOWED
                    and items[i][0] >= v0
                    and items[i][1] <= v1
                    and (items[i][1] - items[i][0]) < (v1 - v0)
                    for i in hits
                ):
                    for i in reversed(hits):
                        items.pop(i)
                    added.append([v0, v1, TARGET, None, 'tc:split_handle'])
        if added:
            items.extend(added)

    # 5. Повтор локальной части структурированного email в том же документе.
    if use_email_local and '@' in text:
        locals_found = []
        seen = set()
        for m in _EMAIL_RE.finditer(text):
            loc = m.group(1)
            low = loc.lower()
            if (
                low not in seen
                and low not in ROLE_MAILBOXES
                and len(loc) >= 5
                and HANDLE_MARK.search(loc)
                and _login_val_ok(loc)
            ):
                seen.add(low)
                locals_found.append(low)
        if locals_found:
            added = []
            pat = re.compile(
                r'(?<![A-Za-z0-9._%+\-/\\@])('
                + '|'.join(re.escape(k) for k in sorted(locals_found, key=len, reverse=True))
                + r')(?![A-Za-z0-9_@/\-])',
                re.IGNORECASE,
            )
            for m in pat.finditer(text):
                v0, v1 = m.start(1), m.end(1)
                if v1 < len(text) and text[v1] == '@':
                    continue
                if v0 > 0 and text[v0 - 1] in ('/', '@', '\\'):
                    continue
                _try_add_or_retype(items, added, v0, v1, text, allow_retype=allow_retype, src='tc:email_local')
            if added:
                items.extend(added)

    items.sort(key=lambda x: (x[0], x[1]))
    result = []
    for s, e, t, orig_obj, src in items:
        if orig_obj is not None:
            result.append(orig_obj)
        else:
            result.append(_make_span(sample, s, e, t, src))
    return result

# --- Параметры правила для реестра группы g4 ---
RULE_ID: str = 'login'
GROUP: str = "g4"
STAGE: str = 'B17'
STAGE_STEP: int = 3
ORDER_IDX: int = 33
ENV_FLAG: str = 'PII_B19_LOGIN'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = 'e03dadca38a966dcbd02183e6f381595296fd22a9a1d70faef9c2cca8790ca13'
AFFECTED_TYPES: tuple[str, ...] = ('ЛОГИН', 'БАНК', 'ГОРОД', 'ДОЛЖНОСТЬ', 'ИМЯ', 'МЕСТОПОЛОЖЕНИЕ', 'ОРГАНИЗАЦИЯ', 'УЛИЦА', 'ФАМИЛИЯ')
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b19:login'


def apply_spans(text: str, spans: list[Span]) -> list[Span]:
    """Применяет правило к списку Span с сохранением confidence/source нетронутых спанов."""
    text_len = len(text)
    in_spans = list(spans)
    span_cls = (
        type(in_spans[0])
        if in_spans and hasattr(in_spans[0], "start") and hasattr(in_spans[0], "confidence")
        else Span
    )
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
            result.append(span_cls(a, b, typ, DEFAULT_CONFIDENCE, DEFAULT_SOURCE))
    return result

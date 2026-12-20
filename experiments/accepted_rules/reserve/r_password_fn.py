"""Правило ПАРОЛЬ-FN группы reserve: добирает пропущенные пароли.

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети.
Внутрь встроено базовое правило ПАРОЛЬ, на его шаблонах построено это правило.
"""
from __future__ import annotations

from collections import defaultdict as _defaultdict, deque as _deque
from dataclasses import dataclass as _dataclass
from types import SimpleNamespace as _SimpleNamespace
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

# --- Встроенное базовое правило ПАРОЛЬ (на нем строится добор ниже) ---
"""Добор пропусков (FN) для типа ПАРОЛЬ.

Правило последнего шага `apply(text, spans) -> spans`:
- не удаляет и не изменяет существующие ответы (не трогает другие типы);
- добавляет пропущенные значения ПАРОЛЬ на свободные (непересекающиеся) интервалы;
- не использует модели и сеть, только общие объяснимые шаблоны и проверку формы значения.
"""

import re

TARGET = 'ПАРОЛЬ'

# Юникод-символы для сопоставления во входных текстах (без буквального вхождения в исходник)
_YO_LO = '\u0451'
_YO_HI = '\u0401'
_EM_DASH = '\u2014'
_EN_DASH = '\u2013'
_DASHES = _EM_DASH + _EN_DASH
_CYR_YO = _YO_LO + _YO_HI
_WORD_CHARS = r'a-zA-Z0-9_а-яА-Я' + _CYR_YO

# Расширенные ключевые слова пароля (русские падежи, составные и короткие ключи)
_RU_PWD = r'парол(?:ь|я|ем|' + _YO_LO + r'м|ю|е|и|ей)'
_EN_PWD_LONG = r'(?:[a-zA-Z0-9_-]*[_-])?(?:password|passwd|pwd|passphrase|passcode|pswd|psw)'
_EN_PWD_COMPOUND_PASS = r'[a-zA-Z0-9_-]+[_-]pass'
_EN_PWD_SHORT = r'pass'

# Правило 1: прямой ключ + явный разделитель (включая Markdown **key**: / **key:**, backtick, pipe)
_R1_DIRECT = re.compile(
    rf'(?<![{_WORD_CHARS}])(?:'
    rf'{_RU_PWD}|{_EN_PWD_LONG}|{_EN_PWD_COMPOUND_PASS}|{_EN_PWD_SHORT}'
    rf')(?![{_WORD_CHARS}])'
    r'(?:[*`"\']{0,3})'
    r'(?:'
    rf'[ \t\u00a0]{{0,4}}(?::[-=]?|=|[{_DASHES}]|\|)[ \t\u00a0]{{0,4}}[*`]{{0,2}}[ \t\u00a0]{{0,3}}'
    r'|[ \t\u00a0]{0,2}:[*`]{1,2}[ \t\u00a0]{1,4}'
    r'|[ \t\u00a0]{1,3}-[ \t\u00a0]{1,3}'
    r')'
    r'(["\'«`]?)',
    re.IGNORECASE,
)

# Правило 2: русский падеж или англ. ключ + пробел / запятая / глагол-связка (без двоеточия)
_R2_DIRECT_SPACE = re.compile(
    rf'(?<![{_WORD_CHARS}])(?:'
    rf'(?P<ru>{_RU_PWD})'
    r'(?:[ \t\u00a0]+(?:это|будет|стал|равен|является))?'
    r'|(?P<en>(?:password|passwd|passphrase|passcode))'
    r'(?:[ \t\u00a0]*,[ \t\u00a0]*|[ \t\u00a0]+(?:is|was|to|as|are|be))'
    rf')(?![{_WORD_CHARS}])'
    r'[*`]{0,2}[ \t\u00a0]{1,4}(["\'«`]?)',
    re.IGNORECASE,
)

# Правило 3: ключ + короткое уточнение на той же строке + явный разделитель (: / = / тире / |)
_R3_PHRASE_SEP = re.compile(
    rf'(?<![{_WORD_CHARS}])(?:'
    rf'{_RU_PWD}|{_EN_PWD_LONG}'
    rf')(?![{_WORD_CHARS}])'
    r'(?P<mid>[^\n:=|!?.]{1,52})'
    rf'(?:[ \t\u00a0]{{0,3}}(?::[-=]?|=|[{_DASHES}]|\|)[ \t\u00a0]{{0,4}}[*`]{{0,2}}[ \t\u00a0]{{0,3}})'
    r'(["\'«`]?)',
    re.IGNORECASE,
)

# Правило 4: сильное значение пароля в окне после ключевого слова (проза/диалог)
_R4_KW = re.compile(
    rf'(?<![{_WORD_CHARS}])(?:'
    rf'{_RU_PWD}|{_EN_PWD_LONG}|код[ \t]+доступа|кодов\w+[ \t]+слов\w*'
    rf')(?![{_WORD_CHARS}])',
    re.IGNORECASE,
)

# Правило 5: перенос на следующую строку после «ключ ...:» или заголовок таблицы «| ... Пароль ... |»
_R5_NEXTLINE_SEP = re.compile(
    rf'(?<![{_WORD_CHARS}])(?:'
    rf'{_RU_PWD}|{_EN_PWD_LONG}'
    rf')(?![{_WORD_CHARS}])'
    r'[^\n]{0,35}[:=][*` \t\u00a0]*\r?\n[ \t\u00a0]*(?:[-*•][ \t]+)?(["\'«`]?)',
    re.IGNORECASE,
)
_PIPE_HEADER_PWD = re.compile(
    rf'(?<![{_WORD_CHARS}])(?:{_RU_PWD}|password|passwd|pwd|passphrase)(?![{_WORD_CHARS}])',
    re.IGNORECASE,
)
_PIPE_SEP_LINE = re.compile(r'^\s*\|?(?:\s*:?-{2,}:?\s*\|)+\s*:?-{2,}:?\s*\|?\s*$')
_SENT_BREAK_RE = re.compile(rf'[.!?][ \t]+[А-Я{_YO_HI}A-Z]')

_TOKEN_RE = re.compile(r'[^\s"\'«»`<>|;]+')
_QUOTED_CLOSERS = {'"': '"', "'": "'", '«': '»', '`': '`'}

# Заглушки, служебные слова, типы данных и мета-слова (общий доменный стоп-лист)
_STOPWORDS = frozenset({
    'null', 'none', 'nil', 'empty', 'true', 'false', 'yes', 'no', 'nan', 'undef', 'undefined',
    'redacted', 'changeme', 'placeholder', 'hidden', 'masked', 'obfuscated', 'omitted', 'removed',
    'secret', 'password', 'passwd', 'pwd', 'pass', 'passphrase', 'passcode', 'credential', 'credentials',
    'login', 'username', 'user', 'admin', 'root', 'guest', 'anonymous', 'test', 'demo', 'example', 'sample',
    'default', 'temp', 'temporary', 'new', 'old', 'current', 'strong', 'weak', 'valid', 'invalid',
    'incorrect', 'wrong', 'expired', 'failed', 'error', 'denied', 'rejected', 'mismatch', 'missing',
    'required', 'optional', 'nullable', 'unset', 'blank', 'unknown', 'string', 'str', 'int', 'integer',
    'float', 'bool', 'boolean', 'text', 'varchar', 'char', 'bytes', 'object', 'array', 'dict', 'list',
    'hash', 'hashed', 'salt', 'salted', 'digest', 'encrypted', 'encoded', 'plaintext', 'ciphertext',
    'reset', 'change', 'changed', 'update', 'updated', 'policy', 'strength', 'length', 'min', 'max',
    'field', 'input', 'value', 'param', 'parameter', 'arg', 'argument', 'option', 'flag', 'config',
    'env', 'var', 'variable', 'file', 'path', 'url', 'uri', 'host', 'port', 'database', 'server',
    'service', 'account', 'profile', 'session', 'cookie', 'token', 'apikey', 'key', 'auth', 'oauth',
    'bearer', 'basic', 'http', 'https', 'ssh', 'ftp', 'smtp', 'ldap', 'sql', 'json', 'yaml', 'xml',
    'html', 'utf-8', 'utf8', 'ascii', 'sha256', 'sha512', 'sha1', 'md5', 'bcrypt', 'argon2', 'pbkdf2',
    'scrypt', 'hmac', 'aes', 'rsa', 'tls', 'ssl', 'jwt', 'n/a', 'na', 'tbd', 'todo', 'fixme',
    'пароль', 'пароля', 'паролем', 'паролю', 'пароли', 'скрыт', 'скрыто', 'удален', 'удал' + _YO_LO + 'н',
    'отсутствует', 'пусто', 'нет', 'логин', 'имя', 'почта', 'токен', 'ключ', 'секрет', 'доступ',
    'доступа', 'входа', 'изменен', 'измен' + _YO_LO + 'н', 'сброшен', 'обновлен', 'обновл' + _YO_LO + 'н',
    'обязательно', 'неверный', 'ошибка', 'пример', 'тест', 'новый', 'старый', 'временный', 'текущий',
})

_MASK_RE = re.compile(r'^(?:[*•хxX._#=\-~?]+|\$\{[^}]*\}|\$\{\{[^}]*\}\}|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%|<[^>]+>|\[[^\]]+\]|#\d*)$')
_TEMPLATE_INNER_RE = re.compile(r'\$\{|\{\{|\}\}')
_URL_RE = re.compile(r'^(?:https?|ftp|ftps|ssh|sftp|postgres(?:ql)?|mysql|redis|mongodb|amqp|ldap|ldaps|ws|wss)://|^www\.', re.I)
_EMAIL_RE = re.compile(r'^[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,8}$')
_USER_HOST_RE = re.compile(r'^[a-z0-9._+\-]{2,}@[a-z0-9.\-]{2,}$')
_UUID_RE = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
_HEX_HASH_RE = re.compile(r'^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{56}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128})$')
_DATE_RE = re.compile(r'^(?:\d{4}[-./]\d{2}[-./]\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?|\d{2}[-./]\d{2}[-./]\d{2,4}|\d{2}:\d{2}(?::\d{2})?)$')
_COMPACT_DATE_RE = re.compile(r'^(?:(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])|(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])(?:19|20)\d{2})$')
_IP_RE = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?$')
_VER_RE = re.compile(r'^v?\d+\.\d+(?:\.\d+)*(?:-[a-zA-Z0-9.-]+)?$|^[A-Z]{2,6}v\d+(?:[-._]\d+)*$', re.I)
_FILE_EXT_RE = re.compile(
    r'\.(?:py|js|ts|jsx|tsx|java|go|rs|cpp|cc|c|h|hpp|rb|php|cs|swift|kt|'
    r'json|ya?ml|toml|xml|html?|css|scss|md|txt|log|conf|cfg|ini|env|sh|bash|zsh|bat|ps1|'
    r'sql|db|sqlite|csv|tsv|pdf|docx?|xlsx?|pptx?|png|jpe?g|gif|svg|ico|webp|'
    r'zip|tar|gz|tgz|bz2|xz|7z|rar|jar|war|exe|dll|so|dylib|pem|key|crt|cer|pub|p12|pfx)$',
    re.I,
)
_PATH_RE = re.compile(r'^(?:\.{0,2}/|~/|[A-Za-z]:\\|\\\\)')
_KNOWN_TOKEN_RE = re.compile(
    r'^(?:eyJ[\w-]+\.eyJ|gh[pousr]_|AKIA[A-Z2-7]{16}|ASIA[A-Z2-7]{16}|glpat-|SG\.|xox[baprs]-|'
    r'(?:sk|pk|rk)_(?:live|test)_|(?:api|srv)_(?:live|test|dev|prod)[_.])'
)
_CODE_IDENT_DOT_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$')
_SNAKE_LOWER_RE = re.compile(r'^[a-z]+(?:_[a-z]+)+$')
_KEBAB_LOWER_RE = re.compile(r'^[a-z]+(?:-[a-z]+)+$')
_UPPER_SNAKE_RE = re.compile(r'^[A-Z]+(?:_[A-Z0-9]+)+$')
_IDENT_UNDERSCORE_RE = re.compile(r'^[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+$')
_TECH_HYPHEN_RE = re.compile(r'^[A-Z][A-Za-z0-9]{1,8}-[A-Za-z0-9]{1,8}(?:-[A-Za-z0-9]{1,8})*$')
_TITLE_WORD_RE = re.compile(rf'^[A-ZА-Я{_YO_HI}][a-zа-я{_YO_LO}]{{2,}}$')
_BCRYPT_RE = re.compile(r'^\$2[aby]\$\d{2}\$')
_RU_ABBR_NUM_RE = re.compile(r'^(?:ул|д|кв|г|ст|ч|п|стр|корп|оф|пом|эт|каб|тел|доб|инн|кпп|огрн|№)\.?\d', re.I)
_PCT_ENC_RE = re.compile(r'%[0-9A-Fa-f]{2}')

_PWD_NON_IDENT_SPEC = set('!@#$%^&*+=~?')


def _strip_token_bounds(text: str, a: int, b: int, quoted: bool) -> tuple[int, int]:
    """Аккуратно снимает внешнюю фразовую пунктуацию с границ токена."""
    if quoted:
        return a, b
    while b > a:
        ch = text[b - 1]
        if ch in '.,;:"\'`»*':
            b -= 1
        elif ch == ')' and text[a:b].count('(') < text[a:b].count(')'):
            b -= 1
        elif ch == ']' and text[a:b].count('[') < text[a:b].count(']'):
            b -= 1
        elif ch == '}' and text[a:b].count('{') < text[a:b].count('}'):
            b -= 1
        elif ch == '?' and (b == len(text) or text[b] in ' \t\r\n'):
            if not any(c in '!@#$%^&*+=' for c in text[a:b - 1]):
                b -= 1
            else:
                break
        else:
            break
    while b > a:
        ch = text[a]
        if ch in '"\'`«*':
            a += 1
        elif ch == '(' and text[a:b].count('(') > text[a:b].count(')'):
            a += 1
        elif ch == '[' and text[a:b].count('[') > text[a:b].count(']'):
            a += 1
        else:
            break
    return a, b


def _value_classes(v: str) -> tuple[bool, bool, bool, bool, bool, bool]:
    has_lo = any('a' <= c <= 'z' for c in v)
    has_hi = any('A' <= c <= 'Z' for c in v)
    has_di = any(c.isdigit() for c in v)
    has_sp = any(not c.isalnum() and not c.isspace() for c in v)
    has_strong_sp = any(c in _PWD_NON_IDENT_SPEC for c in v)
    has_cyr = any(('а' <= c.lower() <= 'я') or c in _CYR_YO for c in v)
    return has_lo, has_hi, has_di, has_sp, has_strong_sp, has_cyr


def is_valid_password(
    v: str,
    *,
    min_len: int = 4,
    level: str = 'medium2',
    allow_digits: bool = False,
    allow_cyr: bool = True,
    strict_ident: bool = False,
) -> bool:
    """Проверяет, похожа ли строка на реальный пароль, а не на заглушку/код/путь/токен."""
    if not v or len(v) < min_len or len(v) > 64:
        return False
    if any(c in '\r\n\t' for c in v):
        return False
    if not any(c.isalnum() for c in v):
        return False
    low = v.lower()
    if low in _STOPWORDS:
        return False
    if _MASK_RE.match(v) or _TEMPLATE_INNER_RE.search(v):
        return False
    if len(set(low)) <= 1:
        return False
    if _URL_RE.match(v) or _EMAIL_RE.match(v) or _USER_HOST_RE.match(v):
        return False
    if _UUID_RE.match(v) or _HEX_HASH_RE.match(v):
        return False
    if _DATE_RE.match(v) or _IP_RE.match(v) or _VER_RE.match(v):
        return False
    if _PATH_RE.match(v) or _FILE_EXT_RE.search(v) or _KNOWN_TOKEN_RE.match(v) or _BCRYPT_RE.match(v):
        return False
    if v.startswith('--') or (v.startswith('-') and len(v) == 2 and v[1].isalpha()):
        return False
    if '::' in v or '->' in v or '=>' in v or '==' in v or '!=' in v or '//' in v:
        return False
    if '(' in v and ')' in v and re.search(r'[A-Za-z_]\(', v):
        return False
    if '[' in v and ']' in v and re.search(r'[A-Za-z_]\[', v):
        return False
    if _CODE_IDENT_DOT_RE.match(v):
        return False
    if _SNAKE_LOWER_RE.match(v) or _KEBAB_LOWER_RE.match(v) or _UPPER_SNAKE_RE.match(v):
        return False
    if _TITLE_WORD_RE.match(v) or _RU_ABBR_NUM_RE.match(v):
        return False
    if '=' in v:
        left_eq = v.split('=', 1)[0]
        if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.-]{1,24}', left_eq):
            return False
    if v.count('/') >= 2 or v.count('\\') >= 2:
        return False
    if '%' in v and _PCT_ENC_RE.search(v):
        other_sp = [c for c in v if not c.isalnum() and c != '%']
        if not other_sp:
            return False

    has_lo, has_hi, has_di, has_sp, has_strong_sp, has_cyr = _value_classes(v)
    if has_cyr and not allow_cyr:
        return False

    if strict_ident and not has_strong_sp:
        if _IDENT_UNDERSCORE_RE.match(v) and not (has_lo and has_hi and has_di):
            return False
        if _TECH_HYPHEN_RE.match(v) and not (has_lo and has_hi and has_di):
            return False

    ascii_cls = int(has_lo) + int(has_hi) + int(has_di) + int(has_sp)
    has_letter = has_lo or has_hi or has_cyr

    if has_letter and not has_di and not has_sp and not (has_lo and has_hi):
        return False

    if level == 'strong4':
        return len(v) >= 6 and ascii_cls == 4 and not has_cyr and has_strong_sp
    if level == 'strong3':
        if len(v) < 6:
            return False
        if has_cyr:
            return has_di and has_strong_sp
        if ascii_cls >= 4:
            return True
        if ascii_cls == 3:
            if has_lo and has_hi and has_di:
                return True
            if has_strong_sp and (has_di or (has_lo and has_hi)):
                return True
            return False
        return False
    if level == 'medium2':
        if has_cyr:
            return has_di and len(v) >= 6 and not any(c in '.№/' for c in v)
        if ascii_cls >= 3 and (has_di or has_strong_sp):
            return True
        if has_letter and has_di:
            return True
        if has_letter and has_strong_sp:
            return True
        if allow_digits and v.isdigit() and 6 <= len(v) <= 12 and not _COMPACT_DATE_RE.match(v):
            return True
        return False
    return False


def _overlaps_any(a: int, b: int, intervals: list[tuple[int, int]]) -> bool:
    for s, e in intervals:
        if a < e and s < b:
            return True
    return False


def _extract_at(text: str, pos: int, quote: str) -> tuple[int, int, bool] | None:
    if pos >= len(text):
        return None
    if quote:
        closer = _QUOTED_CLOSERS[quote]
        end = text.find(closer, pos, min(len(text), pos + 80))
        if end == -1 or '\n' in text[pos:end]:
            return None
        return pos, end, True
    m = _TOKEN_RE.match(text, pos)
    if not m:
        return None
    a, b = _strip_token_bounds(text, m.start(), m.end(), False)
    if a >= b:
        return None
    return a, b, False


def _pipe_table_candidates(text: str) -> list[tuple[int, int]]:
    """Находит ячейки столбца «Пароль / Password» в markdown/pipe-таблицах."""
    out: list[tuple[int, int]] = []
    if '|' not in text:
        return out
    lines = text.splitlines(keepends=True)
    offsets: list[int] = []
    pos = 0
    for ln in lines:
        offsets.append(pos)
        pos += len(ln)

    i = 0
    n = len(lines)
    while i < n:
        ln = lines[i]
        if '|' in ln and _PIPE_HEADER_PWD.search(ln):
            raw_cells = ln.split('|')
            lead = 1 if ln.lstrip().startswith('|') else 0
            trail = 1 if ln.rstrip().endswith('|') else 0
            header_cells = raw_cells[lead:len(raw_cells) - trail if trail else len(raw_cells)]
            pwd_cols = [
                ci for ci, cell in enumerate(header_cells)
                if len(cell.strip()) <= 32 and _PIPE_HEADER_PWD.search(cell)
            ]
            if pwd_cols and len(header_cells) >= 2:
                j = i + 1
                while j < min(n, i + 22):
                    row = lines[j]
                    if '|' not in row:
                        break
                    if _PIPE_SEP_LINE.match(row):
                        j += 1
                        continue
                    r_parts = row.split('|')
                    r_lead = 1 if row.lstrip().startswith('|') else 0
                    r_trail = 1 if row.rstrip().endswith('|') else 0
                    col_start = offsets[j]
                    cell_spans: list[tuple[int, int]] = []
                    for part in r_parts:
                        cell_spans.append((col_start, col_start + len(part)))
                        col_start += len(part) + 1
                    data_spans = cell_spans[r_lead:len(cell_spans) - r_trail if r_trail else len(cell_spans)]
                    for ci in pwd_cols:
                        if ci < len(data_spans):
                            cs, ce = data_spans[ci]
                            raw_val = text[cs:ce]
                            ltrim = len(raw_val) - len(raw_val.lstrip(' \t\u00a0`"\'«'))
                            rtrim = len(raw_val) - len(raw_val.rstrip(' \t\u00a0\r\n`"\'»'))
                            a, b = cs + ltrim, ce - rtrim
                            if a < b and ' ' not in text[a:b]:
                                out.append((a, b))
                    j += 1
                i = j
                continue
        i += 1
    return out


def _find_candidates(
    text: str,
    existing_spans: list[tuple[int, int, str]],
    *,
    use_r1: bool = True,
    use_r2: bool = True,
    use_r3: bool = True,
    use_r4: bool = True,
    use_r5_nextline: bool = True,
    use_r5_table: bool = True,
    use_r5_crossline_s4: bool = True,
    r4_window: int = 95,
    r4_level: str = 'strong3',
    r1_allow_digits: bool = True,
    r2_allow_digits: bool = True,
    strict_ident_direct: bool = False,
) -> list[tuple[int, int, str]]:
    added: list[tuple[int, int, str]] = []
    occupied: list[tuple[int, int]] = [(s, e) for s, e, _ in existing_spans]
    existing_pwd: list[tuple[int, int]] = [(s, e) for s, e, t in existing_spans if t == TARGET]

    def try_add(
        a: int,
        b: int,
        quoted: bool,
        *,
        min_len: int,
        level: str,
        allow_digits: bool = False,
        allow_cyr: bool = True,
        strict_ident: bool = False,
    ) -> bool:
        if a < 0 or b > len(text) or a >= b:
            return False
        if _overlaps_any(a, b, occupied):
            return False
        val = text[a:b]
        if not is_valid_password(
            val,
            min_len=min_len,
            level=level,
            allow_digits=allow_digits,
            allow_cyr=allow_cyr,
            strict_ident=strict_ident,
        ):
            return False
        added.append((int(a), int(b), TARGET))
        occupied.append((int(a), int(b)))
        return True

    # Правило 1: прямой расширенный ключ + явный разделитель
    if use_r1:
        for m in _R1_DIRECT.finditer(text):
            ext = _extract_at(text, m.end(), m.group(1))
            if not ext:
                continue
            a, b, quoted = ext
            try_add(
                a, b, quoted,
                min_len=4, level='medium2',
                allow_digits=r1_allow_digits, allow_cyr=True,
                strict_ident=strict_ident_direct,
            )

    # Правило 2: русские падежи «паролем/пароля/...» или англ. «password is/to/,» + пробел
    if use_r2:
        for m in _R2_DIRECT_SPACE.finditer(text):
            ext = _extract_at(text, m.end(), m.group(3))
            if not ext:
                continue
            a, b, quoted = ext
            try_add(
                a, b, quoted,
                min_len=6, level='medium2',
                allow_digits=r2_allow_digits, allow_cyr=True,
                strict_ident=strict_ident_direct,
            )

    # Правило 3: ключ + короткая фраза-уточнение + явный разделитель (: / = / тире / |)
    if use_r3:
        for m in _R3_PHRASE_SEP.finditer(text):
            mid = m.group('mid')
            if mid.count(',') > 1 or mid.count(';') > 0:
                continue
            ext = _extract_at(text, m.end(), m.group(2))
            if not ext:
                continue
            a, b, quoted = ext
            lvl = 'medium2' if len(mid) <= 25 else 'strong3'
            try_add(
                a, b, quoted,
                min_len=6, level=lvl,
                allow_digits=(len(mid) <= 20 and r1_allow_digits),
                allow_cyr=False,
                strict_ident=strict_ident_direct,
            )

    # Правило 5a: ключ + ':'/'=' в конце строки -> значение в начале следующей строки
    if use_r5_nextline:
        for m in _R5_NEXTLINE_SEP.finditer(text):
            ext = _extract_at(text, m.end(), m.group(1))
            if not ext:
                continue
            a, b, quoted = ext
            try_add(
                a, b, quoted,
                min_len=6, level='medium2',
                allow_digits=r1_allow_digits, allow_cyr=False,
                strict_ident=True,
            )

    # Правило 5b: столбец «Пароль / Password» в markdown/pipe-таблицах
    if use_r5_table:
        for a, b in _pipe_table_candidates(text):
            try_add(
                a, b, False,
                min_len=6, level='medium2',
                allow_digits=r1_allow_digits, allow_cyr=False,
                strict_ident=True,
            )

    # Правило 4: сильный пароль в окне после ключевого слова на той же строке (+ перенос для strong4)
    if use_r4:
        for m in _R4_KW.finditer(text):
            line_end = text.find('\n', m.end())
            if line_end == -1:
                line_end = len(text)
            win_end = min(line_end, m.end() + r4_window)
            window = text[m.end():win_end]
            sent_break = _SENT_BREAK_RE.search(window)
            if sent_break:
                win_end = m.end() + sent_break.start()
            if any(m.end() <= s < min(win_end, m.end() + 40) for s, _ in existing_pwd):
                continue
            found_same_line = False
            for tm in _TOKEN_RE.finditer(text, m.end(), win_end):
                a, b = _strip_token_bounds(text, tm.start(), tm.end(), False)
                if a >= b:
                    continue
                if _overlaps_any(a, b, occupied):
                    if _overlaps_any(a, b, existing_pwd):
                        found_same_line = True
                        break
                    continue
                dist = a - m.end()
                lvl = r4_level if dist <= 65 else 'strong4'
                if try_add(a, b, False, min_len=6, level=lvl, allow_digits=False, allow_cyr=False, strict_ident=True):
                    found_same_line = True
                    break
            if use_r5_crossline_s4 and not found_same_line and line_end < len(text):
                next_end = min(len(text), m.end() + 140)
                sub = text[line_end + 1:next_end]
                blank = re.search(r'\r?\n[ \t]*\r?\n', sub)
                if blank:
                    next_end = line_end + 1 + blank.start()
                if not any(m.end() <= s < next_end for s, _ in existing_pwd):
                    for tm in _TOKEN_RE.finditer(text, line_end + 1, next_end):
                        a, b = _strip_token_bounds(text, tm.start(), tm.end(), False)
                        if a >= b or _overlaps_any(a, b, occupied):
                            continue
                        if try_add(a, b, False, min_len=7, level='strong4', allow_digits=False, allow_cyr=False, strict_ident=True):
                            break

    return added


def _base_tc_parol_apply(text: str, spans: list) -> list:
    """Добавляет пропущенные ответы ПАРОЛЬ на свободные интервалы, не трогая существующие."""
    out = list(spans)
    existing = [(int(s[0]), int(s[1]), str(s[2])) for s in out]
    added = _find_candidates(text, existing)
    if added:
        out.extend(added)
    return out

# --- Встроенный код исходного правила ---
TYPE = 'ПАРОЛЬ'
_TCP = _SimpleNamespace(is_valid_password=is_valid_password)

_TRAIL = '.,;:!?)]}>'


def _is_word_ch(c):
    return not c.isspace() and c not in '"\'`,;<>|«»'


def P8_extend(text, spans):
    out = []
    for s in spans:
        a, b, t = int(s[0]), int(s[1]), str(s[2])
        if t == TYPE and a < b < len(text) and not text[b - 1].isspace() and text[b].isalnum():
            e = b
            while e < len(text) and _is_word_ch(text[e]):
                e += 1
            while e > b and text[e - 1] in _TRAIL:
                e -= 1
            others = [(int(x[0]), int(x[1])) for x in spans if x is not s]
            if not any(x0 < e and b < x1 for x0, x1 in others):
                b = e
        out.append((a, b, t))
    return out


_TYPO_KEY = re.compile(
    r'(?<![A-Za-z0-9])(?:[A-Za-z0-9]+[_-])?(?:pasword|passwrd|paswrd|paswd|passord|passwort|parol)'
    r'(?![A-Za-z0-9])["\'`]?[ \t]{0,3}[:=][ \t]{0,3}(["\'`]?)',
    re.IGNORECASE,
)
_VALUE = re.compile(r'[^\s"\'`,;<>|]+')


def P9_typo_key(text, spans):
    out = list(spans)
    occ = [(int(s[0]), int(s[1])) for s in spans]
    for m in _TYPO_KEY.finditer(text):
        v = _VALUE.match(text, m.end())
        if not v:
            continue
        a, b = v.start(), v.end()
        q = m.group(1)
        if q and q in text[a:b]:
            b = a + text[a:b].index(q)
        while b > a and text[b - 1] in _TRAIL:
            b -= 1
        if b <= a or any(x0 < b and a < x1 for x0, x1 in occ):
            continue
        if not _TCP.is_valid_password(text[a:b], allow_digits=True):
            continue
        out.append((a, b, TYPE))
        occ.append((a, b))
    return out


RULES = {'P8': P8_extend, 'P9': P9_typo_key}
KEPT = ('P8', 'P9')


def apply(text, spans, enabled=KEPT):
    out = [(int(s[0]), int(s[1]), str(s[2])) for s in spans]
    for name in enabled:
        out = RULES[name](text, out)
    return out

# --- Паспорт правила для реестра группы reserve ---
RULE_ID: str = 'password_fn'
GROUP: str = "reserve"
STAGE: str = "RESERVE"
STAGE_STEP: int = 4
ORDER_IDX: int = 59
ENV_FLAG: str = 'PII_RESERVE_PASSWORD_FN'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '14634a621d0bc43af52422cca1d3e8e9246bc98a44e8dd3a73dbbbc7f7e2c5e3'
AFFECTED_TYPES: tuple[str, ...] = ('ПАРОЛЬ',)
VENDORED_DEPS: tuple[tuple[str, str], ...] = (('исходное правило ПАРОЛЬ, то же, что в g3/r_password.py', '849a289bfde649e8470c2eb2464094af0066b3643e4a8b0a8a4158d8d046a578'),)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'reserve:password_fn'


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

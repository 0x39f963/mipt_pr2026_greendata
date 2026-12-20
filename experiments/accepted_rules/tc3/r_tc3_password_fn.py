"""Правило ПАРОЛЬ группы tc3: добирает пропущенные пароли в журналах, конфигурациях,
командах и строках подключения.

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети.

Правило включено в цепочку в виде исключения: на отложенной выборке у него 16 верных
добавлений на 4 ошибочных (25 % при допустимых 20 %), на трех других срезах 96 верных
на 1 ошибочное. Отключается переменной окружения PII_TC3_PASSWORD_FN=0.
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
"""ПАРОЛЬ: добор пропусков (FN) ПАРОЛЬ в журналах, конфигурациях, CLI и строках подключения.

Правило последнего шага `apply(text, spans) -> spans` (детерминированно, без моделей и сети):
- строго add-only: не удаляет и не изменяет существующие спаны (поддерживает tuple/list и Span);
- соблюдает правило разметки без вложений и пересечений: добавляет
  ПАРОЛЬ только на свободные интервалы, не пересекающиеся ни с одним существующим спаном любого
  типа (включая ТОКЕН, COOKIE, URL, ЛОГИН, EMAIL, ПАРОЛЬ) и ни с одной новой добавкой;
- покрывает 6 общих синтаксических классов технических текстов, которых нет в базовом правиле ПАРОЛЬ:
  1. Строки подключения и userinfo URL (`scheme://[user]:PASS@host`, `redis://:PASS@host`);
  2. CLI-флаги авторизации (`-u/--user/--proxy-user user:PASS`, `-u <user> -p <PASS>`,
     `--*pass*`/`-storepass`/`-keypass`, `-p` известных утилит, `openssl -passout pass:PASS`,
     YAML-списки аргументов `- --requirepass\n- "PASS"`, SQL `IDENTIFIED BY`/`WITH PASSWORD`,
     конфигурационные директивы `requirepass`/`masterauth`/`bindpw` и `auth-pass`);
  3. Значения по умолчанию в shell-подстановках `${<PWD_OR_CRED_VAR>:-PASS}` (только для
     переменных пароля/учетных данных; для переменных с общим корнем `AUTH` без `PASS`/`PWD`/`CRED`
     требуется 4-классовый пароль, чтобы не захватывать алфавитно-цифровые токены);
  4. Pipe-передача пароля в stdin (`printf '%s' 'PASS' | ...`, `echo "PASS" | ...`) строго для
     сильных 4-классовых паролей;
  5. Расширенные технические ключи `key=val` / `key: val` (слитные `dbpass`/`pgpassword`/`bindpw`/
     `storepass`/`proxypass`, точечные `db.pass`/`mail.pwd`, короткие `*_pw`, `cred`/`x-*-pin`
     со строгой парольной формой, и `--*-secret`/`*_secret` в паре с `user`/`login`);
  6. Корректная обработка паролей с `=` внутри/в конце и URL-экранированием `%XX`, с обрезкой
     по `&` в URL/form-параметрах и разрешением `#` внутри кавычек.
"""

import re

TARGET = 'ПАРОЛЬ'

_YO_LO = '\u0451'
_YO_HI = '\u0401'
_CYR_YO = _YO_LO + _YO_HI
_WORD = r'a-zA-Z0-9_а-яА-Я' + _CYR_YO

# --- 1. Пароль в userinfo URL: scheme://[user]:PASS@host ---
_URI_SCHEME = (
    r'(?:https?|ftps?|sftp|ssh|postgres(?:ql)?|mysql|mariadb|mssql|sqlserver|oracle|'
    r'redis|rediss|mongodb(?:\+srv)?|amqps?|stomp|mqtts?|ldaps?|smtps?|imaps?|pop3s?|'
    r'socks[45]h?|clickhouse|cockroachdb|nats|kafka|elasticsearch|opensearch|jdbc:[a-z0-9+.-]+)'
)
_URL_USERINFO_RE = re.compile(
    rf'(?<![{_WORD}])({_URI_SCHEME})://([^\s/@:"]{{0,64}}):([^\s/@"\'`<>()\[\]{{}};,|]{{6,64}})@'
    r'([A-Za-z0-9.\[\]-]{2,120}(?::\d{1,5})?)',
    re.IGNORECASE,
)

# --- 2. user:PASS в командной строке (-u / --user / --proxy-user / -U) и универсальная пара -u <user> -p <PASS> ---
_CLI_USER_COLON_RE = re.compile(
    r'(?:^|[\s;|&(])(?:-u|--user|--proxy-user|-U)(?:=|[ \t]+)'
    r'(["\']?)([^\s/@:"\']{1,48}):([^\s"\'`;&|<>()\[\]{}]{6,64})\1(?=$|[\s;|&),])',
    re.IGNORECASE,
)
_CLI_USER_THEN_P_RE = re.compile(
    r'(?:^|[\s;|&(])(?:-u|--user|--username|-U)(?:=|[ \t]+)[^\s;&|]{1,64}'
    r'(?:[ \t]+-[a-zA-Z0-9_-]+(?:[ \t]+[^\s;&|]{1,48})?){0,2}'
    r'[ \t]+-[pPwW](?:[ \t]+(["\']?)|(["\']?))([^\s"\'`;&|<>]{6,64})(?=$|[\s"\'`;&|),])',
)

# --- 3. Значение по умолчанию в shell: ${PWD_OR_CRED_VAR:-PASS} / ${VAR-PASS} / ${VAR:=PASS} ---
_PWD_VAR_STRICT_STEM = re.compile(
    r'(?:^|[_-])(?:pass(?:word|wd|phrase|code)?|pwd|pswd|psw|pw|parol|cred(?:ential|s)?|'
    r'bindpw|rootpw|adminpw|storepass|keypass|trustpass|truststorepass|keystorepass|'
    r'requirepass|masterauth|authpass|dbpass|pgpassword|mysqlpass|proxypass|smtppass|'
    r'redispass|ftppass|sshpass|ldappass)(?:$|[_-])'
    r'|(?:pass(?:word|wd|phrase|code)?|pwd|pswd|psw|cred(?:ential|s)?|bindpw|rootpw|adminpw|'
    r'storepass|keypass|trustpass|requirepass|masterauth|pgpassword)$',
    re.IGNORECASE,
)
_PWD_VAR_AUTH_STEM = re.compile(r'(?:^|[_-])auth(?:$|[_-])', re.IGNORECASE)
_NON_PWD_KEY_SUFFIX = re.compile(
    r'(?:^|[_.-])(?:hash|hashed|salt|salted|digest|file|path|dir|folder|url|uri|host|port|len|length|'
    r'min|max|policy|regex|pattern|type|field|name|id|env|var|ref|arn|header|param|arg|flag|opt|mode|'
    r'enabled|disabled|required|optional|expired|expire|expiry|reset|change|changed|update|updated|'
    r'created|age|ttl|timeout|retry|retries|attempt|attempts|count|error|err|msg|message|hint|prompt|'
    r'label|title|desc|description|help|check|verify|confirm|valid|invalid|strength|score|complexity|'
    r'algo|algorithm|encoding|format|version|ver|status|state|ok|fail|failed|denied|method|scheme|'
    r'provider|source|backend|manager|service|handler|validator|encoder|hasher|generator|rotation|'
    r'days|hours|sec|seconds|ms|key_id|secret_name|secret_id|secret_arn|token|jwt|bearer|hmac|'
    r'signature|sig|cert|crt|pem|pub|public|fingerprint|user|username|login|email|mail|addr|address)$',
    re.IGNORECASE,
)
_SHELL_DEFAULT_RE = re.compile(
    r'\$\{([A-Za-z_][A-Za-z0-9_]{1,48}):?[-=]([^}\s"\'`]{6,64})\}'
)

# --- 4. Флаги командной строки, OpenSSL, SQL, директивы конфигураций, списки аргументов YAML, передача через stdin ---
_CLI_LONG_FLAG_RE = re.compile(
    r'(?:^|[\s;|&(])--?([a-zA-Z0-9_.-]*(?:password|passwd|passphrase|passcode|pwd|pswd|'
    r'storepass|keypass|truststorepass|srcstorepass|deststorepass|keystorepass|bindpw|rootpw|'
    r'adminpw|authpass|dbpass|proxy[_-]pass|requirepass|masterauth)[a-zA-Z0-9_.-]*)'
    r'(?:=|[ \t]+)(["\']?)([^\s"\'`;&|<>()]{6,64})\2(?=$|[\s;|&),])',
    re.IGNORECASE,
)
_CLI_SECRET_WITH_USER_RE = re.compile(
    r'(?:--user|-u|--login)[=\s]+[^\s;&|]{1,64}[^\n;&|]{0,40}'
    r'--([a-zA-Z0-9_-]*(?:secret|cred)[a-zA-Z0-9_-]*)(?:=|[ \t]+)(["\']?)([^\s"\'`;&|<>()]{8,64})\2(?=$|[\s;|&),])',
    re.IGNORECASE,
)
_CLI_TOOL_SHORT_P_RE = re.compile(
    r'\b(?:mysql|mysqldump|psql|redis-cli|sshpass|7z|zip|unzip|gpg|ldapsearch|ldapmodify|'
    r'smbclient|mosquitto_pub|mosquitto_sub|mongosh|mongo|sqlcmd|ftp|sftp|htpasswd|kadmin|'
    r'kinit|vncpasswd|rclone|restic|borg)\b[^\n;&|]{0,120}'
    r'[ \t]-[pPwW](?:[ \t]+(["\']?)|(["\']?))([^\s"\'`;&|<>]{6,64})(?=$|[\s"\'`;&|),])',
    re.IGNORECASE,
)
_OPENSSL_PASS_RE = re.compile(
    r'-pass(?:in|out)?[ \t]+(["\']?)pass:([^\s"\'`;&|<>]{6,64})\1',
    re.IGNORECASE,
)
_SQL_PASS_RE = re.compile(
    r'\b(?:IDENTIFIED[ \t]+BY|WITH[ \t]+(?:ENCRYPTED[ \t]+)?PASSWORD)[ \t]+(["\'])([^"\'\r\n]{6,64})\1',
    re.IGNORECASE,
)
# Директивы и YAML-списки: внутри кавычек допускается '#', вне кавычек '#' начинает комментарий
_CONF_DIRECTIVE_RE = re.compile(
    r'(?:^|[\n;])[ \t]*(?:requirepass|masterauth|bindpw|rootpw|adminpw|authpass|dbpass|'
    r'storepass|keypass|trustpass|smtp_auth_pass|proxy_password|auth_password)[ \t]+'
    r'(?:"([^"\s\r\n]{6,64})"|\'([^\'\s\r\n]{6,64})\'|([^\s"\'`#;\r\n]{6,64}))(?=$|[\s#;\r\n])',
    re.IGNORECASE,
)
_ACL_AUTHPASS_RE = re.compile(
    r'\bauth-pass[ \t]+[^\s"\'`]{1,48}[ \t]+(?:"([^"\s\r\n]{6,64})"|\'([^\'\s\r\n]{6,64})\'|([^\s"\'`#;\r\n]{6,64}))(?=$|[\s#;\r\n])',
    re.IGNORECASE,
)
_YAML_ARG_FLAG_RE = re.compile(
    r'(?:^|\n)[ \t]*-[ \t]+["\']?--?(?:[a-z0-9_-]*(?:password|passwd|passphrase|pwd|'
    r'requirepass|masterauth|storepass|keypass|bindpw))["\']?[ \t]*\r?\n'
    r'[ \t]*-[ \t]+(?:"([^"\s\r\n]{6,64})"|\'([^\'\s\r\n]{6,64})\'|([^\s"\'`#;\r\n]{6,64}))(?=$|[\s#;\r\n])',
    re.IGNORECASE,
)
_PIPE_STDIN_PASS_RE = re.compile(
    r'(?:^|[\s;|&(])(?:printf[ \t]+(?:\'%s\'|"%s")[ \t]+|printf[ \t]+|echo[ \t]+(?:-n[ \t]+)?)'
    r'(["\'])([^\s"\'`\\]{6,64})(?:\\n)?\1[ \t]*\|',
)

# --- 5. Расширенные key=val / key: val (слитные, через точку, camelCase, с суффиксом, в кавычках, до &) ---
_EXT_KV_RE = re.compile(
    r'(?<![A-Za-z0-9_.-])(["\'`]?)'
    r'([A-Za-z_][A-Za-z0-9_.-]{1,60})\1'
    r'[ \t\u00a0]{0,3}([:=])[ \t\u00a0]{0,3}'
    r'(["\'`]?)'
    r'([^\s"\'`<>|;,&\r\n]{6,64})',
)
_PWD_KEY_CORE_RE = re.compile(
    r'(?:password|passwd|passphrase|passcode|pswd|psw|pwd|'
    r'(?:^|[_.-])(?:db|user|root|admin|auth|smtp|imap|pop|ftp|sftp|ssh|ldap|bind|proxy|'
    r'redis|mongo|mysql|pg|postgres|sql|mail|http|basic|client|service|app|login|account|'
    r'master|vault|store|key|trust|keystore|truststore|tls|ssl|cert|p12|pfx|jks|wifi|vpn|'
    r'new|old|temp|init|default|secret|cred|api|git|npm|docker|registry|ci|bot|deploy|backup)'
    r'[_.-]?pass(?:$|[_.-])|'
    r'(?:^|[_.-])(?:db|user|root|admin|auth|smtp|ldap|bind|proxy|redis|mysql|pg|ftp|ssh|mail|basic|master|store|key|trust)'
    r'[_.-]?pw(?:$|[_.-])|'
    r'(?:^|[._-])pass(?:word|wd|phrase|code)?(?:$|[_.-])|'
    r'(?:^|[._-])pw(?:$|[_.-]))',
    re.IGNORECASE,
)
_CRED_PIN_KEY_RE = re.compile(
    r'^(?:[a-z0-9_.-]*[_-])?(?:cred|pin)$|^x-[a-z0-9_-]*pin$',
    re.IGNORECASE,
)
_SECRET_KEY_RE = re.compile(
    r'^(?:[a-z0-9_.-]*[_-])?(?:auth[_-]?secret|user[_-]?secret|login[_-]?secret|db[_-]?secret|pass[_-]?secret|secret)$',
    re.IGNORECASE,
)
_USER_LINE_RE = re.compile(
    r'(?:^|[\s"\',({])(?:[a-z0-9_.-]*[_-])?(?:user(?:name)?|login)[a-z0-9_.-]*["\']?\s*[:=]',
    re.IGNORECASE,
)

# Стоп-лист заглушек, типов данных, мета-слов и стандартных не-секретов
_STOPWORDS = frozenset({
    'null', 'none', 'nil', 'empty', 'true', 'false', 'yes', 'no', 'nan', 'undef', 'undefined',
    'redacted', 'changeme', 'change_me', 'change-me', 'placeholder', 'hidden', 'masked', 'obfuscated',
    'omitted', 'removed', 'secret', 'password', 'passwd', 'pwd', 'pass', 'passphrase', 'passcode',
    'credential', 'credentials', 'login', 'username', 'user', 'admin', 'root', 'guest', 'anonymous',
    'test', 'testing', 'demo', 'example', 'sample', 'default', 'temp', 'temporary', 'new', 'old',
    'current', 'strong', 'weak', 'valid', 'invalid', 'incorrect', 'wrong', 'expired', 'failed',
    'error', 'denied', 'rejected', 'mismatch', 'missing', 'required', 'optional', 'nullable', 'unset',
    'blank', 'unknown', 'string', 'str', 'int', 'integer', 'float', 'bool', 'boolean', 'text',
    'varchar', 'char', 'bytes', 'object', 'array', 'dict', 'list', 'hash', 'hashed', 'salt', 'salted',
    'digest', 'encrypted', 'encoded', 'plaintext', 'ciphertext', 'reset', 'change', 'changed',
    'update', 'updated', 'policy', 'strength', 'length', 'field', 'input', 'value', 'param',
    'parameter', 'arg', 'argument', 'option', 'flag', 'config', 'env', 'var', 'variable', 'file',
    'path', 'url', 'uri', 'host', 'port', 'database', 'server', 'service', 'account', 'profile',
    'session', 'cookie', 'token', 'apikey', 'key', 'auth', 'oauth', 'bearer', 'basic', 'http',
    'https', 'ssh', 'ftp', 'smtp', 'ldap', 'sql', 'json', 'yaml', 'xml', 'html', 'utf-8', 'utf8',
    'ascii', 'sha256', 'sha512', 'sha1', 'md5', 'bcrypt', 'argon2', 'pbkdf2', 'scrypt', 'hmac',
    'aes', 'rsa', 'tls', 'ssl', 'jwt', 'localhost', '127.0.0.1', '0.0.0.0', 'your_password',
    'your-password', 'my_password', 'my-password', 'enter_password', 'set_password', 'dummy',
    'foobar', 'qwerty', 'abcdef', '123456', '12345678', 'password123', 'pass1234', 'admin123',
    'test1234', 'changeme123', 'example123', 'secret123', 'nopass', 'nopassword', 'disabled',
    'enabled', 'interactive', 'prompt', 'stdin', 'stdout', 'stderr', 'auto', 'manual', 'plain',
})

_MASK_RE = re.compile(
    r'^(?:[*•хxX._#=\-~?]+|\$\{[^}]*\}|\$\{\{[^}]*\}\}|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%|'
    r'<[^>]+>|\[[^\]]+\]|#\d*|redacted[_-]?.*|masked[_-]?.*|\*{3,}.*)$',
    re.I,
)
_TEMPLATE_INNER_RE = re.compile(r'\$\{|\{\{|\}\}|\$\(')
_URL_RE = re.compile(r'^(?:https?|ftps?|ssh|sftp|postgres(?:ql)?|mysql|redis|mongodb|amqp|ldaps?|ws|wss)://|^www\.', re.I)
_EMAIL_RE = re.compile(r'^[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,8}$')
_USER_HOST_RE = re.compile(r'^[a-z0-9._+\-]{2,}@[a-z0-9.\-]{2,}$')
_UUID_RE = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
_HEX_HASH_RE = re.compile(r'^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{56}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128})$')
_DATE_RE = re.compile(r'^(?:\d{4}[-./]\d{2}[-./]\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?|\d{2}[-./]\d{2}[-./]\d{2,4}|\d{2}:\d{2}(?::\d{2})?)$')
_IP_RE = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?$')
_VER_RE = re.compile(r'^v?\d+\.\d+(?:\.\d+)*(?:-[a-zA-Z0-9.-]+)?$|^[A-Z]{2,6}v\d+(?:[-._]\d+)*$', re.I)
_FILE_EXT_RE = re.compile(
    r'\.(?:py|js|ts|jsx|tsx|java|go|rs|cpp|cc|c|h|hpp|rb|php|cs|swift|kt|'
    r'json|ya?ml|toml|xml|html?|css|scss|md|txt|log|conf|cfg|ini|env|sh|bash|zsh|bat|ps1|'
    r'sql|db|sqlite|csv|tsv|pdf|docx?|xlsx?|pptx?|png|jpe?g|gif|svg|ico|webp|'
    r'zip|tar|gz|tgz|bz2|xz|7z|rar|jar|war|exe|dll|so|dylib|pem|key|crt|cer|pub|p12|pfx|jks)$',
    re.I,
)
_PATH_RE = re.compile(r'^(?:\.{0,2}/|~/|[A-Za-z]:\\|\\\\)')
_KNOWN_TOKEN_RE = re.compile(
    r'^(?:eyJ[\w-]+\.eyJ|gh[pousr]_|AKIA[A-Z2-7]{16}|ASIA[A-Z2-7]{16}|glpat-|SG\.|xox[baprs]-|'
    r'(?:sk|pk|rk)_(?:live|test)_|(?:api|srv)_(?:live|test|dev|prod)[_.])'
)
_BCRYPT_RE = re.compile(r'^\$(?:2[aby]|5|6|argon2|pbkdf2)\$')
_CODE_IDENT_DOT_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$')
_SNAKE_LOWER_RE = re.compile(r'^[a-z]+(?:_[a-z]+)+$')
_KEBAB_LOWER_RE = re.compile(r'^[a-z]+(?:-[a-z]+)+$')
_UPPER_SNAKE_RE = re.compile(r'^[A-Z]+(?:_[A-Z0-9]+)+$')
_IDENT_UNDERSCORE_RE = re.compile(r'^[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+$')
_TECH_HYPHEN_RE = re.compile(r'^[A-Z][A-Za-z0-9]{1,8}-[A-Za-z0-9]{1,8}(?:-[A-Za-z0-9]{1,8})*$')
_TITLE_WORD_RE = re.compile(rf'^[A-ZА-Я{_YO_HI}][a-zа-я{_YO_LO}]{{2,}}$')
_PLACEHOLDER_PREFIX_RE = re.compile(r'^(?:your|my|dummy|fake|sample|example|test|changeme|replace|enter|insert|put|todo|xxx|foo|bar)[_-]', re.I)

_PWD_NON_IDENT_SPEC = set('!@#$%^&*+=~?')


def _unpack(sp) -> tuple[int, int, str]:
    if hasattr(sp, 'start'):
        return int(sp.start), int(sp.end), str(sp.type)
    return int(sp[0]), int(sp[1]), str(sp[2])


def _make_new(sample, s: int, e: int, t: str = TARGET):
    if sample is None or isinstance(sample, tuple):
        return (int(s), int(e), t)
    if isinstance(sample, list):
        return [int(s), int(e), t]
    cls = type(sample)
    if hasattr(sample, 'confidence'):
        try:
            return cls(start=int(s), end=int(e), type=t, confidence=0.95, source='tc3_pwd')
        except TypeError:
            pass
    try:
        return cls(start=int(s), end=int(e), type=t)
    except TypeError:
        return cls(int(s), int(e), t)


def _strip_bounds(text: str, a: int, b: int, quoted: bool) -> tuple[int, int]:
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
        else:
            break
    while b > a and text[a] in '"\'`«*':
        a += 1
    return a, b


def _first_group_span(m: re.Match, indices: tuple[int, ...]) -> tuple[int, int, bool] | None:
    for idx in indices:
        if m.group(idx) is not None:
            return m.start(idx), m.end(idx), idx != indices[-1]
    return None


def _is_valid_tech_password(
    v: str,
    *,
    min_len: int = 6,
    allow_pct: bool = False,
    level: str = 'strong3',
    allow_dotted_pass: bool = False,
) -> bool:
    if not v or len(v) < min_len or len(v) > 64:
        return False
    if any(c.isspace() for c in v):
        return False
    if not any(c.isalnum() for c in v):
        return False
    low = v.lower()
    if low in _STOPWORDS or _PLACEHOLDER_PREFIX_RE.match(v):
        return False
    if _MASK_RE.match(v) or _TEMPLATE_INNER_RE.search(v):
        return False
    if len(set(low)) <= 2:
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
    if '::' in v or '->' in v or '=>' in v or '==' in v[:-2] or '!=' in v or '//' in v:
        return False
    if '(' in v and ')' in v and re.search(r'[A-Za-z_]\(', v):
        return False
    if '[' in v and ']' in v and re.search(r'[A-Za-z_]\[', v):
        return False

    has_lo = any('a' <= c <= 'z' for c in v)
    has_hi = any('A' <= c <= 'Z' for c in v)
    has_di = any(c.isdigit() for c in v)
    has_sp = any(not c.isalnum() and not c.isspace() for c in v)
    has_strong_sp = any(c in _PWD_NON_IDENT_SPEC for c in v)

    if _CODE_IDENT_DOT_RE.match(v):
        if not (allow_dotted_pass and has_di and (has_lo and has_hi) and len(v) >= 8):
            return False

    if _SNAKE_LOWER_RE.match(v) or _KEBAB_LOWER_RE.match(v) or _UPPER_SNAKE_RE.match(v):
        return False
    if _TITLE_WORD_RE.match(v):
        return False

    if '=' in v:
        left_eq, right_eq = v.split('=', 1)
        if right_eq and not set(right_eq).issubset({'='}):
            if re.fullmatch(r'[a-z][a-z_]{1,20}', left_eq) and not any(c in '!@#$%^&*' for c in right_eq):
                return False

    if v.count('/') >= 2 or v.count('\\') >= 2:
        return False
    if not allow_pct and '%' in v and re.search(r'%[0-9A-Fa-f]{2}', v):
        other_sp = [c for c in v if not c.isalnum() and c != '%']
        if not other_sp:
            return False

    if not has_strong_sp:
        if _IDENT_UNDERSCORE_RE.match(v) and not (has_lo and has_hi and has_di):
            return False
        if _TECH_HYPHEN_RE.match(v) and not (has_lo and has_hi and has_di):
            return False

    ascii_cls = int(has_lo) + int(has_hi) + int(has_di) + int(has_sp)
    if level == 'strong4':
        return ascii_cls >= 4 and has_strong_sp and len(v) >= 6
    if level == 'strong3':
        if ascii_cls >= 4:
            return True
        if ascii_cls == 3:
            if has_lo and has_hi and has_di:
                return True
            if has_strong_sp and (has_di or (has_lo and has_hi)):
                return True
            return False
        return False
    return False


def _overlaps_any(a: int, b: int, intervals: list[tuple[int, int]]) -> bool:
    for s, e in intervals:
        if a < e and s < b:
            return True
    return False


def _find_candidates(
    text: str,
    existing_intervals: list[tuple[int, int]],
) -> list[tuple[int, int, str]]:
    added: list[tuple[int, int, str]] = []
    occupied = list(existing_intervals)

    def try_add(
        a: int,
        b: int,
        tag: str,
        *,
        min_len: int = 6,
        allow_pct: bool = False,
        level: str = 'strong3',
        allow_dotted_pass: bool = False,
    ) -> bool:
        if a < 0 or b > len(text) or a >= b:
            return False
        if _overlaps_any(a, b, occupied):
            return False
        v = text[a:b]
        if not _is_valid_tech_password(
            v,
            min_len=min_len,
            allow_pct=allow_pct,
            level=level,
            allow_dotted_pass=allow_dotted_pass,
        ):
            return False
        added.append((int(a), int(b), tag))
        occupied.append((int(a), int(b)))
        return True

    # 1. Пароль в userinfo URL: scheme://[user]:PASS@host
    for m in _URL_USERINFO_RE.finditer(text):
        try_add(m.start(3), m.end(3), 'url_userinfo', min_len=6, allow_pct=True, level='strong3')

    # 2. Командная строка: -u / --user / --proxy-user user:PASS и пара -u <user> -p <PASS>
    for m in _CLI_USER_COLON_RE.finditer(text):
        try_add(m.start(3), m.end(3), 'cli_user_colon', min_len=6, allow_pct=True, level='strong3')
    for m in _CLI_USER_THEN_P_RE.finditer(text):
        q = bool(m.group(1) or m.group(2))
        a, b = _strip_bounds(text, m.start(3), m.end(3), q)
        try_add(a, b, 'cli_u_then_p', min_len=6, allow_pct=True, level='strong3')

    # 3. Значение по умолчанию в shell: ${PWD_OR_CRED_VAR:-PASS}
    for m in _SHELL_DEFAULT_RE.finditer(text):
        var_name = m.group(1)
        if _NON_PWD_KEY_SUFFIX.search(var_name):
            continue
        if _PWD_VAR_STRICT_STEM.search(var_name):
            lvl = 'strong3'
        elif _PWD_VAR_AUTH_STEM.search(var_name):
            # Общий корень AUTH (без PASS/PWD/CRED) требует 4-классовый пароль, чтобы отсечь токены
            lvl = 'strong4'
        else:
            continue
        try_add(m.start(2), m.end(2), 'shell_default', min_len=6, allow_pct=True, level=lvl)

    # 4. Флаги командной строки, OpenSSL, SQL, директивы конфигураций, списки аргументов YAML
    for m in _CLI_LONG_FLAG_RE.finditer(text):
        if _NON_PWD_KEY_SUFFIX.search(m.group(1)):
            continue
        a, b = _strip_bounds(text, m.start(3), m.end(3), bool(m.group(2)))
        try_add(a, b, 'cli_long_flag', min_len=6, allow_pct=True, level='strong3')
    for m in _CLI_SECRET_WITH_USER_RE.finditer(text):
        if _NON_PWD_KEY_SUFFIX.search(m.group(1)):
            continue
        a, b = _strip_bounds(text, m.start(3), m.end(3), bool(m.group(2)))
        try_add(a, b, 'cli_secret_user', min_len=8, allow_pct=True, level='strong3')
    for m in _CLI_TOOL_SHORT_P_RE.finditer(text):
        q = bool(m.group(1) or m.group(2))
        a, b = _strip_bounds(text, m.start(3), m.end(3), q)
        try_add(a, b, 'cli_short_p', min_len=6, allow_pct=True, level='strong3')
    for m in _OPENSSL_PASS_RE.finditer(text):
        try_add(m.start(2), m.end(2), 'openssl_pass', min_len=6, allow_pct=True, level='strong3')
    for m in _SQL_PASS_RE.finditer(text):
        try_add(m.start(2), m.end(2), 'sql_pass', min_len=6, allow_pct=False, level='strong3')
    for rx, tag in (
        (_CONF_DIRECTIVE_RE, 'conf_directive'),
        (_ACL_AUTHPASS_RE, 'acl_authpass'),
        (_YAML_ARG_FLAG_RE, 'yaml_arg_flag'),
    ):
        for m in rx.finditer(text):
            sp = _first_group_span(m, (1, 2, 3))
            if sp:
                a, b, q = sp
                a, b = _strip_bounds(text, a, b, q)
                try_add(a, b, tag, min_len=6, allow_pct=True, level='strong3')

    # 5. Передача через stdin: printf '%s' 'PASS' | ... / echo "PASS" | ... (только сильный пароль из 4 классов символов)
    for m in _PIPE_STDIN_PASS_RE.finditer(text):
        try_add(m.start(2), m.end(2), 'pipe_stdin', min_len=6, allow_pct=True, level='strong4')

    # 6. Расширенные key=val / key: val (а также cred/pin со строгой формой пароля и secret после user=)
    for m in _EXT_KV_RE.finditer(text):
        key = m.group(2)
        if _NON_PWD_KEY_SUFFIX.search(key):
            continue
        q = m.group(4)
        a, b = m.start(5), m.end(5)
        if q:
            end_q = text.find(q, a, min(len(text), a + 80))
            if end_q != -1 and '\n' not in text[a:end_q]:
                b = end_q
            else:
                a, b = _strip_bounds(text, a, b, False)
        else:
            a, b = _strip_bounds(text, a, b, False)

        if _PWD_KEY_CORE_RE.search(key):
            try_add(a, b, 'ext_kv', min_len=6, allow_pct=True, level='strong3', allow_dotted_pass=True)
        elif _CRED_PIN_KEY_RE.match(key):
            lvl = 'strong4' if key.lower().endswith('pin') else 'strong3'
            try_add(a, b, 'kv_cred_pin', min_len=6, allow_pct=True, level=lvl)
        elif _SECRET_KEY_RE.match(key):
            left_ctx = text[max(0, m.start() - 120):m.start()]
            if _USER_LINE_RE.search(left_ctx):
                try_add(a, b, 'kv_secret_user', min_len=8, allow_pct=True, level='strong3')

    return added


def apply(text: str, spans: list) -> list:
    """Аддитивно добирает пропущенные ПАРОЛЬ строго на свободных интервалах."""
    out = list(spans)
    sample = out[0] if out else None
    existing_intervals = [(_unpack(sp)[0], _unpack(sp)[1]) for sp in out]
    added = _find_candidates(text, existing_intervals)
    for a, b, _ in added:
        out.append(_make_new(sample, a, b, TARGET))
    return out

# --- Паспорт правила для реестра группы tc3 ---
RULE_ID: str = 'tc3_password_fn'
GROUP: str = "tc3"
STAGE: str = "TC3"
STAGE_STEP: int = 3
ORDER_IDX: int = 65
ENV_FLAG: str = 'PII_TC3_PASSWORD_FN'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '2c8ea02193724bb059f199608718f1873eef792f084484a9f7dfa9b1f4b61fab'
AFFECTED_TYPES: tuple[str, ...] = ('ПАРОЛЬ',)
VENDORED_DEPS: tuple[tuple[str, str], ...] = ()
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'tc3:tc3_password_fn'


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

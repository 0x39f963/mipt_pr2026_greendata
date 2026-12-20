"""Правило ЛОГИН-FN группы tc3: добирает пропущенные логины в журналах, конфигурациях,
командах и строках подключения.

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
"""ЛОГИН-FN: общее правило для пропущенных ЛОГИН в журналах, конфигурациях, командах, API и документации.

Только стандартная библиотека Python (`re`, `typing`). Детерминированно, идемпотентно, быстро.
Добавляет `ЛОГИН` строго на полностью свободные интервалы (ни одного пересечения
с уже найденными ответами любого из 51 типа). Никогда не удаляет и не меняет
существующие ответы любого типа.

Подправила (общий технический синтаксис, без повтора базовых правил для ЛОГИН):
  1. `dsn_userinfo`: пользователь в строке подключения URI/DSN (`scheme://login:pass@host` или `scheme://login@host`).
  2. `compound_kv`: составные технические ключи (`*_user`, `*-login`, `*.username`, camelCase с учетом регистра
     `dbUser`/`authLogin` и HTTP-заголовки `X-*-Actor`/`X-*-Caller`) с `:` или `=`.
  3. `tech_identity_kv`: отдельные технические ключи аудита и учетной записи (`actor`, `operator`, `committer`,
     `deployer`, `run_as`, `service_account`, `triggered_by`, `created_by` и т. п.) и `cn=`/`uid=` в LDAP и сертификатах.
  4. `clf_access_log`: поле пользователя в журналах NCSA Common/Combined (`IP - login [dd/Mon/yyyy:HH:MM:SS`).
  5. `cli_user_flag`: флаги аутентификации в командной строке (`--user`/`--username`/`--login`/`--account`,
     `-u login:pass` и известные утилиты, принимающие пользователя через `-u`/`-U login`).
  6. `auth_log_phrase`: строки syslog OpenSSH/PAM/sudo/su, `login@host` в `ssh`/`scp`/`sftp`/`rsync`
     и фразы CI и аудита `triggered/merged/deployed/... by <handle>` / `authenticated/logged in as <handle>`.
"""

import re
from typing import Iterable

TARGET = "ЛОГИН"

_HAS_LAT = re.compile(r"[A-Za-z]")
_HAS_CYR = re.compile(r"[А-Яа-яЁё]")
_STRICT_HANDLE_MARK = re.compile(r"[._0-9]")

_EXT_RE = re.compile(
    r"\.(?:py|js|ts|jsx|tsx|java|cpp|c|h|go|rs|rb|php|sh|bash|zsh|bat|cmd|ps1|exe|dll|so|bin|jar|war|apk|"
    r"dmg|iso|zip|tar|gz|bz2|xz|7z|rar|pdf|doc|docx|xls|xlsx|ppt|pptx|csv|tsv|json|yaml|yml|xml|html|htm|"
    r"css|scss|md|txt|log|conf|cfg|ini|env|sql|db|sqlite|png|jpg|jpeg|gif|svg|webp|ico|mp3|mp4|wav|avi|mkv|"
    r"mov|bak|tmp|lock|pid|sock|pem|crt|key|pub|cer|service|socket|target|unit|toml|properties|class|out|err)$",
    re.IGNORECASE,
)

_DOMAIN_TLD_RE = re.compile(
    r"\.(?:com|ru|org|net|io|gov|edu|info|biz|co|uk|de|fr|cn|jp|su|local|internal|corp|lan|dev|app|ai|"
    r"cloud|tech|site|online|store|shop|pro|me|tv|cc|xyz|ua|by|kz|example|invalid|localhost|svc|cluster)$",
    re.IGNORECASE,
)

_STOP_WORDS = frozenset({
    # Общие английские и технические слова, заглушки
    "the", "and", "for", "with", "from", "that", "this", "have", "has", "had", "was", "were", "are", "not",
    "but", "you", "your", "our", "their", "his", "her", "its", "can", "will", "would", "should", "could",
    "true", "false", "null", "none", "nil", "nan", "undefined", "error", "warn", "warning", "info", "debug",
    "trace", "fatal", "success", "failed", "failure", "denied", "granted", "allowed", "blocked", "invalid",
    "valid", "unknown", "anonymous", "guest", "system", "default", "public", "private", "internal", "external",
    "local", "remote", "service", "server", "client", "host", "port", "path", "file", "dir", "data", "type",
    "name", "value", "status", "code", "state", "mode", "level", "time", "date", "start", "end", "count",
    "total", "size", "login", "logout", "signin", "signup", "auth", "token", "password", "passwd", "secret",
    "key", "user", "users", "username", "account", "accounts", "profile", "session", "cookie", "email", "mail",
    "phone", "address", "test", "demo", "example", "sample", "temp", "tmp", "new", "old", "get", "set", "post",
    "put", "delete", "patch", "head", "options", "http", "https", "ftp", "ssh", "tcp", "udp", "select", "insert",
    "update", "create", "drop", "alter", "table", "index", "view", "where", "yes", "no", "ok", "off", "on",
    "auto", "manual", "strict", "relaxed", "enabled", "disabled", "active", "inactive", "pending", "verified",
    "required", "optional", "missing", "empty", "blank", "prod", "production", "staging", "stage", "dev",
    "development", "qa", "uat", "sandbox", "localhost", "all", "any", "both", "each", "other", "same", "only",
    "master", "main", "origin", "upstream", "downstream", "primary", "secondary", "replica", "leader", "follower",
    "read", "write", "readonly", "readwrite", "admin_panel", "placeholder", "changeme", "your_user", "your_username",
    "your_login", "my_user", "my_login", "user_name", "user_id", "login_name", "db_user", "app_user", "test_user",
    "demo_user", "example_user", "sample_user", "default_user", "dummy", "foobar", "foo", "bar", "baz", "qux",
    "xxx", "yyy", "zzz", "redacted", "masked", "hidden", "omitted", "censored", "secret_user", "env", "var",
    # Встроенные учетные записи ОС, СУБД и инфраструктуры по умолчанию (не персональные)
    "root", "admin", "administrator", "nobody", "nogroup", "daemon", "bin", "sys", "sync", "games", "man",
    "www-data", "www", "nginx", "apache", "httpd", "postgres", "postgresql", "mysql", "mariadb", "mongodb",
    "mongo", "redis", "rabbitmq", "rabbit", "kafka", "elastic", "elasticsearch", "kibana", "logstash", "minio",
    "git", "gitlab", "jenkins", "docker", "podman", "kubernetes", "kube", "ubuntu", "debian", "centos", "alpine",
    "fedora", "redhat", "ec2-user", "ec2_user", "azureuser", "opc", "oracle", "mssql", "sa", "systemd",
    "journald", "syslog", "sshd", "postfix", "dovecot", "exim", "bind", "named", "chrony", "ntp", "snmp",
    "prometheus", "grafana", "zabbix", "nagios", "ansible", "terraform", "vault", "consul", "nomad", "etcd",
    "haproxy", "envoy", "traefik", "caddy", "squid", "varnish", "memcached", "clickhouse", "cassandra",
    "spark", "hadoop", "hdfs", "yarn", "hive", "airflow", "celery", "supervisor", "gunicorn", "uvicorn",
    "node", "nodejs", "npm", "python", "java", "tomcat", "jetty", "jboss", "wildfly", "weblogic",
    "admins", "groups", "services", "servers", "computers", "builtin", "everyone", "authenticated",
    # Термины протоколов и технические термины
    "bearer", "basic", "digest", "ntlm", "kerberos", "oauth", "oauth2", "oidc", "saml", "jwt", "hmac", "tls",
    "ssl", "mtls", "plain", "scram", "md5", "sha256", "utf8", "utf-8", "ascii", "json", "yaml", "toml", "xml",
    "html", "text", "binary", "stream", "socket", "pipe", "stdin", "stdout", "stderr", "console", "cron",
    "batch", "worker", "scheduler", "runner", "agent", "proxy", "gateway", "router", "broker", "queue",
    "cache", "store", "storage", "bucket", "volume", "mount", "network", "bridge", "overlay", "ingress",
    "egress", "cluster", "namespace", "pod", "container", "image", "registry", "repository", "repo", "branch",
    "tag", "commit", "release", "build", "deploy", "pipeline", "stage", "job", "step", "task", "workflow",
    "action",
})

_PLACEHOLDER_RE = re.compile(
    r"^(?:x{3,}|\*{2,}|<[^>]+>|\$\{[^}]+\}|\$[A-Z0-9_]+|\{\{[^}]+\}\}|%[A-Za-z0-9_]+%|"
    r"(?:your|my|example|sample|test|demo|dummy|fake|mock|placeholder|changeme|replace|insert|enter|put|set)[._\-].*|"
    r".*[._\-](?:here|placeholder|example|sample|redacted|masked|omitted))$",
    re.IGNORECASE,
)

_VERSION_RE = re.compile(r"^v?\d+(?:\.\d+)+[a-z0-9\-]*$")
_HEX_HASH_RE = re.compile(r"^[0-9a-f]{12,}$")

_VAL_TOKEN = r"[A-Za-z][A-Za-z0-9._\-]{2,38}[A-Za-z0-9]"
_VAL_END = r"(?![A-Za-z0-9_@/\-]|(?:\.[A-Za-z0-9_]))"

# 1. Пользователь в DSN / URI (userinfo)
_DSN_SCHEMES = (
    r"postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis(?:s)?|amqps?|kafka|"
    r"s?ftps?|ssh|scp|rsync|ldaps?|smtps?|imaps?|pop3s?|https?|socks5h?|"
    r"clickhouse|mssql|sqlserver|oracle|nats|mqtts?|git|svn|smb|cifs|vnc|rdp"
)
_R1_DSN_RX = re.compile(
    r"(?i)(?<![A-Za-z0-9+.\-])(?:" + _DSN_SCHEMES + r")://"
    r"(?P<val>" + _VAL_TOKEN + r")"
    r"(?=:[^@\s/]+@[A-Za-z0-9._\-\[]|@[A-Za-z0-9._\-\[])"
)

# 2. Составные ключи «ключ=значение» (через разделитель, без учета регистра), camelCase (с учетом регистра) и X-заголовки
_R2_DELIM_RX = re.compile(
    r"(?<![A-Za-z0-9_.\-])"
    r"(?P<key>[A-Za-z][A-Za-z0-9_.\-]{0,40}[_\-.](?:user|username|user[_\-]name|login|user[_\-]?id|account|acct|actor|operator))"
    r"(?P<gap>[\"'`]?[ \t]*[:=][ \t]*[\"'`]?)"
    r"(?P<val>" + _VAL_TOKEN + r")" + _VAL_END,
    re.IGNORECASE,
)
_R2_CAMEL_RX = re.compile(
    r"(?<![A-Za-z0-9_.\-])"
    r"(?P<key>[a-z][a-z0-9]{1,24}(?:User|Username|UserName|Login|UserId|Account|Actor|Operator))"
    r"(?P<gap>[\"'`]?[ \t]*[:=][ \t]*[\"'`]?)"
    r"(?P<val>" + _VAL_TOKEN + r")" + _VAL_END
)
_R2_HTTP_HDR_RX = re.compile(
    r"(?i)(?:^|(?<=[\n\r]))[ \t]*(?:X-[A-Za-z0-9\-]*(?:Actor|Caller|Operator|Owner|Sender|Identity|Principal|Subject)(?:-Id)?|"
    r"Remote-User|Auth-User)[ \t]*:[ \t]*['\"]?"
    r"(?P<val>" + _VAL_TOKEN + r")" + _VAL_END
)
_R2_BAD_KEY_PARTS = frozenset({
    "max", "min", "num", "count", "total", "multi", "per", "end", "is", "has", "allow", "enable", "disable",
    "require", "create", "delete", "drop", "add", "set", "get", "list", "check", "sync",
    "type", "role", "group", "mode", "status", "state", "flag", "path", "dir", "file", "url", "uri", "host",
    "port", "timeout", "limit", "quota", "pool", "size", "len", "length", "format", "regex", "pattern",
})
_R2_STRICT_SUF = re.compile(r"(?i)(?:user|username|user[_\-]name|login|user[_\-]?id)$")

# 3. Отдельные технические ключи учетной записи, которых нет в базовом правиле ЛОГИН, и cn=/uid= в LDAP и сертификатах
_R3_KEYS = (
    r"actor|operator|committer|pusher|deployer|maintainer|pguser|pg_user|runas|run_as|runAsUser|"
    r"service_account|serviceAccount|serviceAccountName|userPrincipalName|"
    r"triggered_by|created_by|updated_by|merged_by|approved_by|executed_by|performed_by|"
    r"initiated_by|requested_by|impersonated_by|signed_by|authored_by|pushed_by|deployed_by|"
    r"remote_user|auth_user|basic_auth_user|auth_username|user_handle|login_handle|acct_name|account_name"
)
_R3_KV_RX = re.compile(
    r"(?i)(?<![A-Za-z0-9_.\-])(?P<key>" + _R3_KEYS + r")(?![A-Za-z0-9_.\-])"
    r"(?P<gap>[\"'`]?[ \t]*[:=][ \t]*[\"'`]?)"
    r"(?P<val>" + _VAL_TOKEN + r")" + _VAL_END
)
_R3_CN_RX = re.compile(
    r"(?i)(?<![A-Za-z0-9_.\-])(?:cn|uid)=(?P<val>" + _VAL_TOKEN + r")" + _VAL_END
)

# 4. Формат журналов NCSA Common / Combined (Apache, Nginx, HAProxy, с префиксом контейнера или syslog)
_R4_CLF_RX = re.compile(
    r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}[ \t]+-[ \t]+"
    r"(?P<val>" + _VAL_TOKEN + r")"
    r"(?=[ \t]+\[\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2})"
)

# 5. Флаги аутентификации в командной строке
_R5_LONG_RX = re.compile(
    r"(?:^|(?<=[\s;|&(]))--(?:user|username|login|account)(?:=|[ \t]+)['\"]?"
    r"(?P<val>" + _VAL_TOKEN + r")"
    r"(?=(?::[^\s\"']+)?(?:[\s\"';|&)]|$))"
)
_R5_SHORT_COLON_RX = re.compile(
    r"(?:^|(?<=[\s;|&(]))-[uU][ \t]+['\"]?"
    r"(?P<val>" + _VAL_TOKEN + r")"
    r"(?=:[^\s\"']+(?:[\s\"';|&)]|$))"
)
_R5_SHORT_TOOL_RX = re.compile(
    r"(?:^|(?<=[\s;|&(]))-[uU][ \t]+['\"]?"
    r"(?P<val>" + _VAL_TOKEN + r")"
    r"(?=(?:[\s\"';|&)]|$))"
)
_R5_CLI_TOOLS = re.compile(
    r"(?i)(?:^|[\s;|&(/])(?:curl|docker|podman|skopeo|helm|mysql|mysqldump|psql|pg_dump|pg_restore|"
    r"createdb|dropdb|sudo|su|mongo|mongosh|smbclient|ldapsearch|ldapmodify|htpasswd|redis-cli|"
    r"wget|sftp|lftp|ftp|svn|ansible|kubectl|oc|vault|kinit|usermod|passwd|chown|id|login|registry|"
    r"npm|pip|twine|poetry|mvn|gradle|gh|glab|http|ab|wrk)\b"
)

# 6. Фразы OpenSSH, PAM, sudo, su, команд SSH и аудита CI
_R6_SSHD_RX = re.compile(
    r"(?:Accepted[ \t]+(?:publickey|password|keyboard-interactive(?:/pam)?|gssapi-with-mic)[ \t]+for[ \t]+|"
    r"Failed[ \t]+(?:password|publickey|none)[ \t]+for[ \t]+(?:invalid[ \t]+user[ \t]+)?|"
    r"Postponed[ \t]+(?:publickey|keyboard-interactive(?:/pam)?)[ \t]+for[ \t]+(?:invalid[ \t]+user[ \t]+)?|"
    r"Invalid[ \t]+user[ \t]+|"
    r"(?:Connection[ \t]+closed|Disconnected)[ \t]+(?:by|from)[ \t]+(?:authenticating[ \t]+|invalid[ \t]+)?user[ \t]+|"
    r"session[ \t]+(?:opened|closed)[ \t]+for[ \t]+user[ \t]+)"
    r"(?P<val>" + _VAL_TOKEN + r")"
    r"(?=[ \t]+(?:from\b|by\b|port\b|\(uid=|\d|\[)|[\s,;]|$)"
)
_R6_SUDO_RX = re.compile(
    r"\bsudo:[ \t]+(?P<val>" + _VAL_TOKEN + r")[ \t]*:[ \t]*TTY="
)
_R6_PAM_RUSER_RX = re.compile(
    r"\bpam_[a-z0-9_]+\([^)\n]+\):[^\n]{0,160}\bruser=(?P<val>" + _VAL_TOKEN + r")" + _VAL_END
)
_R6_SU_TO_RX = re.compile(
    r"\bsu(?:\[\d+\])?:[ \t]*\(to[ \t]+(?P<val>" + _VAL_TOKEN + r")\)"
)
_R6_SSH_CMD_RX = re.compile(
    r"(?i)(?:^|[\s;|&(])(?:ssh|scp|sftp|rsync)[ \t]+(?:-[A-Za-z0-9]+(?:[ \t]+[^\s@]+)?[ \t]+)*"
    r"(?P<val>" + _VAL_TOKEN + r")"
    r"(?=@(?:(?:\d{1,3}\.){3}\d{1,3}|[A-Za-z0-9][A-Za-z0-9.\-]*))"
)
_R6_ACTION_BY_RX = re.compile(
    r"(?i)\b(?:triggered|pushed|merged|deployed|approved|authored|committed|initiated|executed|performed|"
    r"impersonated|submitted)[ \t]+by[ \t]+['\"`]?"
    r"(?P<val>" + _VAL_TOKEN + r")" + _VAL_END
)
_R6_AUTH_AS_RX = re.compile(
    r"(?i)\b(?:logged[ \t]+in|signed[ \t]+in|authenticated|connected|running|acting|impersonating)[ \t]+as[ \t]+['\"`]?"
    r"(?P<val>" + _VAL_TOKEN + r")" + _VAL_END
)


def _login_val_ok(v: str, *, require_mark: bool = False, require_lower: bool = False) -> bool:
    if not (3 <= len(v) <= 40):
        return False
    if not _HAS_LAT.search(v) or _HAS_CYR.search(v):
        return False
    if v.isdigit():
        return False
    if require_lower and not v.islower():
        return False
    low = v.lower()
    if low in _STOP_WORDS:
        return False
    if _PLACEHOLDER_RE.match(v):
        return False
    if v.isalpha() and (v.isupper() or (v[0].isupper() and v[1:].islower())):
        return False
    if v.isupper() and "_" in v:
        return False
    if _EXT_RE.search(v) or _DOMAIN_TLD_RE.search(v):
        return False
    if v.startswith((".", "-", "_")) or v.endswith((".", "-", "_")):
        return False
    if ".." in v or "--" in v or "__" in v:
        return False
    if _VERSION_RE.match(low):
        return False
    if _HEX_HASH_RE.match(low) and re.search(r"\d", low):
        return False
    if require_mark and not _STRICT_HANDLE_MARK.search(v):
        return False
    return True


def _unpack(span) -> tuple[int, int, str]:
    if isinstance(span, (tuple, list)):
        return int(span[0]), int(span[1]), str(span[2])
    return int(span.start), int(span.end), str(span.type)


def _make_span(sample, s: int, e: int, typ: str):
    if sample is None or isinstance(sample, tuple):
        if sample is not None and len(sample) >= 5:
            return (s, e, typ, 0.88, "tc3:login_fn")
        return (s, e, typ)
    if isinstance(sample, list):
        if len(sample) >= 5:
            return [s, e, typ, 0.88, "tc3:login_fn"]
        return [s, e, typ]
    cls = type(sample)
    try:
        return cls(s, e, typ)
    except TypeError:
        return (s, e, typ)


def _overlaps(s: int, e: int, intervals: list[tuple[int, int]]) -> bool:
    for a, b in intervals:
        if a < e and s < b:
            return True
    return False


def _collect_candidates(text: str) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    n = len(text)

    # 1. Пользователь в DSN / URI (userinfo)
    if "://" in text and "@" in text:
        for m in _R1_DSN_RX.finditer(text):
            v = m.group("val")
            if _login_val_ok(v, require_mark=False):
                out.append((m.start("val"), m.end("val")))

    # 2. Составные ключи (через разделитель, camelCase, HTTP-заголовки с именем пользователя)
    if ":" in text or "=" in text:
        for rx in (_R2_DELIM_RX, _R2_CAMEL_RX):
            for m in rx.finditer(text):
                if "\n" in m.group("gap"):
                    continue
                key = m.group("key")
                parts = [p.lower() for p in re.split(r"[_\-.]", key) if p]
                if len(parts) > 1 and any(p in _R2_BAD_KEY_PARTS for p in parts[:-1]):
                    continue
                v0, v1 = m.start("val"), m.end("val")
                if v0 > 0 and text[v0 - 1] in ("$", "{", "<", "%"):
                    continue
                if v1 < n and text[v1] in ("@", "/", "\\", "}", ">"):
                    continue
                req_mark = not bool(_R2_STRICT_SUF.search(key))
                if _login_val_ok(m.group("val"), require_mark=req_mark):
                    out.append((v0, v1))

        for m in _R2_HTTP_HDR_RX.finditer(text):
            v0, v1 = m.start("val"), m.end("val")
            if v0 > 0 and text[v0 - 1] in ("$", "{", "<", "%"):
                continue
            if v1 < n and text[v1] in ("@", "/", "\\"):
                continue
            if _login_val_ok(m.group("val"), require_mark=True):
                out.append((v0, v1))

        # 3. Отдельные технические ключи учетной записи и cn=/uid= в LDAP и сертификатах
        for m in _R3_KV_RX.finditer(text):
            v0, v1 = m.start("val"), m.end("val")
            if v0 > 0 and text[v0 - 1] in ("$", "{", "<", "%"):
                continue
            if v1 < n and text[v1] in ("@", "/", "\\"):
                continue
            if _login_val_ok(m.group("val"), require_mark=True):
                out.append((v0, v1))

        if "=" in text:
            for m in _R3_CN_RX.finditer(text):
                v0, v1 = m.start("val"), m.end("val")
                if _login_val_ok(m.group("val"), require_mark=True, require_lower=True):
                    out.append((v0, v1))

    # 4. Формат журналов NCSA Common / Combined
    if " - " in text and "[" in text:
        for m in _R4_CLF_RX.finditer(text):
            if _login_val_ok(m.group("val"), require_mark=False):
                out.append((m.start("val"), m.end("val")))

    # 5. Флаги аутентификации в командной строке
    if "-" in text:
        for rx, need_tool in ((_R5_LONG_RX, False), (_R5_SHORT_COLON_RX, False), (_R5_SHORT_TOOL_RX, True)):
            for m in rx.finditer(text):
                v0, v1 = m.start("val"), m.end("val")
                if v0 > 0 and text[v0 - 1] in ("$", "{", "<", "%"):
                    continue
                if v1 < n and text[v1] in ("@", "/", "\\"):
                    continue
                if need_tool:
                    ls = text.rfind("\n", 0, m.start()) + 1
                    if not _R5_CLI_TOOLS.search(text[ls:m.start()]):
                        continue
                if _login_val_ok(m.group("val"), require_mark=False):
                    out.append((v0, v1))

    # 6. Фразы OpenSSH, PAM, sudo, su, команд SSH и аудита CI
    for rx, req_mark, req_lower in (
        (_R6_SSHD_RX, False, False),
        (_R6_SUDO_RX, False, False),
        (_R6_PAM_RUSER_RX, False, False),
        (_R6_SU_TO_RX, False, False),
        (_R6_SSH_CMD_RX, False, False),
        (_R6_ACTION_BY_RX, True, True),
        (_R6_AUTH_AS_RX, True, True),
    ):
        for m in rx.finditer(text):
            v0, v1 = m.start("val"), m.end("val")
            if v0 > 0 and text[v0 - 1] in ("$", "{", "<", "%"):
                continue
            if _login_val_ok(m.group("val"), require_mark=req_mark, require_lower=req_lower):
                out.append((v0, v1))

    return out


def apply(
    text: str,
    spans: Iterable[tuple[int, int, str]],
) -> list[tuple[int, int, str]]:
    """Добавляет пропущенные технические `ЛОГИН` только на полностью свободные интервалы."""
    orig = list(spans)
    if not text:
        return orig
    sample = orig[0] if orig else None
    occupied: list[tuple[int, int]] = []
    for sp in orig:
        s, e, _ = _unpack(sp)
        occupied.append((s, e))

    added = []
    n = len(text)
    for v0, v1 in _collect_candidates(text):
        if not (0 <= v0 < v1 <= n):
            continue
        if _overlaps(v0, v1, occupied):
            continue
        occupied.append((v0, v1))
        added.append(_make_span(sample, v0, v1, TARGET))

    if not added:
        return orig
    out = orig + added
    out.sort(key=lambda sp: (_unpack(sp)[0], _unpack(sp)[1], _unpack(sp)[2]))
    return out

# --- Паспорт правила для реестра группы tc3 ---
RULE_ID: str = 'tc3_login_fn'
GROUP: str = "tc3"
STAGE: str = "TC3"
STAGE_STEP: int = 1
ORDER_IDX: int = 63
ENV_FLAG: str = 'PII_TC3_LOGIN_FN'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = 'e4df5519deb40848a4b3e3340f89fa0e65510fc35480cb981acd4fba0efdd640'
AFFECTED_TYPES: tuple[str, ...] = ('ЛОГИН',)
VENDORED_DEPS: tuple[tuple[str, str], ...] = ()
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'tc3:tc3_login_fn'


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

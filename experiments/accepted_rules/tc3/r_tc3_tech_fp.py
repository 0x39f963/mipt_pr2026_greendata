"""Правило TECH-FP группы tc3: снимает ложные ответы ДОЛЖНОСТЬ, ОРГАНИЗАЦИЯ, COOKIE,
ПАРОЛЬ и ТОКЕН внутри технических окон (журналы, конфигурации, код).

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
"""TECH-FP: детерминированные фильтры ложных ответов в технических окнах.

Автономный шаг постобработки на стандартной библиотеке `apply(text, spans) -> spans`.
Только снимает ложные ответы пяти целевых классов:
  - ДОЛЖНОСТЬ (J1-J3)
  - ОРГАНИЗАЦИЯ (O1-O4)
  - COOKIE (C1, C3)
  - ПАРОЛЬ (P1-P7)
  - ТОКЕН (K1-K5)

Ответы остальных 46 типов никогда не добавляются, не меняются, не перетипизируются и не снимаются.
Признак технического окна (`WIN_LINES`, `tech_line`, `looks_technical`) дословно скопирован
из общей проверки журнальных окон.
"""

import re
from typing import Iterable

TARGET_TYPES = frozenset({'ДОЛЖНОСТЬ', 'ОРГАНИЗАЦИЯ', 'COOKIE', 'ПАРОЛЬ', 'ТОКЕН'})

# ---------- Признак технического окна (дословная копия общей проверки журнальных окон) ----------
WIN_LINES = 3
_TS_LINE = re.compile(
    r'^\W{0,3}(\d{2,4}[-./]\d{1,2}[-./]\d{1,4}|\d{1,2}:\d{2}:\d{2}|\d{9,13}\b|[A-Z][a-z]{2} +\d{1,2} )'
)
_LEVEL = re.compile(r'\b(INFO|WARN|WARNING|ERROR|DEBUG|TRACE|FATAL|CRITICAL)\b')
_KV = re.compile(r'\w[\w.-]*[=:][^\s=:]')
_JSONK = re.compile(r'"[\w.-]+"\s*:')
_CODE = re.compile(r'[{}\[\]();=<>/\\|`$_]')
_RU_WORD = re.compile(r'[а-я\u0451]{3}', re.I)


def tech_line(ln: str) -> bool:
    st = ln.lstrip()
    if _TS_LINE.search(ln) or _LEVEL.search(ln) or len(_KV.findall(ln)) >= 2:
        return True
    if st[:1] in ('{', '[', '"', '<') or _JSONK.search(ln):
        return True
    return len(_CODE.findall(ln)) >= 3 and not _RU_WORD.search(ln)


def _window_lines(text: str, a: int, b: int) -> list[str]:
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
    return [x for x in lines if x.strip()]


def looks_technical(text: str, a: int, b: int) -> bool:
    lines = _window_lines(text, a, b)
    if len(lines) < 2:
        return False
    return 2 * sum(map(tech_line, lines)) >= len(lines)


def _line_parts(text: str, a: int, b: int) -> tuple[str, str, str]:
    ls = text.rfind('\n', 0, a) + 1
    le = text.find('\n', b)
    if le < 0:
        le = len(text)
    return text[ls:le], text[ls:a], text[b:le]


# ---------- Общие регулярные выражения ----------
_CYR = re.compile(r'[а-яА-Я\u0451\u0401]')
_CAMEL_IDENT = re.compile(r'^[A-Za-z][A-Za-z0-9_.-]*$')
_CAMEL_TRANS = re.compile(r'[a-z][A-Z]')
_ASSIGN_RIGHT = re.compile(r'\s*[:=]')
_WS = re.compile(r'\s')

# ---------- ДОЛЖНОСТЬ (J1-J3) ----------
_HR_CARD_CUE = re.compile(
    r'(?i)(?:должност|професси|позици|специальност|ваканси|резюме|анкета|'
    r'трудов|оклад|зарплат|сотрудник|фио|ф\.и\.о\.|дата\s+рождения|паспорт|снилс|инн|стаж|образование)'
)


def drop_j1_lat_in_tech(text: str, a: int, b: int) -> bool:
    """J1: ДОЛЖНОСТЬ без кириллицы (латиница, ASCII, код) внутри технического окна."""
    if not looks_technical(text, a, b):
        return False
    return _CYR.search(text[a:b]) is None


def drop_j2_speaker_or_delim_in_tech(text: str, a: int, b: int) -> bool:
    """J2: ДОЛЖНОСТЬ в начале строки как имя говорящего или поля перед ':' либо в [...], |...|, <...> в техническом окне."""
    if not looks_technical(text, a, b):
        return False
    _, left, right = _line_parts(text, a, b)
    if left.strip() == '' and right.startswith(':'):
        return True
    if a > 0 and b < len(text):
        l1, r1 = text[a - 1], text[b]
        if (l1 == '[' and r1 == ']') or (l1 == '|' and r1 == '|') or (l1 == '<' and r1 == '>'):
            return True
    return False


def drop_j3_cyr_log_window(text: str, a: int, b: int) -> bool:
    """J3: ДОЛЖНОСТЬ на кириллице в техническом окне журнала или конфигурации (не JSON и не XML) без кадровых подсказок."""
    lines = _window_lines(text, a, b)
    if len(lines) < 2 or 2 * sum(map(tech_line, lines)) < len(lines):
        return False
    win = '\n'.join(lines)
    if _HR_CARD_CUE.search(win):
        return False
    if any(_JSONK.search(ln) or ln.lstrip().startswith(('{', '<')) for ln in lines):
        return False
    return any(
        _TS_LINE.search(ln) or _LEVEL.search(ln) or (tech_line(ln) and not _RU_WORD.search(ln))
        for ln in lines
    )


# ---------- ОРГАНИЗАЦИЯ (O1-O4) ----------
_LEGAL_OPF = re.compile(
    r'\b(?:ООО|ОАО|ЗАО|ПАО|НАО|АО|ИП|ГУП|МУП|ФГУП|ФГБУ|ГБУ|АНО|НКО|LLC|Inc|Ltd|Corp|GmbH)\b'
)
_HTTP_HDR_STYLE = re.compile(r'^[A-Z][A-Za-z0-9]*(?:-[A-Z][A-Za-z0-9]*)+$')
_UPPER_SHORT_CODE = re.compile(r'^[A-Z0-9_]{2,12}$')
_ORG_CUE_LEFT = re.compile(r'(?i)(?:компани|организац|предприяти|банк|company|org|vendor|issuer)\b')
_CODE_SYM_ORG = re.compile(r'[_/\\]')


def drop_o1_camel_in_tech(text: str, a: int, b: int) -> bool:
    """O1: идентификатор кода или класса в CamelCase на латинице, размеченный как ОРГАНИЗАЦИЯ, в техническом окне."""
    if not looks_technical(text, a, b):
        return False
    v = text[a:b]
    return _CAMEL_IDENT.match(v) is not None and _CAMEL_TRANS.search(v) is not None


def drop_o2_before_assign_in_tech(text: str, a: int, b: int) -> bool:
    """O2: имя ключа или заголовка прямо перед ':' или '=' (без ОПФ) в техническом окне."""
    if not looks_technical(text, a, b):
        return False
    v = text[a:b]
    _, _, right = _line_parts(text, a, b)
    return _ASSIGN_RIGHT.match(right) is not None and _LEGAL_OPF.search(v) is None


def drop_o3_code_delim_in_tech(text: str, a: int, b: int) -> bool:
    """O3: токен без кириллицы из кода, пути или заголовка, размеченный как ОРГАНИЗАЦИЯ, в техническом окне."""
    if not looks_technical(text, a, b):
        return False
    v = text[a:b]
    if _CYR.search(v):
        return False
    l1 = text[a - 1] if a > 0 else ''
    r1 = text[b] if b < len(text) else ''
    if l1 in './_\\|[-@' or r1 in './_\\|]=':
        return True
    if _CODE_SYM_ORG.search(v) is not None:
        return True
    return _HTTP_HDR_STYLE.match(v) is not None


def drop_o4_upper_short_in_tech(text: str, a: int, b: int) -> bool:
    """O4: короткий код или протокол ПРОПИСНЫМИ ASCII (2-12 знаков) без признаков организации в техническом окне."""
    if not looks_technical(text, a, b):
        return False
    v = text[a:b]
    if _UPPER_SHORT_CODE.match(v) is None:
        return False
    _, left, _ = _line_parts(text, a, b)
    return _ORG_CUE_LEFT.search(left[-40:]) is None


# ---------- COOKIE (C1, C3) ----------
_COOKIE_CUE = re.compile(r'(?i)(?:set-)?cookie|кук')
_RFC_RIGHT = re.compile(r'(?i);\s*(?:path|domain|expires|max-age|samesite|httponly|secure)')
_UPPER_ENV_KEY = re.compile(r'^[A-Z][A-Z0-9_]{2,}$')


def _has_cookie_context(text: str, a: int, b: int) -> bool:
    _, left, right = _line_parts(text, a, b)
    return bool(_COOKIE_CUE.search(left) or _RFC_RIGHT.search(right))


def drop_c1_mid_ident_nocue(text: str, a: int, b: int) -> bool:
    """C1: COOKIE начинается с середины идентификатора или после '%', а заголовка Cookie и атрибутов RFC нет."""
    if a == 0:
        return False
    c = text[a - 1]
    if not (c.isalnum() or c in '_.-%'):
        return False
    return not _has_cookie_context(text, a, b)


def drop_c3_env_upper_nocue(text: str, a: int, b: int) -> bool:
    """C3: присваивание переменной окружения UPPER_SNAKE=value без заголовка Cookie и атрибутов RFC."""
    k, eq, _ = text[a:b].partition('=')
    if not eq or '_' not in k or _UPPER_ENV_KEY.match(k) is None:
        return False
    return not _has_cookie_context(text, a, b)


# ---------- ПАРОЛЬ (P1-P7) ----------
_PASS_CUE = re.compile(r'(?i)(?:pass(?:word|wd|phrase)?|pwd|парол\w*|secret|секрет|pin|пин|cred\w*)')
_CAP_EN_WORD = re.compile(r'^[A-Z][a-z]{1,25}$')
_LOWER_KEBAB_ANY = re.compile(r'^[a-z0-9-]+$')
_LOWER_KEBAB_SEG = re.compile(r'^[a-z]{2,}(?:-[a-z0-9]+)+-?$')
_KV_PAIR_VAL = re.compile(r'^[A-Za-z_][A-Za-z0-9_.-]*=[^\s=]+$')
_ENV_PASS_PREFIX = re.compile(r'(?i)^(?:PASS|PWD|SECRET)')
_PATH_OR_DATE = re.compile(
    r'^(?:[./~]?[a-z0-9_.-]+(?:/[a-z0-9_.-]+)+|\d{2,4}/\d{1,2}(?:/\d{2,4})?|\d{1,4}/[a-z]+)$'
)
_NONSECRET_KV = re.compile(
    r'(?i)(?:^|[\s,;{("`\'\[])(?:'
    r'region|zone|az|env|environment|stage|tier|cluster|namespace|ns|pod|node|host|hostname|'
    r'server|upstream|backend|target|service|svc|app|application|component|module|container|'
    r'image|tag|branch|ref|commit|build|release|version|ver|job|run|step|workflow|pipeline|'
    r'worker|pool|queue|topic|channel|bucket|index|table|schema|db|database|instance|profile|'
    r'role|group|team|project|tenant|org|model|device|iface|interface|net|network|vpc|subnet|'
    r'route|path|dir|file|name|id|req_?id|request_?id|trace_?id|span_?id|corr\w*_id|client_?id|'
    r'app_?id|service_?id|node_?id|pod_?id|host_?id|cluster_?id|build_?id|job_?id|run_?id|'
    r'task_?id|order_?id|tx_?id|txn_?id|batch_?id|event_?id|msg_?id|message_?id|session|mode|'
    r'type|kind|class|level|status|state|code|lang|locale|format|charset|encoding|codec|'
    r'cipher|proto|protocol|scheme|method|action|op|operation|cmd|command|flag|opt|option|'
    r'arg|param|key_?id|kid|alias|label|source|src|dest|dst|origin|from|to|via|upstream_?addr|'
    r'server_?name|proxy|ingress|egress|gateway|router|lb|cdn|cache|redis|kafka|mongo|postgres|'
    r'mysql|elastic|kibana|grafana|prom|vault|consul|nomad|k8s|helm|argocd|gitlab|github|'
    r'jenkins|docker'
    r')\s*[:=]\s*["\'`]?$'
)


def drop_p1_capword_in_tech(text: str, a: int, b: int) -> bool:
    """P1: одно английское слово с заглавной буквы (Failed, Error, Invalid) в техническом окне без подсказки пароля."""
    if not looks_technical(text, a, b):
        return False
    v = text[a:b]
    return _CAP_EN_WORD.match(v) is not None and _PASS_CUE.search(text[max(0, a - 35):a]) is None


def drop_p2_mid_hyphen_slice(text: str, a: int, b: int) -> bool:
    """P2: кусок строчного идентификатора через дефис, разрезанный посередине по '-', без подсказки пароля слева."""
    v = text[a:b]
    if _LOWER_KEBAB_ANY.match(v) is None:
        return False
    _, left, _ = _line_parts(text, a, b)
    if _PASS_CUE.search(left):
        return False
    if a >= 2 and text[a - 1] == '-' and text[a - 2].isalnum():
        return True
    if v.endswith('-') and b < len(text) and text[b].isalnum():
        return True
    return False


def drop_p3_kebab_nonsecret_kv(text: str, a: int, b: int) -> bool:
    """P3: строчный идентификатор kebab-case после явно несекретного ключа или в (...) внутри технического окна."""
    v = text[a:b]
    if _LOWER_KEBAB_SEG.match(v) is None:
        return False
    _, left, right = _line_parts(text, a, b)
    if _PASS_CUE.search(left):
        return False
    if _NONSECRET_KV.search(left):
        return True
    return looks_technical(text, a, b) and left.endswith('(') and right.startswith(')')


def drop_p4_kv_assignment(text: str, a: int, b: int) -> bool:
    """P4: целое присваивание key=value, размеченное как ПАРОЛЬ, в технической строке или окне либо UPPER_SNAKE=val в начале строки."""
    v = text[a:b]
    if _KV_PAIR_VAL.match(v) is None:
        return False
    ln, left, _ = _line_parts(text, a, b)
    if _PASS_CUE.search(left[-35:]):
        return False
    if looks_technical(text, a, b) or tech_line(ln):
        return True
    k = v.partition('=')[0]
    return left.strip() == '' and _UPPER_ENV_KEY.match(k) is not None and _ENV_PASS_PREFIX.match(k) is None


def drop_p5_space_in_tech(text: str, a: int, b: int) -> bool:
    """P5: пробел внутри ответа ПАРОЛЬ в техническом окне."""
    return looks_technical(text, a, b) and _WS.search(text[a:b]) is not None


def drop_p6_path_in_tech(text: str, a: int, b: int) -> bool:
    """P6: путь в файловой системе или дата через слэш, размеченные как ПАРОЛЬ, в техническом окне."""
    return looks_technical(text, a, b) and _PATH_OR_DATE.match(text[a:b]) is not None


def drop_p7_unmatched_bracket(text: str, a: int, b: int) -> bool:
    """P7: непарная открывающая '[' или '{' прямо перед закрывающей ']' или '}' (кусок INI или шаблона)."""
    v = text[a:b]
    if b >= len(text):
        return False
    if v.startswith('[') and ']' not in v and text[b] == ']':
        return True
    if v.startswith('{') and '}' not in v and text[b] == '}':
        return True
    return False


# ---------- ТОКЕН (K1-K5) ----------
_TOK_AUTH_PREFIX = re.compile(r'(?i)^(?:Bearer|Token|Basic|Digest|ApiKey|API-Key|Key|JWT|OAuth)\s+')
_TOK_KEY_LEFT = re.compile(
    r'(?i)(?:token|bearer|api[_-]?key|secret|auth\w*|access[_-]?key|private[_-]?key|'
    r'signing[_-]?key|jwt|токен|ключ|секрет)'
)
_CLI_FLAG_VAL = re.compile(r'^[A-Za-z0-9_-]+\s+\S+$')
_PURE_LAT_ALPHA = re.compile(r'^[A-Za-z]+$')


def drop_k1_space_nonauth(text: str, a: int, b: int) -> bool:
    """K1: пробел внутри ТОКЕН (кроме префикса схемы авторизации и '=val' после ключа токена) в технической строке или команде."""
    v = text[a:b]
    if _WS.search(v) is None or _TOK_AUTH_PREFIX.match(v) is not None:
        return False
    ln, left, _ = _line_parts(text, a, b)
    l1 = text[a - 1] if a > 0 else ''
    if l1 == '=' and _TOK_KEY_LEFT.search(left[-60:]) is not None:
        return False
    if looks_technical(text, a, b) or tech_line(ln):
        return True
    return l1 == '-' and _CLI_FLAG_VAL.match(v) is not None


def drop_k2_before_assign_in_tech(text: str, a: int, b: int) -> bool:
    """K2: сразу после ТОКЕН идет ':' или '=' (это имя заголовка, ключа или схемы) в техническом окне."""
    if not looks_technical(text, a, b):
        return False
    return _ASSIGN_RIGHT.match(text[b:min(len(text), b + 4)]) is not None


def drop_k3_camel_nodig_in_tech(text: str, a: int, b: int) -> bool:
    """K3: буквенный идентификатор CamelCase без цифр (например, HttpResponse) в техническом окне."""
    if not looks_technical(text, a, b):
        return False
    v = text[a:b]
    return _PURE_LAT_ALPHA.match(v) is not None and _CAMEL_TRANS.search(v) is not None


def drop_k4_path_or_dot_in_tech(text: str, a: int, b: int) -> bool:
    """K4: часть пути, версии или URL (после '/' или '.' либо с '/' без подсказки токена) в техническом окне."""
    if not looks_technical(text, a, b):
        return False
    l1 = text[a - 1] if a > 0 else ''
    if l1 in ('/', '.'):
        return True
    v = text[a:b]
    if '/' in v:
        _, left, _ = _line_parts(text, a, b)
        return _TOK_KEY_LEFT.search(left[-60:]) is None
    return False


def drop_k5_mid_digit_or_plus_in_tech(text: str, a: int, b: int) -> bool:
    """K5: кусок из середины токена рядом с цифрой или '+' (фрагмент Base64, сертификата, UUID) без подсказки токена в техническом окне."""
    if not looks_technical(text, a, b):
        return False
    v = text[a:b]
    l1 = text[a - 1] if a > 0 else ''
    r1 = text[b] if b < len(text) else ''
    _, left, _ = _line_parts(text, a, b)
    if _TOK_KEY_LEFT.search(left[-60:]) is not None:
        return False
    if (l1.isdigit() and v[0].isalnum()) or (r1.isdigit() and v[-1].isalnum()):
        return True
    return l1 == '+' or r1 == '+'


# ---------- Реестр фильтров и применение ----------
RULES: dict[str, tuple[str, object]] = {
    'J1': ('ДОЛЖНОСТЬ', drop_j1_lat_in_tech),
    'J2': ('ДОЛЖНОСТЬ', drop_j2_speaker_or_delim_in_tech),
    'J3': ('ДОЛЖНОСТЬ', drop_j3_cyr_log_window),
    'O1': ('ОРГАНИЗАЦИЯ', drop_o1_camel_in_tech),
    'O2': ('ОРГАНИЗАЦИЯ', drop_o2_before_assign_in_tech),
    'O3': ('ОРГАНИЗАЦИЯ', drop_o3_code_delim_in_tech),
    'O4': ('ОРГАНИЗАЦИЯ', drop_o4_upper_short_in_tech),
    'C1': ('COOKIE', drop_c1_mid_ident_nocue),
    'C3': ('COOKIE', drop_c3_env_upper_nocue),
    'P1': ('ПАРОЛЬ', drop_p1_capword_in_tech),
    'P2': ('ПАРОЛЬ', drop_p2_mid_hyphen_slice),
    'P3': ('ПАРОЛЬ', drop_p3_kebab_nonsecret_kv),
    'P4': ('ПАРОЛЬ', drop_p4_kv_assignment),
    'P5': ('ПАРОЛЬ', drop_p5_space_in_tech),
    'P6': ('ПАРОЛЬ', drop_p6_path_in_tech),
    'P7': ('ПАРОЛЬ', drop_p7_unmatched_bracket),
    'K1': ('ТОКЕН', drop_k1_space_nonauth),
    'K2': ('ТОКЕН', drop_k2_before_assign_in_tech),
    'K3': ('ТОКЕН', drop_k3_camel_nodig_in_tech),
    'K4': ('ТОКЕН', drop_k4_path_or_dot_in_tech),
    'K5': ('ТОКЕН', drop_k5_mid_digit_or_plus_in_tech),
}
DEFAULT_RULES: tuple[str, ...] = tuple(RULES.keys())


def _bounds(s) -> tuple[int, int, str]:
    if isinstance(s, (tuple, list)):
        return int(s[0]), int(s[1]), str(s[2])
    return int(s.start), int(s.end), str(s.type)


def apply(text: str, spans: list, *, enabled: Iterable[str] | None = None) -> list:
    """Снимает ложные ответы пяти целевых классов в технических окнах; остальные 46 классов не трогает."""
    if not text or not spans:
        return list(spans)
    active_names = DEFAULT_RULES if enabled is None else tuple(enabled)
    by_type: dict[str, list] = {}
    for name in active_names:
        t, fn = RULES[name]
        by_type.setdefault(t, []).append(fn)

    n = len(text)
    out = []
    for s in spans:
        a, b, t = _bounds(s)
        fns = by_type.get(t)
        if fns and 0 <= a < b <= n and any(fn(text, a, b) for fn in fns):
            continue
        out.append(s)
    return out

# --- Паспорт правила для реестра группы tc3 ---
RULE_ID: str = 'tc3_tech_fp'
GROUP: str = "tc3"
STAGE: str = "TC3"
STAGE_STEP: int = 2
ORDER_IDX: int = 64
ENV_FLAG: str = 'PII_TC3_TECH_FP'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = 'a6344399f0aa1ebffc537c1d6c8ae2104d6aaec8786d7b995b3c3348947b8dfe'
AFFECTED_TYPES: tuple[str, ...] = ('ДОЛЖНОСТЬ', 'ОРГАНИЗАЦИЯ', 'COOKIE', 'ПАРОЛЬ', 'ТОКЕН')
VENDORED_DEPS: tuple[tuple[str, str], ...] = ()
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'tc3:tc3_tech_fp'


def apply_spans(
    text: str,
    spans: Sequence[Span | tuple[int, int, str]],
    *,
    enabled: Iterable[str] | None = None,
) -> list[Span]:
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

    raw_out = apply(text, triplets, enabled=enabled)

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

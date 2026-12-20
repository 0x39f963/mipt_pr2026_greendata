"""Правило для поля IP (адрес IPv4 или IPv6).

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
"""Правило последнего шага для класса IP.

Чистая логика на стандартной библиотеке Python (ipaddress, re), без моделей, сети и
подгонки под отдельные документы. Выводится напрямую из RFC 791/4291/4632/6890/950,
SemVer 2.0, правил границ из описания разметки и точечного исправления бага границы слова в
базовом детекторе pii/rules/network.py (шаблон VERSION).

Сигнатура: apply(text: str, spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]
"""
import ipaddress
import re

_NORMALIZE = str.maketrans({
    **dict.fromkeys('\u00a0\u202f\u205f' + ''.join(map(chr, range(0x2002, 0x200b))), ' '),
    **dict.fromkeys('\u2011\u2013\u2212', '-'),
})

_IP4 = r'(?:\d{1,3}\.){3}\d{1,3}'
_IP_RE = re.compile(
    rf'(?<![\w.])(?<!::)(?:{_IP4}|(?=[a-f\d:]{{0,4}}:)'
    rf'[a-f\d:]{{1,38}}:{_IP4}|[a-f\d:]{{2,39}}(?!:))(?!\w|\.\d)',
    re.I,
)
_IP_PREFIX = re.compile(r'(?<!\w)[a-f\d]+:\Z', re.I)

# В базовом правиле network.VERSION у (?:version|build|ver|app) нет границы слова (?<!\w),
# из-за чего ключи вроде "server: 192.168.1.1" или "server_ip=10.0.0.1" ложно блокируются.
_VERSION_ORIG = re.compile(r'(?:\w[\w.-]*/|(?:version|build|ver|app)[\w.-]{0,15}[=:] *)\Z', re.I)
_VERSION_FIXED = re.compile(r'(?:\w[\w.-]*/|(?<!\w)(?:version|build|ver|app)[\w.-]{0,15}[=:] *)\Z', re.I)

_SEP = r"""[\s"'«»:№#=.,*()–—-]"""
_NON_IP = re.compile(
    r'(?<!\w)(?:пп?\.|подп\.|ст\.|разд\.|пункт[ае]?|подпункт[ае]?|chrome|firefox|safari|edge|opera)'
    + _SEP + r'{0,12}\Z',
    re.I,
)
_SERVICE = re.compile(
    r'(?<!\w)(?:верси\w*(?: (?:по|программы|приложения|прошивки))?|сборк\w*|релиз\w*|v|ver|version|build|'
    r'(?:otp|sms|смс|одноразовый)(?:[ :.=–—-]{0,6}(?:код|пароль|pin|пин)(?:-код)?)?|код подтверждения)'
    + _SEP + r'{0,12}\Z',
    re.I,
)
_UUID = re.compile(r'(?<!\w)[a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12}(?!\w)', re.I)

_CIDR_RIGHT = re.compile(r'^/(\d{1,3})(?!\w)')
_SEMVER_RIGHT = re.compile(r'^-[a-zA-Z]')
_IP_LABEL_LEFT = re.compile(
    r'(?<!\w)(?:ip|ipv4|ipv6|host|addr|address|server|client|src|dst|адрес|хост|сервер)[\s:=_-]{0,10}\Z',
    re.I,
)
_GLUED_IP_RE = re.compile(rf'(?<!\w)(?:ip|ipv4)({_IP4})(?!\w|\.\d)', re.I)
_URL_SCHEME_BEFORE = re.compile(r'://\Z')


def _parse_ip(val: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(val)
    except ValueError:
        return None


def _is_reserved_subnet_mask_v4(ip: ipaddress.IPv4Address) -> bool:
    """Маска подсети IPv4 из зарезервированного класса E (240.0.0.0/4, без 255.255.255.255)."""
    n = int(ip)
    if n < 0xF0000000 or n == 0xFFFFFFFF:
        return False
    inv = (~n) & 0xFFFFFFFF
    return (inv & (inv + 1)) == 0


def _is_strict_cidr_network(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    val: str,
    right: str,
) -> bool:
    """Проверяет, является ли val + right строгим CIDR-префиксом сети (нулевые биты хоста)."""
    m = _CIDR_RIGHT.match(right)
    if not m:
        return False
    pref = int(m.group(1))
    max_pref = 32 if ip.version == 4 else 128
    if not (0 <= pref < max_pref):
        return False
    try:
        ipaddress.ip_network(f'{val}/{pref}', strict=True)
        return True
    except ValueError:
        return False


def _should_drop_ip(text: str, s: int, e: int) -> bool:
    """True, если спан IP невалиден по RFC или обозначает не адрес устройства."""
    if not (0 <= s < e <= len(text)):
        return True
    val = text[s:e]
    ip = _parse_ip(val)
    if ip is None:
        return True
    # 1. RFC 6890: неспецифицированный адрес (0.0.0.0, ::) не является адресом устройства.
    if ip.is_unspecified:
        return True
    # 2. RFC 4632 / 4291: строгий сетевой CIDR-блок (192.168.1.0/24, 0.0.0.0/0, 2001:db8::/32).
    if _is_strict_cidr_network(ip, val, text[e:e + 8]):
        return True
    if ip.version == 4:
        # 3. SemVer 2.0: пререлизный суффикс вида 1.2.3.4-rc1 / 1.2.3.4-alpha.
        if _SEMVER_RIGHT.match(text[e:e + 2]):
            return True
        # 4. RFC 950 / 6890: маска подсети (255.255.255.0 и т. п.) без явной подписи IP-адреса.
        if _is_reserved_subnet_mask_v4(ip):
            left = text[max(0, s - 48):s]
            if not _IP_LABEL_LEFT.search(left):
                return True
    else:
        # 5. Пути пространств имен Rust/C++ (a::b, add::face, dead::beef::) без единой цифры.
        if '::' in val and not any(ch.isdigit() for ch in val):
            return True
    return False


def apply(text: str, spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """Применяет правило последнего шага для типа IP. Входной список spans не мутируется."""
    if not text:
        return [(int(sp[0]), int(sp[1]), sp[2]) for sp in spans]

    # Шаг 1: удаляем невалидные и не-хостовые (CIDR-сеть, маска подсети, 0.0.0.0, SemVer, Rust ::) IP.
    kept: list[tuple[int, int, str]] = []
    for sp in spans:
        s, e, t = int(sp[0]), int(sp[1]), sp[2]
        if t == 'IP' and _should_drop_ip(text, s, e):
            continue
        kept.append((s, e, t))

    if '.' not in text and ':' not in text:
        return kept

    norm = text.translate(_NORMALIZE)
    uuid_spans = [m.span() for m in _UUID.finditer(norm)]

    def in_uuid(a: int, b: int) -> bool:
        return any(ua <= a and b <= ub for ua, ub in uuid_spans)

    to_remove: set[int] = set()
    to_add: list[tuple[int, int, str]] = []

    # Шаг 2: восстанавливаем валидные IP, потерянные из-за бага network.VERSION,
    # ложного срабатывания core.SERVICE на IPv6 или перехвата спанами ДОМ_КВАРТИРА / MAC.
    for m in _IP_RE.finditer(norm):
        ms, me = m.span()
        val = m.group(0)
        if val == '::' or (val.count(':') < 2 and '.' not in val):
            continue
        ip = _parse_ip(val)
        if ip is None or _should_drop_ip(text, ms, me) or in_uuid(ms, me):
            continue
        left = norm[max(0, ms - 96):ms]
        if _IP_PREFIX.search(left) or _NON_IP.search(left) or _VERSION_FIXED.search(left):
            continue

        ov_idx = [idx for idx, (ps, pe, _pt) in enumerate(kept) if ps < me and ms < pe]
        if ov_idx:
            if _SERVICE.search(left):
                continue
            ov_types = {kept[idx][2] for idx in ov_idx}
            all_inside = all(ms <= kept[idx][0] and kept[idx][1] <= me for idx in ov_idx)
            if all_inside and (
                (ip.version == 4 and ov_types == {'ДОМ_КВАРТИРА'})
                or (ip.version == 6 and ov_types == {'MAC'})
            ):
                to_remove.update(ov_idx)
                to_add.append((ms, me, 'IP'))
            continue

        # 2a. Восстановление IP, ложно отброшенных network.VERSION из-за отсутствия \b (server:, server_ip=).
        if _VERSION_ORIG.search(left) and not _SERVICE.search(left):
            to_add.append((ms, me, 'IP'))
            continue
        # 2b. Валидный IPv6 с двоеточиями не бывает номером версии ПО (core.SERVICE).
        if ip.version == 6 and _SERVICE.search(left):
            to_add.append((ms, me, 'IP'))

    # Шаг 3: слитная запись с подписью IP/IPv4 без пробела (например, IP192.168.1.15, IPv410.0.0.1).
    if '.' in text:
        for m in _GLUED_IP_RE.finditer(norm):
            ms, me = m.span(1)
            if _URL_SCHEME_BEFORE.search(norm[max(0, m.start() - 4):m.start()]):
                continue
            val = m.group(1)
            if _parse_ip(val) is None or _should_drop_ip(text, ms, me):
                continue
            if any(ps < me and ms < pe for ps, pe, _ in kept):
                continue
            if any(as_ < me and ms < ae for as_, ae, _ in to_add):
                continue
            to_add.append((ms, me, 'IP'))

    if not to_remove and not to_add:
        return kept

    out = [sp for idx, sp in enumerate(kept) if idx not in to_remove]
    out.extend(to_add)
    out.sort(key=lambda x: (x[0], x[1], x[2]))
    return out

# --- Параметры правила для реестра группы g5 ---
RULE_ID: str = 'ip'
GROUP: str = "g5"
STAGE: str = 'B20'
STAGE_STEP: int = 4
ORDER_IDX: int = 40
ENV_FLAG: str = 'PII_B20_IP'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = 'f2fa561edfa32011313e5c8caf6260df167a3b8fbc497a5f0b858670ca05de5c'
AFFECTED_TYPES: tuple[str, ...] = ('IP', 'ДОМ_КВАРТИРА', 'MAC')
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b20:ip'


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
        a_in, b_in, typ_in = int(sp.start), int(sp.end), str(sp.type)
        if not (0 <= a_in < b_in <= text_len):
            continue
        key = (a_in, b_in, typ_in)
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

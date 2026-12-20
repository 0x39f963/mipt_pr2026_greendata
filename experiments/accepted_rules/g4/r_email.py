"""Правило для поля EMAIL (адрес электронной почты).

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
"""Правило последнего шага для типа EMAIL (словесная запись «собака»/«точка», склеенные адреса, границы RFC 5322).

Только стандартная библиотека Python, без моделей, сети и подгонки под отдельные документы.
Интерфейс: apply(text: str, spans: list) -> list.
"""

import re

TARGET_TYPE = "EMAIL"

# Односимвольная нормализация пробелов (сохраняет смещения символов 1-в-1).
_NORMALIZE = str.maketrans({
    **dict.fromkeys("\u00a0\u202f\u205f" + "".join(map(chr, range(0x2002, 0x200b))), " "),
})

# Расширенный список общеупотребительных доменов верхнего уровня (латиница + русские словесные/IDN).
_KNOWN_TLDS = frozenset((
    "ru su by kz ua com net org edu gov mil info biz pro name io ai dev app me co uk de fr it es "
    "us ca au jp cn in nl ch pl eu br se no fi dk be at cz sk hu ro bg hr si lt lv ee ie pt gr tr "
    "il ae sg hk tw kr mx ar cl nz za art online tech site xyz cloud test club shop store bank "
    "mail corp news life work team media agency group studio email live host zone space world "
    "today digital finance credit center design health money market moscow spb "
    "рф ру ком нет орг инфо биз про сайт онлайн москва рус бел укр"
).split())

# Сортируем по убыванию длины для корректного разбиения склеенных адресов ("a@b.comuser@c.ru").
_TLD_PREFIX_RE = re.compile(
    r"^(" + "|".join(sorted(_KNOWN_TLDS, key=len, reverse=True)) + r")([A-Za-z0-9][A-Za-z0-9._%+-]{0,60})$",
    re.I,
)

# 1. Словесная / экранированная запись адреса электронной почты:
#    user (собака) domain.ru | user [собака] domain (точка) ru | иван нижнее подчеркивание петров собака пример точка рф
_OBF_AT = r"(?:[\(\[\{]\s*собак[аиу]?\s*[\)\]\}]|(?<=\s)собак[аиу]?(?=\s))"
_OBF_DOT = r"(?:\s*\.\s*|\s*[\(\[\{]\s*точк[аиу]?\s*[\)\]\}]\s*|\s+точк[аиу]?\s+)"
_OBF_SEP = (
    r"(?:\s*\.\s*|\s*[\(\[\{]\s*(?:точк[аиу]?|дефис|тире|минус|(?:нижн\w+\s+)?подчеркиван\w*)\s*[\)\]\}]\s*"
    r"|\s+(?:точк[аиу]?|дефис|тире|минус|(?:нижн\w+\s+)?подчеркиван\w*)\s+)"
)
_WORD_PART = r"[A-Za-zА-Яа-яЁё0-9][A-Za-zА-Яа-яЁё0-9._%+-]{0,40}"
_DOM_PART = r"[A-Za-zА-Яа-яЁё0-9](?:[A-Za-zА-Яа-яЁё0-9-]{0,40}[A-Za-zА-Яа-яЁё0-9])?"
_TLD_PART = r"[A-Za-zА-Яа-яЁё]{2,15}"

_OBF_EMAIL = re.compile(
    rf"(?<![A-Za-zА-Яа-яЁё0-9._%+-])"
    rf"(?P<local>{_WORD_PART}(?:{_OBF_SEP}{_WORD_PART}){{0,4}})"
    rf"\s*(?P<at>{_OBF_AT})\s*"
    rf"(?P<domain>{_DOM_PART}(?:{_OBF_SEP}{_DOM_PART}){{0,4}}{_OBF_DOT}(?P<tld>{_TLD_PART}))"
    rf"(?![A-Za-zА-Яа-яЁё0-9-])",
    re.I,
)

# 2. Второе полузвено при склейке двух адресов подряд без пробела ("a@b.comsecond@d.ru").
_AFTER_AT_DOMAIN = re.compile(
    r"@([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?){0,6}"
    r"\.(?:[A-Za-z]{2,24}|xn--[A-Za-z0-9-]{2,59}))(?![A-Za-z0-9-])"
)

# 3. Расширение левой границы RFC 5322 при апострофе внутри локальной части ("john.o'connor@example.com").
_LEFT_APOSTROPHE_EXT = re.compile(
    r"(?<![A-Za-z0-9.+%'-])([A-Za-z0-9%+-](?:[A-Za-z0-9.%+-]{0,40}[A-Za-z0-9%+-])?')\Z"
)

# 4. Email в query-параметре URL с явным ключом email=/mail=/e-mail= ("?email=a@b.co&").
_URL_EMAIL_PARAM = re.compile(
    r"(?<=[?&;])(?:e-?mail|mail|user_?email|contact_?email)="
    r"(?P<addr>[A-Za-z0-9%+-](?:[A-Za-z0-9.%+-]{0,62}[A-Za-z0-9%+-])?"
    r"@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?){0,6}"
    r"\.[A-Za-z]{2,24})"
    r"(?=[&#\s\"'<>]|$)",
    re.I,
)

# 5. Разрыв одиночным пробелом внутри домена или TLD перед известной зоной ("user@e xample.com", "user@example.c om").
_SPACED_DOM_EMAIL = re.compile(
    r"(?<![A-Za-z0-9.+%-])"
    r"(?P<local>[A-Za-z0-9][A-Za-z0-9._%+-]{1,40})"
    r"@(?:"
    r"(?P<d1>[a-z0-9](?:[a-z0-9-]{0,20})?) (?P<d2>[a-z0-9][a-z0-9-]{1,20})\.(?P<tld>[a-z]{2,10})"
    r"|"
    r"(?P<dom>[a-z0-9][a-z0-9-]{1,30})\.(?P<t1>[a-z]{1,2}) (?P<t2>[a-z]{1,3})(?=[\s,;.)\]\"'»]|$)"
    r")"
    r"(?![A-Za-z0-9-])"
)
_SPLIT_TLDS = frozenset({"com", "net", "org", "edu", "gov", "info", "biz", "pro", "mail", "site", "tech"})

# 6. Признак IRC hostmask ("nick!user@host.tld:") - не является почтовым адресом.
_IRC_PREFIX = re.compile(r"[A-Za-z0-9_\[\]\\`^{}|-]+!\Z")


def _has_email_overlap(a: int, b: int, spans: list) -> bool:
    for s in spans:
        if s[2] == TARGET_TYPE and a < s[1] and s[0] < b:
            return True
    return False


def _replace_span(s, a: int, b: int):
    if isinstance(s, tuple):
        return (a, b, s[2], *s[3:])
    return [a, b, s[2], *s[3:]]


def apply(
    text: str,
    spans: list,
    *,
    enable_obf_sobaka: bool = True,
    enable_split_glued: bool = True,
    enable_apostrophe_bound: bool = True,
    enable_url_param: bool = True,
    enable_spaced_dom: bool = True,
    enable_irc_filter: bool = True,
) -> list:
    """Улучшает детекцию и границы EMAIL, не изменяя и не удаляя спаны других типов."""
    if not text:
        return list(spans)

    norm = text.translate(_NORMALIZE)
    out: list = []
    extra: list[tuple[int, int, str]] = []

    # Шаг 1: правка существующих EMAIL (IRC-фильтр, расклейка двух слитых адресов, RFC 5322 апостроф)
    for s in spans:
        if s[2] != TARGET_TYPE:
            out.append(s)
            continue
        a, b = s[0], s[1]

        # 1а. Фильтр IRC hostmask вида "nick!user@host.local:"
        if enable_irc_filter and a > 0 and norm[a - 1] == "!" and b < len(norm) and norm[b] == ":":
            if _IRC_PREFIX.search(norm[max(0, a - 40):a]):
                continue

        # 1б. Расклейка двух слитых адресов ("first@mail.comsecond@gmail.com")
        if enable_split_glued and b < len(norm) and norm[b] == "@":
            val = norm[a:b]
            dom_part = val.partition("@")[2]
            if "." in dom_part:
                last_dot = val.rfind(".")
                tail = val[last_dot + 1:]
                m_tld = _TLD_PREFIX_RE.match(tail)
                m_dom2 = _AFTER_AT_DOMAIN.match(norm, b)
                if m_tld and m_dom2:
                    split_pos = a + last_dot + 1 + len(m_tld.group(1))
                    if split_pos > a and split_pos < b:
                        out.append(_replace_span(s, a, split_pos))
                        extra.append((split_pos, m_dom2.end(), TARGET_TYPE))
                        continue

        # 1в. Расширение левой границы через апостроф RFC 5322 ("john.o'connor@example.com")
        if enable_apostrophe_bound and a >= 2 and norm[a - 1] == "'":
            left_win = norm[max(0, a - 48):a]
            m_ext = _LEFT_APOSTROPHE_EXT.search(left_win)
            if m_ext:
                new_a = a - len(m_ext.group(1))
                # Убеждаемся, что перед расширением нет пересечения с другим EMAIL
                if new_a < a and not _has_email_overlap(new_a, a, out):
                    out.append(_replace_span(s, new_a, b))
                    continue

        out.append(s)

    for item in extra:
        if not _has_email_overlap(item[0], item[1], out):
            out.append(item)

    # Шаг 2: добор пропущенных словесных адресов с «собака» / «(собака)» / «точка»
    if enable_obf_sobaka and ("собак" in norm.lower()):
        for m in _OBF_EMAIL.finditer(norm):
            a, b = m.span()
            tld = m.group("tld").lower()
            at_txt = m.group("at")
            # Для явной скобочной записи "(собака)" / "[собака]" допустим любой ASCII TLD 2..12 букв.
            is_bracket_at = at_txt[:1] in "([{"
            if tld not in _KNOWN_TLDS and not (is_bracket_at and re.fullmatch(r"[a-z]{2,12}", tld)):
                continue
            if _has_email_overlap(a, b, out):
                continue
            out.append((a, b, TARGET_TYPE))

    # Шаг 3: добор EMAIL внутри query-параметра URL с явным ключом email=/mail=
    if enable_url_param and "@" in norm and "=" in norm:
        for m in _URL_EMAIL_PARAM.finditer(norm):
            a, b = m.span("addr")
            if ".." in norm[a:b]:
                continue
            if _has_email_overlap(a, b, out):
                continue
            out.append((a, b, TARGET_TYPE))

    # Шаг 4: добор EMAIL с одиночным разрывом пробелом внутри домена или TLD
    if enable_spaced_dom and "@" in norm:
        for m in _SPACED_DOM_EMAIL.finditer(norm):
            a, b = m.span()
            tld = m.group("tld")
            if tld is not None:
                if tld.lower() not in _KNOWN_TLDS:
                    continue
            else:
                merged_tld = (m.group("t1") + m.group("t2")).lower()
                if merged_tld not in _SPLIT_TLDS:
                    continue
            if _has_email_overlap(a, b, out):
                continue
            out.append((a, b, TARGET_TYPE))

    return out

# --- Параметры правила для реестра группы g4 ---
RULE_ID: str = 'email'
GROUP: str = "g4"
STAGE: str = 'B19'
STAGE_STEP: int = 2
ORDER_IDX: int = 36
ENV_FLAG: str = 'PII_B19_EMAIL'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '2598af2ef7229fe21ff6186188b2b8e14018c8fad9ccc0e89aeeeb4afcd321c6'
AFFECTED_TYPES: tuple[str, ...] = ('EMAIL',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b19:email'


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

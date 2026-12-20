"""Правило постобработки для поля ФАМИЛИЯ.

Автономная копия исходного правила без внешних зависимостей и сетевых вызовов, чтобы его можно
было подключить в образе без сети.
Сохраняет confidence и source на нетронутых Span и гарантирует 0 <= start < end <= len(text).
"""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Sequence

from pii.contracts import Span

RULE_ID: str = 'b12_surname'
GROUP: str = 'g2'
STAGE: str = 'B12'
ORDER_IDX: int = 10
ENV_FLAG: str = 'PII_B19_SURNAME'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '2ff006290ac3dc22b543acbb680c793a20fd8e48bbb1c941e2e5d7c153eebe3c'
AFFECTED_TYPES: tuple[str, ...] = ('ФАМИЛИЯ', 'ИМЯ', 'ОТЧЕСТВО')
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = f'tc:{RULE_ID}'

# --- Код исходного правила ---

import re

# Кавычки-елочки на одной строке (организации, бренды, учреждения).
_RE_GUILLEMETS = re.compile(r'«[^»\n]{1,120}»')

# Контекст слева от открывающей «, при котором внутри может стоять фамилия человека.
_RE_GUIL_ALLOW_LEFT = re.compile(
    r'(?:[:=]|(?:фамили[яию]|ф\.?[ \t\u00a0]*и\.?[ \t\u00a0]*о\.?|фио|'
    r'surname|last[_\s-]?name|family[_\s-]?name)[ \t\u00a0]*[:=\-—]?)[ \t\u00a0]*$',
    re.I,
)

# Явная подпись фамилии перед значением (разрешает строчную латиницу).
_RE_SURNAME_EXPLICIT_LEFT = re.compile(
    r'(?:фамили[яию]|surname|last[_\s-]?name|family[_\s-]?name)'
    r'[ \t\u00a0]*[:=\-—][ \t\u00a0]*["\'«]?[ \t\u00a0]*$',
    re.I,
)

# Целиком строчный латинский токен (логин, фрагмент email/URL/кода).
_RE_LATIN_LOWER = re.compile(r'^[a-z]+(?:-[a-z]+)?$')

# Корпоративный/коммерческий суффикс справа на той же строке (только пробел/дефис,
# без табуляции и переноса строки, чтобы не цеплять соседние столбцы таблиц).
_CORP_ABBR = (
    r'ООО|ОАО|ЗАО|ПАО|АО|НАО|НПО|ГК|ЛТД|ИНК|ГМБХ|'
    r'LTD|INC|LLC|CORP|GMBH|PLC|JSC|PJSC|OJSC|CJSC|Ltd|Inc|Corp|GmbH'
)
_CORP_NOUN_CAP = (
    r'Групп[аы]?|Холдинг[а-яё]*|Банк[а-яё]*|Строй|Сервис|Трейд|'
    r'Логистик[аи]?|Консалтинг|Инвест|Капитал|Финанс[а-яё]*|Лизинг|'
    r'Страхование|Девелопмент|Менеджмент|Технологи[ийя]|Систем[аыс]?|'
    r'Инжиниринг|Диджитал|Медиа|Телеком|Энерго|Транс|Пром|Снаб|Торг|'
    r'Маркет|Агро|Ритейл|Лабс?|Софт|Плюс|Лимитед|Корпорейшн|'
    r'Инкорпорейтед|Интернешнл|Компани|Партн[её]ры|'
    r'Group|Bank|Holding|Holdings|Partners|Consulting|Capital|Finance|'
    r'Invest|Logistics|Media|Telecom|Tech|Labs?|Soft|Systems|Solutions|'
    r'Digital|Limited|Corporation|Incorporated|International|Company|'
    r'Enterprises|Ventures|Trust'
)
_RE_ORG_SUFFIX_RIGHT = re.compile(
    r'^(?:'
    r'[ \u00a0]+(?:[Ии][ \u00a0]+(?:партн[её]р[а-яё]*|ко\.?|Ко\.?|к°|сыновья|братья|компани[яи])|'
    r'&[ \u00a0]*(?:Co\.?|Sons|Partners|Associates|Company))(?![А-Яа-яЁёA-Za-z])|'
    r'(?:[ \u00a0]*[-–—‑][ \u00a0]*|[ \u00a0]+)(?:' + _CORP_ABBR + r')\.?(?![А-Яа-яЁёA-Za-z])|'
    r'(?:[ \u00a0]*[-–—‑][ \u00a0]*|[ \u00a0]+)(?:' + _CORP_NOUN_CAP + r')(?![А-Яа-яЁёA-Za-z])|'
    r'[-–—‑](?i:' + _CORP_NOUN_CAP + r')(?![А-Яа-яЁёA-Za-z])'
    r')'
)


def _is_cyr(ch: str) -> bool:
    return ('А' <= ch <= 'я') or ch in 'Ёё'


def _is_lat(ch: str) -> bool:
    return ('A' <= ch <= 'Z') or ('a' <= ch <= 'z')


def _extend_word_bounds(text: str, s: int, e: int) -> tuple[int, int]:
    """Дотягивает оборванный на подслове спан до границ слова того же алфавита.

    Не пересекает CamelCase-стык (строчная -> заглавная) при расширении влево
    и дотягивает вправо только строчные буквы того же алфавита.
    """
    n = len(text)
    val = text[s:e]
    if not val:
        return s, e

    if _is_cyr(val[0]) and _is_cyr(val[-1]):
        is_same = _is_cyr
    elif _is_lat(val[0]) and _is_lat(val[-1]):
        is_same = _is_lat
    else:
        return s, e

    ns, ne = s, e
    # Влево расширяем только если спан начался со строчной буквы (явный обрыв начала слова)
    # или если все буквы слева и в начале спана в верхнем регистре (разрыв ALL-CAPS).
    if val[0].islower():
        while ns > 0 and is_same(text[ns - 1]):
            prev_ch = text[ns - 1]
            ns -= 1
            if prev_ch.isupper():
                # Дошли до заглавной буквы начала слова; если слева строчная, стоп (CamelCase).
                if ns > 0 and is_same(text[ns - 1]) and text[ns - 1].islower():
                    break
    elif val.isupper():
        while ns > 0 and is_same(text[ns - 1]) and text[ns - 1].isupper():
            ns -= 1

    # Вправо расширяем только строчные буквы того же алфавита (обрыв окончания/суффикса).
    while ne < n and is_same(text[ne]) and text[ne].islower():
        ne += 1

    return ns, ne


def _is_single_word_without_camel(text: str, ns: int, ne: int) -> bool:
    """Проверяет, что [ns, ne) — непрерывное слово без внутреннего CamelCase-стыка."""
    if ns >= ne:
        return False
    for i in range(ns + 1, ne):
        if text[i].isupper() and text[i - 1].islower():
            return False
    return True


def apply(text: str, spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """Применяет постобработку для класса ФАМИЛИЯ.

    Принимает текст и список спанов (start, end, type); возвращает обновленный
    отсортированный список спанов в том же формате.
    """
    if not text or not spans:
        return list(spans)

    n = len(text)
    has_fam = any(t == 'ФАМИЛИЯ' for _, _, t in spans)
    if not has_fam:
        return list(spans)

    # 1. Находим кавычки-елочки, не предваренные разделителем поля или подписью фамилии.
    blocked_guils: list[tuple[int, int]] = []
    if '«' in text:
        for m in _RE_GUILLEMETS.finditer(text):
            left_line = text[max(0, m.start() - 40):m.start()].split('\n')[-1]
            if not _RE_GUIL_ALLOW_LEFT.search(left_line):
                blocked_guils.append((m.start(), m.end()))

    other: list[tuple[int, int, str]] = []
    fams: list[tuple[int, int]] = []
    for s, e, t in spans:
        if t == 'ФАМИЛИЯ':
            fams.append((s, e))
        else:
            other.append((s, e, t))

    drop_other_idx: set[int] = set()
    kept_fams: list[tuple[int, int]] = []

    for s, e in fams:
        if not (0 <= s < e <= n):
            continue
        val = text[s:e]
        if not val or not any(c.isalpha() for c in val):
            continue

        # Правило 1: внутри кавычек-елочек названия организации/бренда.
        if blocked_guils and any(gs <= s and e <= ge for gs, ge in blocked_guils):
            continue

        # Правило 2 (до расширения): цифры и строчная латиница без явной подписи.
        if any(c.isdigit() for c in val):
            continue
        if _RE_LATIN_LOWER.fullmatch(val):
            left_line = text[max(0, s - 40):s].split('\n')[-1]
            if not _RE_SURNAME_EXPLICIT_LEFT.search(left_line):
                continue

        # Правило 3: восстановление оборванного WordPiece-подслова до границ слова.
        ns, ne = _extend_word_bounds(text, s, e)
        if (ns, ne) != (s, e):
            ov_idx = [
                idx for idx, (os_, oe, _) in enumerate(other)
                if max(ns, os_) < min(ne, oe)
            ]
            if ov_idx:
                # Поглощаем только внутрисловный разрыв ИМЯ/ОТЧЕСТВО внутри того же слова.
                can_absorb = (
                    _is_single_word_without_camel(text, ns, ne)
                    and all(
                        other[idx][2] in ('ИМЯ', 'ОТЧЕСТВО')
                        and ns <= other[idx][0]
                        and other[idx][1] <= ne
                        and (
                            (other[idx][0] == e and text[e].islower())
                            or (other[idx][1] == s and text[s].islower())
                        )
                        for idx in ov_idx
                    )
                )
                if can_absorb:
                    drop_other_idx.update(ov_idx)
                else:
                    ns, ne = s, e

        nval = text[ns:ne]
        # Повторная проверка формы после расширения.
        if len(nval) <= 1 or any(c.isdigit() for c in nval):
            continue
        if _RE_LATIN_LOWER.fullmatch(nval):
            left_line = text[max(0, ns - 40):ns].split('\n')[-1]
            if not _RE_SURNAME_EXPLICIT_LEFT.search(left_line):
                continue

        # Правило 4: корпоративный/коммерческий суффикс сразу справа на той же строке.
        right_line = text[ne:min(n, ne + 50)].split('\n')[0]
        if _RE_ORG_SUFFIX_RIGHT.match(right_line):
            has_name_left = any(
                ot in ('ИМЯ', 'ОТЧЕСТВО')
                and 0 <= ns - oe <= 25
                and '\n' not in text[oe:ns]
                for os_, oe, ot in other
            )
            if not has_name_left:
                continue

        kept_fams.append((ns, ne))

    # Склейка дублей/пересечений ФАМИЛИЯ и двойных фамилий через дефис без пробелов.
    kept_other = [sp for idx, sp in enumerate(other) if idx not in drop_other_idx]
    kept_fams = sorted(set(kept_fams))
    merged_fams: list[tuple[int, int]] = []
    for s, e in kept_fams:
        if merged_fams:
            ps, pe = merged_fams[-1]
            if s <= pe:
                merged_fams[-1] = (ps, max(pe, e))
                continue
            if (
                s - pe == 1
                and text[pe:s] in ('-', '‑')
                and ((_is_cyr(text[pe - 1]) and _is_cyr(text[s]))
                     or (_is_lat(text[pe - 1]) and _is_lat(text[s])))
                and not any(os_ < s and pe < oe for os_, oe, _ in kept_other)
            ):
                merged_fams[-1] = (ps, e)
                continue
        merged_fams.append((s, e))

    out = kept_other + [(s, e, 'ФАМИЛИЯ') for s, e in merged_fams]
    out.sort(key=lambda x: (x[0], x[1], x[2]))
    return out

# --- Единый адаптер контракта Span ---


def apply_spans(text: str, spans: Sequence[Span]) -> list[Span]:
    """Применяет правило к списку Span с сохранением confidence/source нетронутых спанов."""
    text_len = len(text)
    if text_len == 0:
        return []

    orig_by_key: dict[tuple[int, int, str], deque[Span]] = defaultdict(deque)
    raw_in: list[tuple[int, int, str]] = []
    for sp in spans:
        a, b, typ = int(sp.start), int(sp.end), str(sp.type)
        if not (0 <= a < b <= text_len):
            continue
        key = (a, b, typ)
        orig_by_key[key].append(sp)
        raw_in.append(key)

    raw_out = apply(text, raw_in)

    result: list[Span] = []
    for item in raw_out:
        a, b, typ = int(item[0]), int(item[1]), str(item[2])
        if not (0 <= a < b <= text_len):
            continue
        key = (a, b, typ)
        bucket = orig_by_key.get(key)
        if bucket:
            result.append(bucket.popleft())
        else:
            result.append(Span(a, b, typ, DEFAULT_CONFIDENCE, DEFAULT_SOURCE))
    return result

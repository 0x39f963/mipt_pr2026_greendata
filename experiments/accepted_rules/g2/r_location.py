"""Правило постобработки для поля МЕСТОПОЛОЖЕНИЕ.

Автономная копия исходного правила без внешних зависимостей и сетевых вызовов, чтобы его можно
было подключить в образе без сети.
Сохраняет confidence и source на нетронутых Span и гарантирует 0 <= start < end <= len(text).
"""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Sequence

from pii.contracts import Span

RULE_ID: str = 'b11_location'
GROUP: str = 'g2'
STAGE: str = 'B11'
ORDER_IDX: int = 3
ENV_FLAG: str = 'PII_B19_LOCATION'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '5a877d1a352bcc3349e4d787978cdf4298ca3722939fa818d43a99a787d061bf'
AFFECTED_TYPES: tuple[str, ...] = ('МЕСТОПОЛОЖЕНИЕ',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = f'tc:{RULE_ID}'

# --- Код исходного правила ---

import re
from typing import Any, Sequence

TARGET_TYPE = 'МЕСТОПОЛОЖЕНИЕ'

# Строчные слова административных единиц, которые служат префиксом региона,
# когда отделены от следующего имени собственного одним пробелом.
_RE_GEO_LOWER_PREFIX = re.compile(
    r'^(?:респ\.?|республик[аиуе]?|обл\.?|област[ьиюе]|кра[йяюем]|'
    r'район[ауе]?|р-н\.?|округ[ауе]?|авт\.?|автономн\w*|'
    r'муниципальн\w*|городск\w*)$'
)

# Одиночные строчные общие административные слова без имени собственного.
_RE_BARE_ADMIN_NOUN = re.compile(
    r'^(?:област[ьиюе]|обл\.?|кра[йяюем]|республик[аиуе]?|респ\.?|'
    r'район[ауе]?|р-н\.?|округ[ауе]?|автономн\w*|авт\.?)$'
)

# Сокращение АО (автономный округ), за которым стоит точка конца предложения.
_RE_AO_TRAIL_DOT = re.compile(r'(?:^|[\s\-(])АО\.$')

# Слова органа выдачи паспорта (вложение в ПАСПОРТ_КЕМ_ВЫДАН на той же строке).
_RE_PASSPORT_TRIGGER = re.compile(
    r'(?i)(?:кем\s+выдан[ао]?|выдан[ао]?|уфмс|оуфмс|умвд|оумс|овд|ровд|'
    r'гувд|увд|гу\s+мвд|мвд\s+россии|тп\s+№?\s*\d|'
    r'отделом\s+внутренних|отделением\s+внутренних|'
    r'паспортным\s+столом|подразделением\s+уфмс)'
)
_RE_PASSPORT_BREAK = re.compile(
    r'(?i)(?:[;\n]|адрес|прожив|зарегистр|регистрац|прописк|'
    r'место\s+жительств|место\s+рожд|телефон|email|инн|снилс)'
)
_RE_SENT_DOT = re.compile(r'\.\s+[А-ЯA-Z]')

# Однозначные маркеры улицы или дороги в начале ответа (по описанию класса это УЛИЦА).
_RE_STREET_START = re.compile(
    r'(?i)^(?:ул\.?|улица|пр\.?|пр-т\.?|просп\.?|проспект|пер\.?|переулок|'
    r'бул\.?|б-р\.?|бульвар|ш\.?|шоссе|наб\.?|набережная|пл\.?|площадь|'
    r'проезд|пр-д\.?|аллея|туп\.?|тупик|тракт|линия|дорога|дор\.?|'
    r'кв-л|квартал|мкр\.?|микрорайон)\s+'
)

# Явные слова о месте рождения (по описанию класса ответ вложен в МЕСТО_РОЖДЕНИЯ).
_RE_BIRTH_TRIGGER = re.compile(
    r'(?i)(?:место\s+рожд(?:ения)?|родил(?:ся|ась)|урожен(?:ец|ка)|'
    r'place\s+of\s+birth|birth\s*place)'
)
_RE_BIRTH_BREAK = re.compile(
    r'(?i)(?:[;.\n]|адрес|прожив|зарегистр|регистрац|прописк|'
    r'место\s+жительств|паспорт|выдан|телефон|email|инн|снилс)'
)


def _is_mid_word(text: str, start: int, end: int) -> bool:
    """True, если спан начинается или заканчивается строго внутри слова."""
    if start > 0 and start < len(text) and text[start - 1].isalpha() and text[start].isalpha():
        return True
    if end > 0 and end < len(text) and text[end - 1].isalpha() and text[end].isalpha():
        return True
    return False


def _in_passport_context(text: str, start: int, max_dist: int = 50) -> bool:
    """True, если позиция стоит прямо внутри фразы органа выдачи паспорта на той же строке."""
    left = text[max(0, start - 120):start].rsplit('\n', 1)[-1]
    matches = list(_RE_PASSPORT_TRIGGER.finditer(left))
    if not matches:
        return False
    between = left[matches[-1].end():]
    if len(between) > max_dist:
        return False
    if _RE_PASSPORT_BREAK.search(between) or _RE_SENT_DOT.search(between):
        return False
    return True


def _in_birth_context(
    text: str,
    start: int,
    spans: Sequence[Sequence[Any]],
    self_idx: int,
    max_dist: int = 35,
) -> bool:
    """True, если позиция стоит сразу после слов о рождении и между ними нет другой сущности."""
    left = text[max(0, start - 120):start].rsplit('\n', 1)[-1]
    matches = list(_RE_BIRTH_TRIGGER.finditer(left))
    if not matches:
        return False
    trig_end_abs = start - len(left) + matches[-1].end()
    between = left[matches[-1].end():]
    if len(between) > max_dist:
        return False
    if _RE_BIRTH_BREAK.search(between):
        return False
    if len(between.split()) > 3:
        return False
    for idx, sp in enumerate(spans):
        if idx == self_idx:
            continue
        if sp[0] >= trig_end_abs and sp[1] <= start:
            return False
    return True


def _should_merge_pair(text: str, s1: int, e1: int, s2: int, e2: int) -> bool:
    """True, если два соседних спана МЕСТОПОЛОЖЕНИЕ являются кусками одной сущности."""
    if s2 < e1 or s2 - e1 > 8:
        return False
    gap = text[e1:s2]
    if '\n' in gap or ',' in gap or ';' in gap:
        return False
    if gap == '' or gap in ('-', '\u2013', '\u2011'):
        return True
    # Первый спан оборвался посреди слова (например, разрез на подслова "рес" + "п. " + "Татарстан").
    if e1 > 0 and text[e1 - 1].isalpha() and gap and gap[0].isalpha() and len(gap) <= 6:
        return True
    # Строчный административный префикс отделен от имени одним пробелом.
    if gap == ' ':
        w1 = text[s1:e1].strip()
        if w1.islower() and len(w1.split()) == 1 and _RE_GEO_LOWER_PREFIX.match(w1):
            return True
    return False


def apply(
    text: str,
    spans: Sequence[Sequence[Any]],
    *,
    passport_max_dist: int = 50,
    birth_max_dist: int = 35,
) -> list:
    """Применяет детерминированную постобработку для МЕСТОПОЛОЖЕНИЕ.

    Параметры
    ---------
    text:
        Текст документа.
    spans:
        Последовательность спанов (start, end, type, ...). Дополнительные поля после
        type и тип контейнера (tuple/list) сохраняются. Спаны других типов не меняются.
    passport_max_dist:
        Наибольшее расстояние в знаках на той же строке после слов органа выдачи паспорта.
    birth_max_dist:
        Наибольшее расстояние в знаках на той же строке после слов о рождении.

    Возвращает
    ----------
    list
        Обновленный список спанов с исправлениями МЕСТОПОЛОЖЕНИЕ без пересечений.
    """
    if not spans:
        return []

    is_tuple = isinstance(spans[0], tuple)
    out: list[list[Any]] = [list(s) for s in spans]

    # Шаг 1: повторно склеиваем соседние спаны МЕСТОПОЛОЖЕНИЕ, разрезанные на подслова или по префиксу.
    changed = True
    while changed:
        changed = False
        m_idxs = sorted(
            (i for i, s in enumerate(out) if s[2] == TARGET_TYPE),
            key=lambda i: (out[i][0], out[i][1]),
        )
        for k in range(len(m_idxs) - 1):
            i1, i2 = m_idxs[k], m_idxs[k + 1]
            s1, e1 = out[i1][0], out[i1][1]
            s2, e2 = out[i2][0], out[i2][1]
            if not _should_merge_pair(text, s1, e1, s2, e2):
                continue
            # Не склеиваем через спан другого типа между ними.
            if any(
                j not in (i1, i2) and min(e2, out[j][1]) > max(s1, out[j][0])
                for j in range(len(out))
            ):
                continue
            out[i1][1] = e2
            out.pop(i2)
            changed = True
            break

    # Шаг 2: убираем точку конца предложения после сокращения АО.
    for s in out:
        if s[2] == TARGET_TYPE:
            a, b = s[0], s[1]
            if b - a > 3 and _RE_AO_TRAIL_DOT.search(text[a:b]):
                s[1] = b - 1

    # Шаг 3: снимаем ложные спаны МЕСТОПОЛОЖЕНИЕ (другие типы не трогаем).
    kept: list[list[Any]] = []
    for idx, s in enumerate(out):
        if s[2] == TARGET_TYPE:
            a, b = s[0], s[1]
            val = text[a:b].strip()
            if not val:
                continue
            if _RE_STREET_START.match(val):
                continue
            if _in_passport_context(text, a, max_dist=passport_max_dist):
                continue
            if _in_birth_context(text, a, out, idx, max_dist=birth_max_dist):
                continue
            if _is_mid_word(text, a, b):
                continue
            if _RE_BARE_ADMIN_NOUN.match(val):
                continue
        kept.append(s)

    return [tuple(s) if is_tuple else s for s in kept]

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

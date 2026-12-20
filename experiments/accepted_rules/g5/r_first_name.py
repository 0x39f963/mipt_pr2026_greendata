"""Правило для поля ИМЯ.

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
"""Правило последнего шага для класса ИМЯ.

Без моделей, сети и обращения к внешним файлам. Все эвристики опираются только на
русскую/латинскую орфографию, типографику, правила вложенности из описания разметки и
механику WordPiece-декодера ruBERT:
1. Исправление ложной метки ЛОГИН -> ИМЯ для целого кириллического слова с заглавной
   буквы непосредственно перед ОТЧЕСТВО на той же строке (без подписи логина слева).
2. Склейка внутрисловного WordPiece-разрыва ИМЯ + ОТЧЕСТВО (+ ИМЯ) / ОТЧЕСТВО + ИМЯ
   в одно целое слово ИМЯ (вне CamelCase, без точек-инициалов и без суффиксов отчества
   на -ович/-евич/-овна/-евна/-ич/-ична).
3. Восстановление оборванного справа WordPiece-подслова ИМЯ до конца слова того же
   алфавита без пересечения CamelCase-стыка и чужих спанов (с поглощением
   внутрисловного дубля ИМЯ).
4. Отсев заведомо невалидных форм ИМЯ:
   - токены с цифрами или символом '_' (внутри самого спана или того же слова);
   - одиночные символы без точки (после восстановления границ);
   - внутрисловные обрывки, начинающиеся не с начала слова (cut_left вне CamelCase),
     а также префикс ИМЯ внутри слова непосредственно перед ФАМИЛИЯ со строчной буквы;
   - целиком строчные латинские токены без явной подписи поля имени;
   - значения внутри типографских кавычек-елочек «...» (организации и бренды) без
     разделителя ':'/'=' или явной подписи имени/ФИО перед открывающей «;
   - значения с типовым корпоративным суффиксом сразу справа на той же строке
     (при отсутствии ФАМИЛИЯ/ОТЧЕСТВО слева).
"""
import re

# Кавычки-елочки на одной строке (организации, бренды, учреждения).
_RE_GUILLEMETS = re.compile(r'«[^»\n]{1,120}»')

# Контекст слева от открывающей «, при котором внутри может стоять имя человека.
_RE_GUIL_ALLOW_LEFT = re.compile(
    r'(?:[:=]|(?:имя|им\.|фамили[яию]|ф\.?[ \t\u00a0]*и\.?[ \t\u00a0]*о\.?|фио|'
    r'first[_\s-]?name|given[_\s-]?name|full[_\s-]?name|name)[ \t\u00a0]*[:=\-—]?)[ \t\u00a0]*$',
    re.I,
)

# Явная подпись имени перед значением (разрешает строчную латиницу).
_RE_NAME_EXPLICIT_LEFT = re.compile(
    r'(?:имя|first[_\s-]?name|given[_\s-]?name)'
    r'[ \t\u00a0]*[:=\-—][ \t\u00a0]*["\'«]?[ \t\u00a0]*$',
    re.I,
)

# Явная подпись логина перед значением (запрещает перетипизацию ЛОГИН -> ИМЯ).
_RE_LOGIN_EXPLICIT_LEFT = re.compile(
    r'(?:логин|login|username|user[_\s-]?name|account|уч[её]тн[а-яё]*[ \t]+запис[а-яё]*)'
    r'[ \t\u00a0]*[:=\-—][ \t\u00a0]*["\'«]?[ \t\u00a0]*$',
    re.I,
)

# Целиком строчный латинский токен (логин, фрагмент email/URL/кода).
_RE_LATIN_LOWER = re.compile(r'^[a-z]+(?:-[a-z]+)?$')

# Кириллическое имя с заглавной буквы для проверки ЛОГИН -> ИМЯ перед ОТЧЕСТВО.
_RE_CYR_TITLE = re.compile(r'^[А-ЯЁ][а-яё]{2,}$')

# Суффиксы русских отчеств в любых падежах (защита от склейки реального отчества в ИМЯ).
_RE_PATR_END = re.compile(
    r'(?:ович|евич|ивич|овна|евна|ивна|инична|иничны|иничне|иничну|иничной|'
    r'овича|евича|ивича|овичу|евичу|ивичу|овичем|евичем|ивичем|овиче|евиче|'
    r'овны|евны|ивны|овне|евне|ивне|овну|евну|ивну|овной|евной|ивной|'
    r'ыч|ыча|ычу|ычем|ич|ича|ичу|ичем|ична|ичны|ичне|ичну|ичной)$',
    re.I,
)

# Корпоративный/коммерческий суффикс справа на той же строке.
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


def _script_pred(val: str):
    if val and all(_is_cyr(c) for c in val):
        return _is_cyr
    if val and all(_is_lat(c) for c in val):
        return _is_lat
    return None


def _alpha_word_bounds(text: str, s: int, e: int) -> tuple[int, int]:
    n = len(text)
    ws, we = s, e
    while ws > 0 and text[ws - 1].isalpha():
        ws -= 1
    while we < n and text[we].isalpha():
        we += 1
    return ws, we


def _alnum_word_bounds(text: str, s: int, e: int) -> tuple[int, int]:
    n = len(text)
    ws, we = s, e
    while ws > 0 and (text[ws - 1].isalnum() or text[ws - 1] == '_'):
        ws -= 1
    while we < n and (text[we].isalnum() or text[we] == '_'):
        we += 1
    return ws, we


def _has_camel(word: str) -> bool:
    for i in range(1, len(word)):
        if word[i].isupper() and word[i - 1].islower():
            return True
    return False


def _is_camel_start(text: str, s: int) -> bool:
    return s > 0 and text[s - 1].islower() and text[s].isupper()


def apply(text: str, spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """Применяет правила последнего шага для класса ИМЯ.

    Принимает текст и список спанов (start, end, type); возвращает обновленный
    отсортированный список спанов в том же формате.
    """
    if not text or not spans:
        return list(spans)

    n = len(text)
    has_relevant = any(t in ('ИМЯ', 'ЛОГИН') for _, _, t in spans)
    if not has_relevant:
        return list(spans)

    work: list[tuple[int, int, str]] = [
        (s, e, t) for s, e, t in spans if 0 <= s < e <= n
    ]
    work.sort(key=lambda x: (x[0], x[1], x[2]))

    # Шаг 1: ЛОГИН -> ИМЯ для кириллического слова с заглавной перед ОТЧЕСТВО.
    patr_starts = {
        s for s, e, t in work
        if t == 'ОТЧЕСТВО' and text[s:e].isalpha() and len(text[s:e]) >= 3
    }
    if patr_starts:
        updated: list[tuple[int, int, str]] = []
        for s, e, t in work:
            if t == 'ЛОГИН':
                val = text[s:e]
                aws, awe = _alnum_word_bounds(text, s, e)
                if aws == s and awe == e and _RE_CYR_TITLE.fullmatch(val):
                    # Сразу справа 1-2 пробела на той же строке и затем ОТЧЕСТВО.
                    next_patr = False
                    for ps in (e + 1, e + 2):
                        if ps in patr_starts and all(c in ' \u00a0' for c in text[e:ps]):
                            next_patr = True
                            break
                    if next_patr:
                        left_line = text[max(0, s - 40):s].split('\n')[-1]
                        if not _RE_LOGIN_EXPLICIT_LEFT.search(left_line):
                            updated.append((s, e, 'ИМЯ'))
                            continue
            updated.append((s, e, t))
        work = updated

    if not any(t == 'ИМЯ' for _, _, t in work):
        work.sort(key=lambda x: (x[0], x[1], x[2]))
        return work

    # Шаг 2: склейка внутрисловного WordPiece-разрыва ИМЯ + ОТЧЕСТВО (+ ИМЯ) / ОТЧЕСТВО + ИМЯ.
    # Работает только на чисто буквенных словах одного алфавита без CamelCase и без суффикса отчества.
    word_groups: dict[tuple[int, int], list[int]] = {}
    for idx, (s, e, t) in enumerate(work):
        if t in ('ИМЯ', 'ОТЧЕСТВО') and text[s:e].isalpha():
            ws, we = _alpha_word_bounds(text, s, e)
            word_groups.setdefault((ws, we), []).append(idx)

    drop_idx: set[int] = set()
    added_merged: list[tuple[int, int, str]] = []
    for (ws, we), idxs in word_groups.items():
        if len(idxs) < 2:
            continue
        types_in_grp = {work[i][2] for i in idxs}
        if types_in_grp != {'ИМЯ', 'ОТЧЕСТВО'}:
            continue
        word = text[ws:we]
        if _script_pred(word) is None or _has_camel(word):
            continue
        aws, awe = _alnum_word_bounds(text, ws, we)
        if aws != ws or awe != we:
            continue
        if _RE_PATR_END.search(word):
            continue
        # Убедимся, что в слове нет других спанов вне этой группы.
        idx_set = set(idxs)
        has_foreign = any(
            j not in idx_set and max(ws, os_) < min(we, oe)
            for j, (os_, oe, _) in enumerate(work)
        )
        if has_foreign:
            continue
        drop_idx.update(idxs)
        added_merged.append((ws, we, 'ИМЯ'))

    if drop_idx:
        work = [sp for idx, sp in enumerate(work) if idx not in drop_idx] + added_merged
        work.sort(key=lambda x: (x[0], x[1], x[2]))

    # Находим кавычки-елочки, не предваренные разделителем поля или подписью имени/ФИО.
    blocked_guils: list[tuple[int, int]] = []
    if '«' in text:
        for m in _RE_GUILLEMETS.finditer(text):
            left_line = text[max(0, m.start() - 40):m.start()].split('\n')[-1]
            if not _RE_GUIL_ALLOW_LEFT.search(left_line):
                blocked_guils.append((m.start(), m.end()))

    other: list[tuple[int, int, str]] = []
    names: list[tuple[int, int]] = []
    for s, e, t in work:
        if t == 'ИМЯ':
            names.append((s, e))
        else:
            other.append((s, e, t))

    fam_starts = {os_ for os_, _, ot in other if ot == 'ФАМИЛИЯ'}

    # Шаг 3: восстановление оборванного справа WordPiece-подслова ИМЯ до границ слова.
    extended_names: list[tuple[int, int]] = []
    for s, e in names:
        val = text[s:e]
        ns, ne = s, e
        is_same = _script_pred(val)
        if is_same is not None:
            aws, awe = _alnum_word_bounds(text, s, e)
            has_bad_word_char = any(c.isdigit() or c == '_' for c in text[aws:awe])
            starts_clean = (s == 0 or not text[s - 1].isalpha() or _is_camel_start(text, s))
            if not has_bad_word_char and starts_clean and e < n and is_same(text[e]):
                cand_e = e
                if val.isupper() and len(val) >= 2:
                    while cand_e < n and is_same(text[cand_e]) and text[cand_e].isupper():
                        cand_e += 1
                else:
                    while cand_e < n and is_same(text[cand_e]) and text[cand_e].islower():
                        cand_e += 1
                if cand_e > e:
                    # Не пересекаем спаны других типов (например ФАМИЛИЯ в CamelCase).
                    hits_other = any(max(s, os_) < min(cand_e, oe) for os_, oe, _ in other)
                    if not hits_other:
                        ne = cand_e
        extended_names.append((ns, ne))

    # Сливаем вложенные/пересекающиеся спаны ИМЯ (например, после расширения первого куска ИМЯ+ИМЯ).
    extended_names = sorted(set(extended_names))
    dedup_names: list[tuple[int, int]] = []
    for s, e in extended_names:
        if dedup_names and s < dedup_names[-1][1]:
            ps, pe = dedup_names[-1]
            dedup_names[-1] = (ps, max(pe, e))
        else:
            dedup_names.append((s, e))

    # Шаг 4: фильтры невалидных форм, внутрисловных обрывков и организационного контекста.
    kept_names: list[tuple[int, int]] = []
    for s, e in dedup_names:
        val = text[s:e]
        if not val or not any(c.isalpha() for c in val):
            continue

        # 4a. Цифры или '_' внутри спана или того же alnum-слова (логины, пароли, коды).
        aws, awe = _alnum_word_bounds(text, s, e)
        if any(c.isdigit() or c == '_' for c in text[aws:awe]):
            continue

        # 4b. Односимвольный обрывок без точки (инициалы имеют точку "А.").
        if len(val) <= 1:
            continue

        # 4c. Внутрисловный обрывок слева (вне CamelCase-стыка "ФамилияИмя").
        if s > 0 and text[s - 1].isalpha() and not _is_camel_start(text, s):
            continue

        # 4d. Префикс ИМЯ внутри того же слова прямо перед ФАМИЛИЯ со строчной буквы ("александр"+"ова").
        if e < n and text[e].isalpha() and text[e].islower() and e in fam_starts:
            continue

        # 4e. Целиком строчная латиница без явной подписи поля имени.
        if _RE_LATIN_LOWER.fullmatch(val):
            left_line = text[max(0, s - 40):s].split('\n')[-1]
            if not _RE_NAME_EXPLICIT_LEFT.search(left_line):
                continue

        # 4f. Внутри типографских кавычек-елочек названия организации/бренда.
        if blocked_guils and any(gs <= s and e <= ge for gs, ge in blocked_guils):
            continue

        # 4g. Корпоративный суффикс сразу справа на той же строке (без ФАМИЛИЯ/ОТЧЕСТВО слева).
        right_line = text[e:min(n, e + 50)].split('\n')[0]
        if _RE_ORG_SUFFIX_RIGHT.match(right_line):
            has_person_left = any(
                ot in ('ФАМИЛИЯ', 'ОТЧЕСТВО')
                and 0 <= s - oe <= 25
                and '\n' not in text[oe:s]
                for os_, oe, ot in other
            )
            if not has_person_left:
                continue

        kept_names.append((s, e))

    out = other + [(s, e, 'ИМЯ') for s, e in kept_names]
    out.sort(key=lambda x: (x[0], x[1], x[2]))
    return out

# --- Параметры правила для реестра группы g5 ---
RULE_ID: str = 'first_name'
GROUP: str = "g5"
STAGE: str = 'B20'
STAGE_STEP: int = 3
ORDER_IDX: int = 39
ENV_FLAG: str = 'PII_B20_FIRST_NAME'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '774ed339579b63b223d4f9ba8ba47b4f88e2507e39ac6de5c5ba0a6daaacd97c'
AFFECTED_TYPES: tuple[str, ...] = ('ИМЯ', 'ЛОГИН', 'ОТЧЕСТВО')
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b20:first_name'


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

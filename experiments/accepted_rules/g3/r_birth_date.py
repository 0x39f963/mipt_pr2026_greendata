"""Правило постобработки для поля ДАТА_РОЖДЕНИЯ.

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети. Ниже встроен код исходного правила, в конце модуля -
подключение к общему контракту Span.
"""
from __future__ import annotations

from collections import defaultdict as _defaultdict, deque as _deque
from dataclasses import dataclass as _dataclass

try:
    from pii.contracts import Span
except ImportError:  # pragma: no cover - запасной вариант для чтения метаданных вне репозитория
    @_dataclass(frozen=True, slots=True)
    class Span:  # type: ignore[no-redef]
        start: int
        end: int
        type: str
        confidence: float
        source: str = ""

# --- Код исходного правила ---
"""Постобработка для ДАТА_РОЖДЕНИЯ. Без моделей и сети.

Компоненты правила (все операции касаются только типа ДАТА_РОЖДЕНИЯ; интервалы других типов
не удаляются и не перезаписываются):
1. CLEAN (очистка обрывков):
   - обрезанный префикс ISO-даты вида YYYY- перед MM-DD расширяется до полной даты YYYY-MM-DD;
   - удаляются явные неполные фрагменты (начинаются/заканчиваются на '-', примыкают к цифре)
     и не-даты/голые годы без признака рождения в соседнем контексте.
2. BOUND (границы словесных дат):
   - словесная русская дата вида "15 мая 1990" расширяется вправо на суффикс " г." или " года"
     (не захватывая " г.р."), если расширение не пересекает соседний ответ;
   - словесная дата вида "15 мая 1990 г" добирает завершающую точку "." (если не "г.р.").
3. LEFT (левые подписи рождения):
   - находит календарно корректные даты (ДД.ММ.ГГГГ, ДД/ММ/ГГГГ, ДД-ММ-ГГГГ, с пробелами
     вокруг разделителя, ГГГГ-ММ-ДД, ГГГГ/ММ/ДД, ДД.ММ.ГГ, словесные русские и английские даты)
     после явных подписей ("дата рождения", "день рождения", "год рождения", "д.р.", "г.р.",
     "родился/родилась/рожден/род.", "появился на свет", "DOB", "date of birth", "born") с
     поддержкой вопросительных диалогов ("? - "), точки с запятой, переноса строки и до двух
     промежуточных слов без цифр, чужих полей (выдан/паспорт/договор/место рождения) и уже
     найденной даты рождения между подписью и кандидатом.
4. RIGHT (правые маркеры рождения):
   - полная 4-значная дата перед "г.р.", "года рождения", "рождения", "рожд." или перед
     ", место рождения / уроженец / родом из" (при отсутствии чужого поля слева).
5. DIG8 (слитная дата ДДММГГГГ):
   - 8 цифр календарной даты (1920..2025) строго рядом с явной подписью рождения слева или справа.
6. PERSON (ФИО + запятая + дата):
   - полная календарная дата (1920..2020) непосредственно после уже найденного имени/фамилии/отчества
     через запятую (", "), без слов делового документа или выдачи слева.
"""

import re
from datetime import date

TARGET = 'ДАТА_РОЖДЕНИЯ'
PERSON_TYPES = frozenset({'ФАМИЛИЯ', 'ИМЯ', 'ОТЧЕСТВО'})

MONTHS_RU_GEN = (
    'января', 'февраля', 'марта', 'апреля', 'мая', 'июня',
    'июля', 'августа', 'сентября', 'октября', 'ноября', 'декабря',
)
MONTHS_EN = (
    'january', 'february', 'march', 'april', 'may', 'june',
    'july', 'august', 'september', 'october', 'november', 'december',
)
MONTH_MAP: dict[str, int] = {m: i for i, m in enumerate(MONTHS_RU_GEN, 1)}
for _i, _m in enumerate(MONTHS_EN, 1):
    MONTH_MAP[_m] = _i
    MONTH_MAP[_m[:3]] = _i

RU_MON_PAT = '|'.join(MONTHS_RU_GEN)
EN_MON_PAT = '|'.join(sorted(set(MONTHS_EN) | {m[:3] for m in MONTHS_EN}, key=len, reverse=True))

_CYR = 'А-Яа-я\u0401\u0451'
_E_YO = '[е\u0451]'
_HS = r'[ \t\u00a0]'

DATE_CAND_RE = re.compile(
    rf'(?<![\dA-Za-z{_CYR}])(?:'
    r'(?P<y4>\d{4}) ?(?P<s1>[./-]) ?(?P<m1>\d{1,2}) ?(?P=s1) ?(?P<d1>\d{1,2})|'
    r'(?P<d2>\d{1,2}) ?(?P<s2>[./-]) ?(?P<m2>\d{1,2}) ?(?P=s2) ?(?P<y2>\d{4}|\d{2})|'
    rf'(?P<d3>\d{{1,2}}){_HS}+(?P<mn3>{RU_MON_PAT}){_HS}+(?P<y3>\d{{4}})(?:{_HS}+(?:г\.(?!\s*р\b)|года\b))?|'
    rf'(?P<d4>\d{{1,2}})(?:st|nd|rd|th)?{_HS}+(?P<mn4>{EN_MON_PAT})\.?,?{_HS}+(?P<y4e>\d{{4}})|'
    rf'(?P<mn5>{EN_MON_PAT})\.?{_HS}+(?P<d5>\d{{1,2}})(?:st|nd|rd|th)?,?{_HS}+(?P<y5>\d{{4}})'
    rf')(?![\dA-Za-z{_CYR}])',
    re.I,
)

DATE_8DIG_RE = re.compile(r'(?<!\d)(?P<d>\d{2})(?P<m>\d{2})(?P<y>(?:19|20)\d{2})(?!\d)')

VERBAL_RU_CORE_RE = re.compile(rf'^\d{{1,2}}{_HS}+(?:{RU_MON_PAT}){_HS}+\d{{4}}$', re.I)
VERBAL_RU_G_NO_DOT_RE = re.compile(rf'^\d{{1,2}}{_HS}+(?:{RU_MON_PAT}){_HS}+\d{{4}}{_HS}+г$', re.I)
VERBAL_SUFFIX_RE = re.compile(rf'^{_HS}+(?:г\.(?!\s*р\b)|года\b)', re.I)

TRUNC_ISO_RE = re.compile(r'^(?P<y>(?:19|20)\d{2})-$')
TRUNC_ISO_REST_RE = re.compile(r'^(?P<m>\d{2})-(?P<d>\d{2})(?!\d)')
VALID_ANY_DATE_RE = re.compile(
    r'^(?:'
    r'\d{4}\s*[./-]\s*\d{1,2}\s*[./-]\s*\d{1,2}|'
    r'\d{1,2}\s*[./-]\s*\d{1,2}\s*[./-]\s*(?:\d{4}|\d{2})|'
    rf'\d{{1,2}}\s+(?:{RU_MON_PAT})\s+\d{{4}}(?:\s*(?:г\.?|года))?|'
    rf'\d{{1,2}}(?:st|nd|rd|th)?\s+(?:{EN_MON_PAT})\.?,?\s+\d{{4}}|'
    rf'(?:{EN_MON_PAT})\.?\s+\d{{1,2}}(?:st|nd|rd|th)?,?\s+\d{{4}}|'
    r'\d{8}'
    r')$',
    re.I,
)

BIRTH_KW_RE = re.compile(
    r'(?<![\w])(?:'
    rf'(?P<strong_lbl>дат[аыуеой]{{0,2}}\s+(?:[а-я\u0451]+\s+){{0,2}}рождени[яеюй]|'
    r'дат[аыуеой]{0,2}\s+рожд\.?|'
    rf'(?:день|дня|дн{_E_YO}м|дню)\s+рождени[яе]|'
    r'год[ауе]?\s+рождени[яе]|'
    r'д\.?\s*[./]?\s*р\.?|'
    r'г\.?\s*[./]?\s*р\.?|'
    r'd\.?o\.?b\.?|date[_\s-]?of[_\s-]?birth|birth[_\s-]?date|birthdate|birthday)|'
    r'(?P<verb_lbl>родил(?:ся|ась|ись|ся/лась)|'
    r'родивш(?:ийся|аяся|егося|ейся|ихся)|'
    rf'рожд{_E_YO}н(?:а|ы|ный|ная|ного|ной)?|'
    r'род\.|'
    r'появил(?:ся|ась|ись)\s+на\s+свет|'
    r'born)'
    rf')(?![{_CYR}A-Za-z0-9_])',
    re.I,
)

OTHER_FIELD_RE = re.compile(
    rf'(?<![{_CYR}A-Za-z])(?:'
    r'выдан\w*|выдач\w*|регистрац\w*|оформлен\w*|мест[оауе]\s+рожд\w*|'
    r'паспорт\w*|телефон\w*|адрес\w*|договор\w*|контракт\w*|заказ\w*|'
    rf'срок\w*|действ\w*|снилс|инн|огрн|кпп|бик|сч{_E_YO}т\w*|'
    rf'подпис\w*|составл\w*|создан\w*|обновл\w*|при{_E_YO}м\w*|увольн\w*|'
    r'issued|issue\s+date|expir\w*|valid|place\s+of\s+birth|birthplace|address|passport|phone'
    rf')(?![{_CYR}A-Za-z])',
    re.I,
)

RIGHT_BIRTH_DIRECT_RE = re.compile(
    rf'^{_HS}*[,;(]?{_HS}*(?:г\.?\s*р\.?(?![{_CYR}A-Za-z])|года?\s+рождени[яе]|г\.?\s+рождени[яе]|рождени[яе]\b|рожд\.)',
    re.I,
)

RIGHT_BIRTH_PLACE_RE = re.compile(
    rf'^{_HS}*[,;(]{_HS}*(?:мест[оа]\s+рождени[яе]|мест[оа]\s+рожд\.?|урожен(?:ец|ка)|родом\s+из)\b',
    re.I,
)

PERSON_BLOCK_LEFT_RE = re.compile(
    rf'(?<![{_CYR}A-Za-z])(?:'
    r'подпис\w*|утверд\w*|соглас\w*|приказ\w*|договор\w*|контракт\w*|'
    r'акт\b|справк\w*|выдан\w*|выдач\w*|заявлен\w*|составл\w*|принят\w*|'
    r'уволен\w*|назнач\w*|директор\w*|руководител\w*|бухгалтер\w*|'
    r'выполнил\w*|проверил\w*|сдал\w*|принял\w*|регистрац\w*|оформлен\w*|'
    r'дата\s+(?:докум|подпис|состав|догов|прием|выдач|регистр|создан|заполн)\w*|'
    r'signed|approved|issued|created|updated|author|received|date\s+of\s+issue'
    rf')(?![{_CYR}A-Za-z])',
    re.I,
)

WORD_RE = re.compile(r'[а-я\u0451a-z]+', re.I)
SENTENCE_BREAK_RE = re.compile(r'\.\s+[А-Я\u0401A-Z]')


def _parse_cand(m: re.Match) -> tuple[int, int, int, bool] | None:
    """Проверяет календарную дату; возвращает (year, month, day, is_two_digit_year) или None."""
    two_dig = False
    if m.group('y4'):
        y, mo, d = int(m.group('y4')), int(m.group('m1')), int(m.group('d1'))
    elif m.group('d2'):
        d, mo, ys = int(m.group('d2')), int(m.group('m2')), m.group('y2')
        y = int(ys)
        if len(ys) == 2:
            two_dig = True
            y += 2000 if y <= 26 else 1900
    elif m.group('d3'):
        d, mo, y = int(m.group('d3')), MONTH_MAP[m.group('mn3').lower()], int(m.group('y3'))
    elif m.group('d4'):
        d, mo, y = int(m.group('d4')), MONTH_MAP[m.group('mn4').lower()], int(m.group('y4e'))
    else:
        d, mo, y = int(m.group('d5')), MONTH_MAP[m.group('mn5').lower()], int(m.group('y5'))
    if not (1900 <= y <= 2026):
        return None
    try:
        dt = date(y, mo, d)
        if dt > date(2026, 12, 31):
            return None
    except ValueError:
        return None
    return y, mo, d, two_dig


def _overlaps_any(s: int, e: int, spans: list[tuple[int, int, str]]) -> bool:
    for ps, pe, _ in spans:
        if ps < e and s < pe:
            return True
    return False


def apply(
    text: str,
    spans: list,
    *,
    use_clean: bool = True,
    use_bound: bool = True,
    use_left: bool = True,
    use_right: bool = True,
    use_dig8: bool = True,
    use_person: int = 1,
    max_words: int = 2,
) -> list[tuple[int, int, str]]:
    """Применяет постобработку для ДАТА_РОЖДЕНИЯ.

    Вход: последовательность спанов (start, end, type, ...).
    Возвращает отсортированный список кортежей (start, end, type), входной список не меняет.
    """
    n = len(text)
    out: list[tuple[int, int, str]] = [
        (int(sp[0]), int(sp[1]), str(sp[2]))
        for sp in spans
        if 0 <= int(sp[0]) < int(sp[1]) <= n
    ]

    # 1. CLEAN: достраиваем обрезанный YYYY- и снимаем неполные фрагменты и неподписанные не-даты.
    if use_clean:
        cleaned: list[tuple[int, int, str]] = []
        for idx, (s, e, t) in enumerate(out):
            if t != TARGET:
                cleaned.append((s, e, t))
                continue
            val = text[s:e]
            m_tr = TRUNC_ISO_RE.match(val)
            if m_tr:
                m_rest = TRUNC_ISO_REST_RE.match(text[e:e + 6])
                if m_rest:
                    try:
                        date(int(m_tr.group('y')), int(m_rest.group('m')), int(m_rest.group('d')))
                        ne = e + m_rest.end()
                        if ne <= n and not any(
                            ps < ne and e < pe for j, (ps, pe, _) in enumerate(out) if j != idx
                        ):
                            cleaned.append((s, ne, t))
                            continue
                    except ValueError:
                        pass
            if val.startswith('-') or val.endswith('-'):
                continue
            if (s > 0 and text[s - 1].isdigit()) or (e < n and text[e].isdigit()):
                continue
            if not VALID_ANY_DATE_RE.match(val):
                left60 = text[max(0, s - 60):s]
                right30 = text[e:min(n, e + 30)]
                if not BIRTH_KW_RE.search(left60) and not RIGHT_BIRTH_DIRECT_RE.match(right30):
                    continue
            cleaned.append((s, e, t))
        out = cleaned

    # 2. BOUND: расширяем словесные русские даты на " г." / " года".
    if use_bound:
        extended: list[tuple[int, int, str]] = []
        for idx, (s, e, t) in enumerate(out):
            if t == TARGET:
                val = text[s:e]
                ne = e
                if VERBAL_RU_CORE_RE.match(val):
                    msuf = VERBAL_SUFFIX_RE.match(text[e:e + 10])
                    if msuf:
                        ne = e + msuf.end()
                elif VERBAL_RU_G_NO_DOT_RE.match(val):
                    if e < n and text[e] == '.' and not re.match(r'^\.\s*р\b', text[e:e + 5], re.I):
                        ne = e + 1
                if ne > e and ne <= n and not any(
                    ps < ne and e < pe for j, (ps, pe, _) in enumerate(out) if j != idx
                ):
                    e = ne
            extended.append((s, e, t))
        out = extended

    pers_spans = sorted((ps, pe) for ps, pe, pt in out if pt in PERSON_TYPES)

    # 3. Обычные календарные даты (LEFT / RIGHT / PERSON).
    if use_left or use_right or use_person > 0:
        for m in DATE_CAND_RE.finditer(text):
            s, e = m.start(), m.end()
            if _overlaps_any(s, e, out):
                continue
            parsed = _parse_cand(m)
            if parsed is None:
                continue
            y, _mo, _d, two_dig = parsed
            matched = False

            if use_left:
                win_start = max(0, s - 110)
                left110 = text[win_start:s]
                kws = list(BIRTH_KW_RE.finditer(left110))
                if kws:
                    last_kw = kws[-1]
                    kw_abs_end = win_start + last_kw.end()
                    gap = text[kw_abs_end:s]
                    dob_between = any(
                        pt == TARGET and kw_abs_end <= ps and pe <= s
                        for ps, pe, pt in out
                    )
                    if (not dob_between
                            and len(gap) <= 60
                            and gap.count('\n') <= 1
                            and not re.search(r'\d', gap)
                            and not OTHER_FIELD_RE.search(gap)):
                        words = WORD_RE.findall(gap)
                        has_q = '?' in gap
                        has_nl = '\n' in gap
                        is_verb = last_kw.group('verb_lbl') is not None
                        bad_colon = (':' in gap and is_verb and len(words) >= 2)
                        if not bad_colon:
                            if has_q:
                                if '.' not in gap:
                                    if (not has_nl and len(words) <= 2) or (
                                        has_nl and len(words) <= 1 and len(gap) <= 20
                                    ):
                                        matched = True
                            elif has_nl:
                                if len(words) <= 1 and len(gap) <= 25 and '.' not in gap:
                                    matched = True
                            else:
                                if not SENTENCE_BREAK_RE.search(gap) and len(words) <= max_words:
                                    matched = True

            if not matched and use_right and not two_dig:
                right45 = text[e:min(n, e + 45)]
                left40 = text[max(0, s - 40):s]
                if not OTHER_FIELD_RE.search(left40):
                    if RIGHT_BIRTH_DIRECT_RE.match(right45):
                        matched = True
                    elif y <= 2022 and RIGHT_BIRTH_PLACE_RE.match(right45):
                        matched = True

            if not matched and use_person > 0 and not two_dig and 1920 <= y <= 2020:
                prev_p = [pe for ps, pe in pers_spans if pe <= s and s - pe <= 6]
                if prev_p:
                    p_end = max(prev_p)
                    between = text[p_end:s]
                    if between.strip() == ',' and '\n' not in between:
                        n_p = sum(1 for ps, pe in pers_spans if s - 60 <= ps < s)
                        if n_p >= use_person:
                            left70 = text[max(0, s - 70):s]
                            if not PERSON_BLOCK_LEFT_RE.search(left70):
                                matched = True

            if matched:
                out.append((s, e, TARGET))

    # 4. Слитная 8-значная дата ДДММГГГГ только при строгой подписи рождения.
    if use_dig8:
        for m in DATE_8DIG_RE.finditer(text):
            s, e = m.start(), m.end()
            if _overlaps_any(s, e, out):
                continue
            d, mo, y = int(m.group('d')), int(m.group('m')), int(m.group('y'))
            if not (1920 <= y <= 2025):
                continue
            try:
                date(y, mo, d)
            except ValueError:
                continue
            win_start = max(0, s - 60)
            left60 = text[win_start:s]
            right30 = text[e:min(n, e + 30)]
            ok = False
            kws = list(BIRTH_KW_RE.finditer(left60))
            if kws:
                kw_abs_end = win_start + kws[-1].end()
                gap = text[kw_abs_end:s]
                dob_between = any(
                    pt == TARGET and kw_abs_end <= ps and pe <= s
                    for ps, pe, pt in out
                )
                if (not dob_between
                        and len(gap) <= 30
                        and '\n' not in gap
                        and not re.search(r'\d', gap)
                        and not OTHER_FIELD_RE.search(gap)
                        and len(WORD_RE.findall(gap)) <= 2):
                    ok = True
            if not ok and RIGHT_BIRTH_DIRECT_RE.match(right30) and not OTHER_FIELD_RE.search(left60[-30:]):
                ok = True
            if ok:
                out.append((s, e, TARGET))

    out.sort(key=lambda x: (x[0], x[1], x[2]))
    return out

# --- Подключение к общему контракту Span ---
RULE_ID: str = 'birth_date'
GROUP: str = "g3"
STAGE: str = 'B14'
STAGE_STEP: int = 2
ORDER_IDX: int = 20
ENV_FLAG: str = 'PII_B19_BIRTH_DATE'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = 'ae04ca603936a1eec138e1645d53ff2d375882214d0b8e86fd2b0c07c1167562'
AFFECTED_TYPES: tuple[str, ...] = ('ДАТА_РОЖДЕНИЯ',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b19:birth_date'


def apply_spans(text: str, spans: list[Span]) -> list[Span]:
    """Применяет правило к списку Span с сохранением confidence/source нетронутых спанов."""
    text_len = len(text)
    in_spans = list(spans)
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
            result.append(Span(a, b, typ, DEFAULT_CONFIDENCE, DEFAULT_SOURCE))
    return result

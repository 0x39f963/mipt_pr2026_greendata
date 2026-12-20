"""Правило ДАТА_РОЖДЕНИЯ-FN группы reserve: добирает пропущенные даты рождения.

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети.
Существующие ответы не меняются, новые даты добавляются только на свободные места.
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
"""ДАТА_РОЖДЕНИЯ-FN: дополнительное правило последнего шага для ДАТА_РОЖДЕНИЯ. Без моделей и сети.

Работает строго после базового правила ДАТА_РОЖДЕНИЯ и не дублирует его.
Правило только добавляет пропущенные интервалы типа ДАТА_РОЖДЕНИЯ на свободные места
(никогда не удаляет и не изменяет ни один существующий ответ любого из 51 типов).

Компоненты правила:
1. WORDS_RU (дата прописью на русском языке):
   - закрытая грамматика русских порядковых числительных дня (первого..тридцать первого),
     месяца в родительном падеже (января..декабря) и года прописью (тысяча девятьсот ...,
     двухтысячного, две тысячи ...) с опциональным "года" / "г." после явной подписи рождения
     в той же строке без цифр и чужих полей.
2. RIGHT_PHRASE (правая поясняющая подпись рождения в той же строке):
   - полная 4-значная календарная дата, за которой в той же строке (до 45 символов, без цифр,
     без чужих полей и без двоеточия/знака равенства после подписи, чтобы не путать с заголовком
     следующего поля) стоит явная фраза рождения ("дата рождения", "день рождения", "год рождения",
     "г.р.", "д.р."), при отсутствии чужого поля слева.
3. LEFT_SYN (дополнительные левые синонимы рождения, которых нет в базовом правиле):
   - "число [и год] рождения", самостоятельное "рождения" / "рожд." (не "место рождения"),
     "род" без точки перед датой, "появление на свет", "пришел/пришла на свет", "дата р.",
     "д. рожд.", "д/р", "г/р", "др:" в той же строке (до 2 промежуточных слов без цифр,
     чужих полей, межпредложной точки и уже найденной даты рождения между подписью и датой).
4. PERS_EXT (расширение шаблона ФИО + дата):
   - полная 4-значная дата (1920..2020) после уже найденного ФИО с инициалами и запятой
     ("Иван П., ДД.ММ.ГГГГ") либо через запятую с коротким маркером рождения
     ("Иванов, род ДД.ММ.ГГГГ", ", г.р.", ", д.р.", ", др"), без слов делового документа слева.
5. QMARK_DASH (вопросно-ответный диалог с тире перед датой):
   - календарная дата сразу после тире в вопросно-ответной реплике после подписи рождения
     ("...? ... - ДД.ММ.ГГГГ") в пределах той же строки (до 4 слов без цифр и чужих полей).
"""

import re
from datetime import date

TARGET = 'ДАТА_РОЖДЕНИЯ'
PERSON_TYPES = frozenset({'ФАМИЛИЯ', 'ИМЯ', 'ОТЧЕСТВО'})

_CYR = 'А-Яа-я\u0401\u0451'
_E_YO = '[е\u0451]'
_HS = r'[ \t\u00a0]'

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

# 1. Закрытая грамматика русских дат прописью (день 1..31, месяц, год 1900..2026)
_RU_DAYS_ORD_GEN = (
    r'первого|второго|третьего|четв' + _E_YO + r'ртого|пятого|шестого|седьмого|восьмого|девятого|'
    r'десятого|одиннадцатого|двенадцатого|тринадцатого|четырнадцатого|пятнадцатого|шестнадцатого|'
    r'семнадцатого|восемнадцатого|девятнадцатого|двадцатого|'
    r'двадцать\s+первого|двадцать\s+второго|двадцать\s+третьего|двадцать\s+четв' + _E_YO + r'ртого|'
    r'двадцать\s+пятого|двадцать\s+шестого|двадцать\s+седьмого|'
    r'двадцать\s+восьмого|двадцать\s+девятого|тридцатого|тридцать\s+первого'
)
_RU_TENS = r'двадцать|тридцать|сорок|пятьдесят|шестьдесят|семьдесят|восемьдесят|девяносто'
_RU_TENS_ORD_GEN = (
    r'десятого|двадцатого|тридцатого|сорокового|пятидесятого|'
    r'шестидесятого|семидесятого|восьмидесятого|девяностого'
)
_RU_ONES_ORD_GEN = (
    r'первого|второго|третьего|четв' + _E_YO + r'ртого|пятого|шестого|седьмого|восьмого|девятого|'
    r'одиннадцатого|двенадцатого|тринадцатого|четырнадцатого|пятнадцатого|шестнадцатого|'
    r'семнадцатого|восемнадцатого|девятнадцатого'
)
_RU_YEAR_WORDS_GEN = (
    rf'(?:тысяч[аи]\s+девятьсот\s+(?:(?:{_RU_TENS})\s+(?:{_RU_ONES_ORD_GEN})|'
    rf'(?:{_RU_TENS_ORD_GEN})|(?:{_RU_ONES_ORD_GEN}))|'
    r'тысяч[аи]\s+девятисотого|'
    r'двухтысячного|'
    rf'две\s+тысячи\s+(?:(?:{_RU_TENS})\s+(?:{_RU_ONES_ORD_GEN})|'
    rf'(?:{_RU_TENS_ORD_GEN})|(?:{_RU_ONES_ORD_GEN})))'
)
WORDS_RU_DATE_RE = re.compile(
    rf'(?<![{_CYR}A-Za-z0-9])(?:{_RU_DAYS_ORD_GEN})\s+(?:{RU_MON_PAT})\s+{_RU_YEAR_WORDS_GEN}'
    rf'(?:\s+(?:года|г\.))?(?![{_CYR}A-Za-z0-9])',
    re.I,
)

BASE_BIRTH_KW_RE = re.compile(
    r'(?<![\w])(?:'
    rf'дат[аыуеой]{{0,2}}\s+(?:[а-я\u0451]+\s+){{0,2}}рождени[яеюй]|'
    r'дат[аыуеой]{0,2}\s+рожд\.?|'
    rf'(?:день|дня|дн{_E_YO}м|дню)\s+рождени[яе]|'
    r'год[ауе]?\s+рождени[яе]|'
    r'д\.?\s*[./]?\s*р\.?|'
    r'г\.?\s*[./]?\s*р\.?|'
    r'd\.?o\.?b\.?|date[_\s-]?of[_\s-]?birth|birth[_\s-]?date|birthdate|birthday|'
    r'родил(?:ся|ась|ись|ся/лась)|'
    r'родивш(?:ийся|аяся|егося|ейся|ихся)|'
    rf'рожд{_E_YO}н(?:а|ы|ный|ная|ного|ной)?|'
    r'род\.|'
    r'появил(?:ся|ась|ись)\s+на\s+свет|'
    r'born'
    rf')(?![{_CYR}A-Za-z0-9_])',
    re.I,
)

EXTRA_LEFT_KW_RE = re.compile(
    r'(?<![\w])(?:'
    r'числ[оауе]\s+(?:и\s+год\s+|месяц\s+и\s+год\s+)?рождени[яе]|'
    r'рождени[яе]\b|'
    r'рожд\.|'
    rf'(?<![{_CYR}A-Za-z])род(?={_HS}+\d)|'
    r'появлени[яею]\s+на\s+свет|'
    rf'приш{_E_YO}л\s+на\s+свет|пришла\s+на\s+свет|'
    rf'дат[аыуе]\s+р\.?(?![{_CYR}A-Za-z])|'
    r'д\.?\s*рожд\.?|'
    rf'д\s*/\s*р(?![{_CYR}A-Za-z])|'
    rf'г\s*/\s*р(?![{_CYR}A-Za-z])|'
    r'др(?=\s*[:=\-\u2013\u2014]\s*\d)'
    r')',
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

RIGHT_LINE_BIRTH_RE = re.compile(
    rf'(?:дат[аыуеой]{{0,2}}\s+(?:[а-я\u0451]+\s+)?рождени[яе]|'
    r'(?:день|дня|год[ау]?)\s+рождени[яе]|'
    rf'(?<![{_CYR}A-Za-z])[гд]\.?\s*[./]?\s*р\.?(?![{_CYR}A-Za-z]))'
    r'(?!\s*[:=])',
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

PERS_INIT_COMMA_RE = re.compile(rf'^{_HS}+(?:[А-Я\u0401]\.{_HS}*){{1,2}},{_HS}*$')
PERS_COMMA_ABBR_RE = re.compile(rf'^{_HS}*,{_HS}*(?:род\.?|рожд\.?|г\.?\s*р\.?|д\.?\s*р\.?|др){_HS}*[:=]?{_HS}*$', re.I)
MESTO_BEFORE_RE = re.compile(r'мест[оауе]\s*$', re.I)
DASH_END_RE = re.compile(rf'[\-\u2013\u2014]{_HS}*$')
WORD_RE = re.compile(r'[а-я\u0451a-z]+', re.I)
SENTENCE_BREAK_RE = re.compile(r'\.\s+[А-Я\u0401A-Z]')


def _parse_cand(m: re.Match) -> tuple[int, int, int, bool] | None:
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
    use_words: bool = True,
    use_right: bool = True,
    use_left_syn: bool = True,
    use_pers_ext: bool = True,
    use_qmark_dash: bool = True,
) -> list[tuple[int, int, str]]:
    """Добавляет оставшиеся пропуски ДАТА_РОЖДЕНИЯ, ничего не удаляя и не меняя."""
    n = len(text)
    out: list[tuple[int, int, str]] = [
        (int(sp[0]), int(sp[1]), str(sp[2]))
        for sp in spans
        if 0 <= int(sp[0]) < int(sp[1]) <= n
    ]
    pers_spans = sorted((ps, pe) for ps, pe, pt in out if pt in PERSON_TYPES)

    # 1. Даты прописью рядом с явной подписью о рождении
    if use_words:
        for m in WORDS_RU_DATE_RE.finditer(text):
            s, e = m.start(), m.end()
            if _overlaps_any(s, e, out):
                continue
            left60 = text[max(0, s - 60):s]
            kws = list(BASE_BIRTH_KW_RE.finditer(left60)) or list(EXTRA_LEFT_KW_RE.finditer(left60))
            if kws:
                gap = left60[kws[-1].end():]
                if (len(gap) <= 25
                        and '\n' not in gap
                        and not re.search(r'\d', gap)
                        and not OTHER_FIELD_RE.search(gap)):
                    out.append((s, e, TARGET))

    # 2. Обычные календарные даты
    if use_right or use_left_syn or use_pers_ext or use_qmark_dash:
        for m in DATE_CAND_RE.finditer(text):
            s, e = m.start(), m.end()
            if _overlaps_any(s, e, out):
                continue
            parsed = _parse_cand(m)
            if parsed is None:
                continue
            y, _mo, _d, two_dig = parsed
            win_s = max(0, s - 110)
            left110 = text[win_s:s]
            right_line = text[e:min(n, e + 45)].split('\n', 1)[0]
            matched = False

            # 2a. Поясняющая фраза о рождении справа на той же строке (не подпись следующего поля)
            if use_right and not two_dig:
                if (not OTHER_FIELD_RE.search(left110[-40:])
                        and not re.search(r'\d', right_line)
                        and not OTHER_FIELD_RE.search(right_line)
                        and RIGHT_LINE_BIRTH_RE.search(right_line)):
                    matched = True

            # 2b. Расширенные синонимы рождения слева, которых нет в базовом правиле ДАТА_РОЖДЕНИЯ
            if not matched and use_left_syn:
                kws_ex = list(EXTRA_LEFT_KW_RE.finditer(left110))
                if kws_ex:
                    kw = kws_ex[-1]
                    kw_abs_end = win_s + kw.end()
                    gap = text[kw_abs_end:s]
                    before_kw = left110[max(0, kw.start() - 12):kw.start()]
                    is_mesto = bool(MESTO_BEFORE_RE.search(before_kw))
                    dob_btw = any(pt == TARGET and kw_abs_end <= ps and pe <= s for ps, pe, pt in out)
                    if (not is_mesto and not dob_btw
                            and len(gap) <= 35
                            and '\n' not in gap
                            and not re.search(r'\d', gap)
                            and not OTHER_FIELD_RE.search(gap)
                            and not SENTENCE_BREAK_RE.search(gap)
                            and len(WORD_RE.findall(gap)) <= 2):
                        matched = True

            # 2c. Диалог «вопрос - ответ», где прямо перед датой стоит тире (до 4 слов)
            if not matched and use_qmark_dash:
                kws1 = list(BASE_BIRTH_KW_RE.finditer(left110))
                if kws1:
                    kw_abs_end = win_s + kws1[-1].end()
                    gap = text[kw_abs_end:s]
                    dob_btw = any(pt == TARGET and kw_abs_end <= ps and pe <= s for ps, pe, pt in out)
                    if (not dob_btw
                            and '?' in gap
                            and '\n' not in gap
                            and len(gap) <= 50
                            and not re.search(r'\d', gap)
                            and not OTHER_FIELD_RE.search(gap)
                            and len(WORD_RE.findall(gap)) <= 4
                            and DASH_END_RE.search(gap)):
                        matched = True

            # 2d. ФИО + инициалы + "," + дата или ФИО + ", род./г.р. " + дата
            if not matched and use_pers_ext and not two_dig and 1920 <= y <= 2020:
                prev_p = [(s - pe, pe) for ps, pe in pers_spans if pe <= s and 2 <= s - pe <= 16]
                if prev_p:
                    prev_p.sort()
                    pe = prev_p[0][1]
                    btw = text[pe:s]
                    if '\n' not in btw and not PERSON_BLOCK_LEFT_RE.search(left110[-70:]):
                        if PERS_INIT_COMMA_RE.match(btw) or PERS_COMMA_ABBR_RE.match(btw):
                            matched = True

            if matched:
                out.append((s, e, TARGET))

    out.sort(key=lambda x: (x[0], x[1], x[2]))
    return out

# --- Паспорт правила для реестра группы reserve ---
RULE_ID: str = 'birth_date_fn'
GROUP: str = "reserve"
STAGE: str = "RESERVE"
STAGE_STEP: int = 5
ORDER_IDX: int = 60
ENV_FLAG: str = 'PII_RESERVE_BIRTH_DATE_FN'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '77ca57b801e3daabe288fe244d824ef4bff278c1a0b4052bb9759a6acf429a8d'
AFFECTED_TYPES: tuple[str, ...] = ('ДАТА_РОЖДЕНИЯ',)
VENDORED_DEPS: tuple[tuple[str, str], ...] = ()
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'reserve:birth_date_fn'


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

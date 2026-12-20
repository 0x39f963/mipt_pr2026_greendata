"""Правило КАРТА_СРОК-FN группы reserve: добирает пропущенные сроки действия банковских карт.

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети.
Внутрь встроено базовое правило КАРТА_СРОК: его шаблоны и защитные фильтры
используются для поиска кандидатов.
"""
from __future__ import annotations

from collections import defaultdict as _defaultdict, deque as _deque
from dataclasses import dataclass as _dataclass
import sys as _sys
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

# --- Встроенное базовое правило КАРТА_СРОК (на нем строится добор ниже) ---
"""Правило последнего шага для типа КАРТА_СРОК (без моделей).

Детерминированно добавляет пропущенные сроки действия банковских карт на свободные
участки текста (не пересекающиеся с существующими ответами любых типов).
Существующие ответы не изменяются и не удаляются.

Интерфейс:
    apply(text: str, spans: list) -> list
"""

import re
from typing import Any

TARGET_TYPE = 'КАРТА_СРОК'
CARD_ANCHOR_TYPES = frozenset({'КАРТА_PAN', 'КАРТА_CVV', 'КАРТА_PIN'})

# Правдоподобный диапазон лет срока действия банковской карты (недавно истекшие + выпуск вперед).
MIN_YEAR_2 = 18
MAX_YEAR_2 = 45
MIN_YEAR_4 = 2018
MAX_YEAR_4 = 2045

# ---------------------------------------------------------------------------
# Шаблоны кандидатов срока действия карты (месяц 01..12 + год 18..45 / 2018..2045)
# ---------------------------------------------------------------------------

# Группа A1: слэш (с пробелами или без): 08/28, 08/2028, 08 / 28, 08 / 2028
_RE_SLASH = re.compile(
    r'(?<![\dA-Za-zА-Яа-яЁё/.\-])'
    r'(0[1-9]|1[0-2])\s*/\s*(\d{4}|\d{2})'
    r'(?![\dA-Za-zА-Яа-яЁё/\-])'
)

# Группа A2: точка или дефис: 08.28, 08.2028, 08-28, 08-2028
_RE_DOT_DASH = re.compile(
    r'(?<![\dA-Za-zА-Яа-яЁё/.\-])'
    r'(0[1-9]|1[0-2])([.\-])(\d{4}|\d{2})'
    r'(?![\dA-Za-zА-Яа-яЁё/\-])'
)

# Группа A3: ISO YYYY-MM / YYYY/MM: 2028-08
_RE_ISO = re.compile(
    r'(?<![\dA-Za-zА-Яа-яЁё/.\-])'
    r'(20[1-4]\d)[/\-](0[1-9]|1[0-2])'
    r'(?![\dA-Za-zА-Яа-яЁё/\-])(?!\.\d)'
)

# Группа B: название месяца на русском или английском + 4-значный год (май 2028, мая 2028, окт. 2027, May 2028)
_RU_MONTHS = (
    r'(?:январ[ьяею]|феврал[ьяею]|март[аеу]?|апрел[ьяею]|ма[йяею]|'
    r'июн[ьяею]|июл[ьяею]|август[аеу]?|сентябр[ьяею]|октябр[ьяею]|'
    r'ноябр[ьяею]|декабр[ьяею]|'
    r'янв\.?|фев\.?|мар\.?|апр\.?|июн\.?|июл\.?|авг\.?|сент?\.?|окт\.?|ноя\.?|дек\.?)'
)
_EN_MONTHS = (
    r'(?:jan(?:uary)?\.?|feb(?:ruary)?\.?|mar(?:ch)?\.?|apr(?:il)?\.?|may|'
    r'jun(?:e)?\.?|jul(?:y)?\.?|aug(?:ust)?\.?|sept?(?:ember)?\.?|'
    r'oct(?:ober)?\.?|nov(?:ember)?\.?|dec(?:ember)?\.?)'
)
_RE_MONTH_YEAR = re.compile(
    r'(?i)(?<![A-Za-zА-Яа-яЁё\d])'
    r'(?:' + _RU_MONTHS + r'|' + _EN_MONTHS + r')'
    r'\s+(20[1-4]\d)'
    r'(?![\dA-Za-zА-Яа-яЁё])'
)

# Группа C1: месяц и год через пробел: 08 28, 08 2028 (только при сильной подсказке)
_RE_SPACE_MY = re.compile(
    r'(?<![\dA-Za-zА-Яа-яЁё/.\-])'
    r'(0[1-9]|1[0-2])[ \t\u00a0]+(\d{4}|\d{2})'
    r'(?![\dA-Za-zА-Яа-яЁё/\-])(?!\.\d)'
)

# Группа C2: слитные 4 цифры MMYY: 0828 (только при сильной подсказке)
_RE_MMYY = re.compile(
    r'(?<![\dA-Za-zА-Яа-яЁё/.\-*•])'
    r'(0[1-9]|1[0-2])(\d{2})'
    r'(?![\dA-Za-zА-Яа-яЁё/\-*•])(?!\.\d)'
)

# Группа D: прописью под диктовку (месяц 01..12 + год 20..45):
# «ноль восемь двадцать восемь», «двенадцать двадцать семь», «десять тридцать»
_SPOKEN_MON = (
    r'(?:ноль\s+(?:один|одна|два|две|три|четыре|пять|шесть|семь|восемь|девять)|'
    r'десять|одиннадцать|двенадцать)'
)
_SPOKEN_YR = (
    r'(?:(?:двадцать|тридцать)(?:\s+(?:один|два|три|четыре|пять|шесть|семь|восемь|девять))?|'
    r'сорок(?:\s+(?:один|два|три|четыре|пять))?)'
)
_RE_SPOKEN = re.compile(
    r'(?i)(?<![A-Za-zА-Яа-яЁё\d])'
    r'(' + _SPOKEN_MON + r')\s+(' + _SPOKEN_YR + r')'
    r'(?![A-Za-zА-Яа-яЁё\d])'
)

# ---------------------------------------------------------------------------
# Контекстные якоря (банковская карта, срок действия, таблицы, исключения)
# ---------------------------------------------------------------------------

# Быстрый фильтр документа: есть ли вообще намек на банковскую карту или явный срок карты
_RE_DOC_FAST = re.compile(
    r'(?i)(?:карт(?:а|ы|у|е|ой|ою|ам|ах|ами|очк\w*)?(?![а-яё])|'
    r'кредитк\w*|дебетк\w*|дебетовк\w*|пластик\w*|'
    r'visa|master\s?card|maestro|union\s?pay|\bмир\b|\bpan\b|'
    r'\bcvv2?\b|\bcvc2?\b|\bсвв\b|пин-?код|cardholder|держател[ья]|'
    r'valid\s*thru|good\s*thru|exp(?:ir|date|\s*date)?\b|'
    r'\*{2,4}[\s\-]?\d{4}|•{2,4}[\s\-]?\d{4})'
)

# Якорь банковской карты (небанковские карты отсекаются отдельным фильтром)
_RE_CARD_CTX = re.compile(
    r'(?i)(?:(?<![а-яё])карт(?:а|ы|у|е|ой|ою|ам|ах|ами|очк\w*)?(?![а-яё])|'
    r'кредитк\w*|дебетк\w*|дебетовк\w*|пластик\w*|'
    r'\bvisa\b|master\s?card|maestro|union\s?pay|(?<![а-яё])мир(?![а-яё])|'
    r'\bpan\b|\bcvv2?\b|\bcvc2?\b|\bсвв\b|пин-?код|cardholder|держател[ья]|'
    r'банковск\w*\s+карт|кредитн\w*\s+карт|дебетов\w*\s+карт|зарплатн\w*\s+карт|'
    r'платежн\w*\s+карт|платёжн\w*\s+карт|эмитент|'
    r'\*{2,4}[\s\-]?\d{4}|•{2,4}[\s\-]?\d{4})'
)

# Маскированный или полный номер карты рядом
_RE_PAN_NEAR = re.compile(
    r'(?:(?:\*{2,4}|•{2,4}|[xXхХ]{2,4})[\s\-]?\d{4}|'
    r'(?<!\d)\d{4}[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4}(?!\d))'
)

# Сильная подпись срока действия банковской карты.
# Намеренно не включаем «срок годности» и мужской род «годен» (товары/лекарства/талоны/сертификаты),
# кроме женского рода «годна» («карта годна до»).
_RE_EXP_STRONG = re.compile(
    r'(?i)(?:срок\w*(?:\s+(?:действ\w*|оконч\w*|истеч\w*|карт\w*))?(?!\s+годност)|'
    r'действ\w*|(?<![а-яё])годна(?![а-яё])|истек\w*|истеч\w*|оконч\w*|'
    r'перевыпуск\w*|продл\w*|'
    r'valid\s*(?:thru|through|until|to)?|good\s*thru|exp(?:ir\w*|date|_date|\s*date)?\b|'
    r'thru\b|val\s+thru|дата\s+окончания|до\s+конца)'
)

# Явная подпись именно срока карты (действует даже без отдельного слова «карта» рядом)
_RE_EXP_CARD_EXPLICIT = re.compile(
    r'(?i)(?:valid\s*thru|good\s*thru|card\s*exp(?:ir\w*|date)?|card_exp|'
    r'срок\w*\s+(?:действ\w*\s+)?карт\w*|карт\w*\s+(?:действ\w*|годн\w*)\s+до|'
    r'(?:кредитк|дебетк|пластик)\w*\s+(?:действ\w*|годн\w*)\s+до)'
)

# Предлог / разделитель прямо перед датой срока: «до 08/28», «по 08/28», «срок: 08/28»
_RE_DO_PREP = re.compile(
    r'(?i)(?:(?<![A-Za-zА-Яа-яЁё0-9])(?:до|по|until|thru|through)(?![A-Za-zА-Яа-яЁё0-9])|'
    r'(?:срок|действ\w*|годна|exp(?:ir\w*|date)?|valid)\s*[:=\-–—]?)'
    r'[\s:=\"\'«»(\-–—]*\Z'
)

# Короткий разделитель сразу после подписи или PAN
_RE_COLON_SEP = re.compile(r'[:=\-–—]\s*\Z')

# Табличный заголовок столбца срока действия
_RE_TABLE_EXP_HDR = re.compile(
    r'(?i)(?:срок(?!\s+годност)|действ|годна|истек|оконч|exp|valid|thru|мм\s*/\s*гг|mm\s*/\s*yy)'
)

# Признак срока годности товара/продукта/препарата/пропуска/сертификата (не банковской карты)
_RE_SHELF_LIFE = re.compile(
    r'(?i)(?:срок\w*\s+годност|годност\w*|(?<![а-яё])год[её]н(?![а-яё])|'
    r'товар|продукт|лекарств|препарат|аптек|парти[яию]|упаковк|хранен|'
    r'космет|крем\b|таблет|маз[ьи]|витамин|пищев|молок|йогурт|сыр\b|изготов|производ)'
)

# Прямые слова товаров/лекарств (блокируют всегда, даже при упоминании оплаты картой в том же предложении)
_RE_GOODS_STRICT = re.compile(
    r'(?i)(?:товар|продукт|лекарств|препарат|аптек|парти[яию]|упаковк|хранен|'
    r'космет|крем\b|таблет|маз[ьи]|витамин|пищев|молок|йогурт|сыр\b|изготов|производ)'
)

# Признак небанковского документа/карты/ключа/пропуска, у которого есть собственный срок действия
_RE_NON_BANK_OBJ = re.compile(
    r'(?i)(?:договор|контракт|соглашени|доверенност|паспорт|загранпаспорт|'
    r'полис|осаго|каско|\bдмс\b|\bомс\b|страховк|удостоверени|водительск|'
    r'сертификат|лицензи|пропуск|разрешени|патент|свидетельств|аттестат|диплом|'
    r'приказ|справк|больничн|рецепт|акци[яию]|промокод|скидк|купон|гаранти|'
    r'\bэцп\b|\bкэп\b|крипто|токен|домен|\bssl\b|\btls\b|аккаунт|доступ|сесси|парол|'
    r'абонемент|проездн|тройк|стрелк|подорожн|льготн\w*\s+период|грейс|беспроцентн|'
    r'мед\w*\s*карт|амбулаторн\w*\s+карт|сим-?карт|sim-?card|'
    r'бонусн\w*\s+карт|дисконтн\w*\s+карт|скидочн\w*\s+карт|клубн\w*\s+карт|'
    r'подарочн\w*\s+карт|транспортн\w*\s+карт|карт\w*\s+водител|карт\w*\s+проезд|тахограф|'
    r'(?<![A-Za-zА-Яа-яЁё])виз[аыуе](?![A-Za-zА-Яа-яЁё]))'
)

# Не-срок-действия прямо перед датой (дата выдачи, отчетный период, начало периода, операция)
_RE_NON_EXP_LEFT = re.compile(
    r'(?i)(?:выдан\w*|выпущ\w*|открыт\w*|оформлен\w*|рожд\w*|дата\s+рожд\w*|д\.?\s*р\.?|'
    r'операци\w*|транзакц\w*|покупк\w*|списани\w*|зачислен\w*|чек\s+от|выписк\w*\s+за|'
    r'отчет\w*\s+за|отчёт\w*\s+за|начислен\w*\s+за|период\s+с|действ\w*\s+с|'
    r'(?<![A-Za-zА-Яа-яЁё])(?:за|от|с|from|since|issued|opened)(?![A-Za-zА-Яа-яЁё]))'
    r'[\s:=\"\'«»(\-–—]*\Z'
)

# Прямо перед слитным MMYY / MM YY стоят слова, указывающие на хвост PAN / PIN / CVV / сумму / номер
_RE_MMYY_TRAP_LEFT = re.compile(
    r'(?i)(?:\*{2,4}|•{2,4}|[xXхХ]{2,4}|оканчива\w*\s+на|последн\w*\s+(?:4|четыре)|'
    r'хвост|пин-?код|\bpin\b|\bcvv2?\b|\bcvc2?\b|код\s+подтверж|смс-?код|код\s*[:=]?|'
    r'серия|паспорт|номер\s*[:=]?|№|дом|корп|кв\.?|офис|индекс|сумм\w*|руб|₽)\s*\Z'
)

# После MMYY / MM YY идет валюта или единица измерения
_RE_MMYY_TRAP_RIGHT = re.compile(
    r'(?i)^\s*(?:руб|р\.|₽|usd|eur|\$|€|шт|кг|г\.|м|см|км|%|процент|дн|час|мин|сек|кв\.|этаж)'
)

# Перед названием месяца стоит число дня («15 мая 2028» - полная дата, не срок карты)
_RE_DAY_BEFORE = re.compile(r'(?<!\d)(?:0?[1-9]|[12]\d|3[01])[\s.\-]*\Z')

# Признак технического лога / URL / пути / версии на строке
_RE_TECH_LINE = re.compile(
    r'(?i)(?:https?://|ftp://|\b(?:GET|POST|PUT|DELETE|PATCH|HEAD)\s+/|HTTP/\d|'
    r'\b(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|CRITICAL)\b|'
    r'Traceback\s*\(|^\s*commit\s+[0-9a-f]{7,40}\b|^\s*File\s+"|'
    r'/[a-z0-9_.\-]+/[a-z0-9_.\-]+/|v\d+\.\d+\.\d+)'
)

# Явная техническая подпись поля срока карты в JSON/логах
_RE_TECH_CARD_KEY = re.compile(
    r'(?i)(?:card_?exp(?:ir\w*|date)?|exp_?date|expiry|valid_?thru|срок_?действ\w*)["\']?\s*[:=]\s*["\']?\Z'
)


def _valid_year(year_str: str) -> bool:
    yr = int(year_str)
    if len(year_str) == 2:
        return MIN_YEAR_2 <= yr <= MAX_YEAR_2
    return MIN_YEAR_4 <= yr <= MAX_YEAR_4


def _overlaps_any(start: int, end: int, intervals: list[tuple[int, int]]) -> bool:
    for a, b in intervals:
        if min(end, b) > max(start, a):
            return True
    return False


def _line_bounds(text: str, pos: int) -> tuple[int, int]:
    ls = text.rfind('\n', 0, pos) + 1
    le = text.find('\n', pos)
    if le == -1:
        le = len(text)
    return ls, le


def _sentence_bounds(text: str, start: int, end: int) -> tuple[int, int]:
    """Границы текущего предложения (разрыв по переводу строки или .!? + пробел)."""
    # Ищем слева
    left_limit = max(0, start - 260)
    seg_l = text[left_limit:start]
    ss = left_limit
    for sep in ('\n', '. ', '! ', '? ', '.\t', '!\t', '?\t'):
        idx = seg_l.rfind(sep)
        if idx != -1:
            cand = left_limit + idx + len(sep)
            if cand > ss:
                ss = cand
    # Ищем справа
    right_limit = min(len(text), end + 160)
    seg_r = text[end:right_limit]
    se = right_limit
    for sep in ('\n', '. ', '! ', '? ', '.\t', '!\t', '?\t'):
        idx = seg_r.find(sep)
        if idx != -1:
            cand = end + idx
            if cand < se:
                se = cand
    return ss, se


def _is_inside_full_date_or_version(text: str, start: int, end: int, sep: str) -> bool:
    """Отсекает куски полных дат (15.08.28, 08.28.2025, 2028-08-15) и версий (1.08.28)."""
    if start > 0 and text[start - 1] in '0123456789':
        return True
    if end < len(text) and text[end] in '0123456789':
        return True
    if sep in ('.', '/', '-'):
        if start >= 2 and text[start - 1] == sep and text[start - 2].isdigit():
            return True
        if end + 1 < len(text) and text[end] == sep and text[end + 1].isdigit():
            return True
    elif sep == ' ':
        left_tok = text[max(0, start - 4):start]
        if re.search(r'(?<!\d)(?:0?[1-9]|[12]\d|3[01])[ \t\u00a0]+\Z', left_tok):
            return True
    return False


def _table_column_has_exp_header(text: str, start: int, end: int) -> bool:
    """Проверяет заголовок того же столбца таблицы (|, \\t, ;) в пределах 5 строк выше."""
    ls, le = _line_bounds(text, start)
    line = text[ls:le]
    delim = None
    for d in ('|', '\t', ';'):
        if d in line:
            delim = d
            break
    if delim is None:
        return False
    col_idx = line[:start - ls].count(delim)
    cur_end = ls - 1
    for _ in range(5):
        if cur_end <= 0:
            break
        prev_start = text.rfind('\n', 0, cur_end) + 1
        prev_line = text[prev_start:cur_end]
        if delim in prev_line:
            cells = prev_line.split(delim)
            if col_idx < len(cells) and _RE_TABLE_EXP_HDR.search(cells[col_idx]):
                return True
        cur_end = prev_start - 1
    return False


def _nearest_match_dist(pattern: re.Pattern, s: str, from_end: bool = True) -> int | None:
    best = None
    for m in pattern.finditer(s):
        d = (len(s) - m.end()) if from_end else m.start()
        if best is None or d < best:
            best = d
    return best


def _find_clean_card_dist(win: str, from_end: bool) -> int | None:
    """Расстояние до ближайшего банковского якоря, не входящего в небанковский объект."""
    nb_spans = [(m.start(), m.end()) for m in _RE_NON_BANK_OBJ.finditer(win)]
    best = None
    for m in _RE_CARD_CTX.finditer(win):
        if any(a <= m.start() < b for a, b in nb_spans):
            continue
        d = (len(win) - m.end()) if from_end else m.start()
        if best is None or d < best:
            best = d
    return best


def _is_blocked_by_non_bank(
    text: str, start: int, end: int, card_spans: list[tuple[int, int]], ss: int, se: int
) -> bool:
    """True, если в текущем предложении/окне указан срок годности или небанковский объект ближе карты."""
    sent_l = text[max(ss, start - 90):start]
    sent_r = text[end:min(se, end + 40)]

    # 1. Прямая защита от «срок годности» / «годен» / товаров-лекарств в том же предложении
    if _RE_SHELF_LIFE.search(sent_l) or _RE_SHELF_LIFE.search(sent_r):
        if not _RE_EXP_CARD_EXPLICIT.search(sent_l):
            return True

    # 2. Защита от небанковских документов/карт ближе к дате, чем банковский якорь
    nb_left = _nearest_match_dist(_RE_NON_BANK_OBJ, sent_l, from_end=True)
    nb_right = _nearest_match_dist(_RE_NON_BANK_OBJ, sent_r, from_end=False)
    nb_dist = min((d for d in (nb_left, nb_right) if d is not None), default=None)
    if nb_dist is None:
        return False

    card_left = _find_clean_card_dist(sent_l, from_end=True)
    card_right = _find_clean_card_dist(sent_r, from_end=False)
    span_dist = None
    for cs, ce in card_spans:
        if ss <= cs and ce <= start:
            d = start - ce
            span_dist = d if span_dist is None else min(span_dist, d)
        elif end <= cs and ce <= se:
            d = cs - end
            span_dist = d if span_dist is None else min(span_dist, d)

    card_dist = min((d for d in (card_left, card_right, span_dist) if d is not None), default=None)
    if card_dist is None:
        return True
    return nb_dist <= card_dist


def _has_card_in_slice(
    text: str, a: int, b: int, card_spans: list[tuple[int, int]]
) -> bool:
    for cs, ce in card_spans:
        if a <= cs and ce <= b:
            return True
    win = text[a:b]
    if _RE_PAN_NEAR.search(win):
        return True
    return _find_clean_card_dist(win, from_end=True) is not None


def _has_near_pan(text: str, start: int, end: int, card_spans: list[tuple[int, int]]) -> bool:
    for cs, ce in card_spans:
        if (ce <= start and start - ce <= 110) or (cs >= end and cs - end <= 50):
            return True
    win = text[max(0, start - 110):min(len(text), end + 50)]
    return bool(_RE_PAN_NEAR.search(win))


def _accept_candidate(
    text: str,
    start: int,
    end: int,
    kind: str,
    card_spans: list[tuple[int, int]],
    doc_has_card: bool,
) -> bool:
    ls, le = _line_bounds(text, start)
    line = text[ls:le]
    ss, se = _sentence_bounds(text, start, end)

    left_25 = text[max(ss, start - 25):start]
    left_sent = text[max(ss, start - 110):start]
    # Перенос строки допускаем, только если предыдущая строка оканчивается самой подписью срока
    # (например: «Срок действия:\n08/28» или «Срок действия карты\n08/28»), не из чужой фразы
    left_nl = ''
    if ls > 0 and start - ls <= 6:
        prev_nl_end = ls - 1
        prev_nl_start = text.rfind('\n', 0, prev_nl_end) + 1
        prev_line_tail = text[max(prev_nl_start, prev_nl_end - 45):prev_nl_end].strip()
        if prev_line_tail and not prev_line_tail.endswith(('.', '!', '?')):
            left_nl = prev_line_tail

    # 1. Защита от технических логов / URL / путей / версий
    if _RE_TECH_LINE.search(line):
        if not _RE_TECH_CARD_KEY.search(left_sent):
            return False

    # 2. Защита от не-сроков прямо перед датой («выдана 08/24», «за 05/2025», «с 05/25»)
    if _RE_NON_EXP_LEFT.search(left_25):
        return False

    # 3. Защита от срока годности товаров и небанковских документов/карт
    if _is_blocked_by_non_bank(text, start, end, card_spans, ss, se):
        return False

    # 4. Для неоднозначных форматов (MMYY, MM YY) - ловушки по краям
    if kind in ('mmyy', 'space_my'):
        if _RE_MMYY_TRAP_LEFT.search(left_25):
            return False
        right_16 = text[end:min(len(text), end + 16)]
        if _RE_MMYY_TRAP_RIGHT.search(right_16):
            return False

    # 5. Вычисляем силу контекстных подсказок (предложение / подпись на строке выше / таблица)
    exp_explicit = bool(_RE_EXP_CARD_EXPLICIT.search(left_sent) or (left_nl and _RE_EXP_CARD_EXPLICIT.search(left_nl)))
    exp_sent = bool(_RE_EXP_STRONG.search(left_sent) or (left_nl and _RE_EXP_STRONG.search(left_nl)))
    do_right_before = bool(_RE_DO_PREP.search(left_25))
    table_hdr = _table_column_has_exp_header(text, start, end)

    # Локальный карточный якорь: в том же предложении, слева в том же предложении, или в блоке (<= 130 симв.)
    card_in_sent = _has_card_in_slice(text, ss, se, card_spans)
    card_left_in_sent = _has_card_in_slice(text, ss, start, card_spans)
    block_l = max(0, start - 130)
    if '\n\n' in text[block_l:start]:
        block_l = text.rfind('\n\n', block_l, start) + 2
    card_in_block = _has_card_in_slice(text, block_l, min(len(text), end + 50), card_spans)
    pan_in_sent = _has_near_pan(text, start, end, card_spans) and (
        any(ss <= cs and ce <= se for cs, ce in card_spans) or bool(_RE_PAN_NEAR.search(text[ss:se]))
    )
    pan_left_in_sent = _has_near_pan(text, start, end, card_spans) and (
        any(ss <= cs and ce <= start for cs, ce in card_spans) or bool(_RE_PAN_NEAR.search(text[ss:start]))
    )
    pan_near = _has_near_pan(text, start, end, card_spans)

    table_ok = table_hdr and (card_in_block or doc_has_card)

    # 6. Высокоточные решения по группам форматов:
    #    - Явная подпись срока карты или табличный столбец срока карты;
    #    - Подпись срока (срок/действ/годна/exp/valid) + банковская карта в том же блоке;
    #    - Предлог «до/по» прямо перед датой + банковская карта СЛЕВА в том же предложении
    #      (отсекает «до 08/28 при оплате картой»);
    #    - Для слэша дополнительно допускаем позицию рядом с номером карты (PAN) в том же предложении.
    if kind == 'slash':
        if exp_explicit:
            return True
        if table_ok:
            return True
        if exp_sent and (card_in_sent or card_in_block or pan_near):
            return True
        if do_right_before and (card_left_in_sent or pan_left_in_sent):
            return True
        if pan_in_sent and (do_right_before or exp_sent or _RE_COLON_SEP.search(left_25) or card_left_in_sent):
            return True
        return False

    if kind in ('dot_dash', 'iso'):
        if exp_explicit:
            return True
        if table_ok:
            return True
        if exp_sent and (card_in_sent or card_in_block or pan_near):
            return True
        if do_right_before and (card_left_in_sent or pan_left_in_sent):
            return True
        if pan_left_in_sent and card_left_in_sent:
            return True
        return False

    if kind == 'month_year':
        if _RE_DAY_BEFORE.search(left_25):
            return False
        if exp_explicit:
            return True
        if table_ok:
            return True
        if exp_sent and (card_in_sent or card_in_block or pan_near):
            return True
        if do_right_before and (card_left_in_sent or pan_left_in_sent):
            return True
        return False

    if kind == 'space_my':
        if exp_explicit:
            return True
        if table_ok:
            return True
        if exp_sent and (card_in_sent or card_in_block or pan_near):
            return True
        if do_right_before and (card_left_in_sent or pan_left_in_sent):
            return True
        if pan_left_in_sent and (exp_sent or _RE_COLON_SEP.search(left_25)):
            return True
        return False

    if kind == 'mmyy':
        if exp_explicit:
            return True
        if table_ok:
            return True
        if exp_sent and (card_in_sent or card_in_block or pan_near):
            return True
        if do_right_before and (card_left_in_sent or pan_left_in_sent):
            return True
        return False

    if kind == 'spoken':
        if exp_explicit:
            return True
        if exp_sent and (card_in_sent or card_in_block or pan_near):
            return True
        if do_right_before and (card_left_in_sent or pan_left_in_sent):
            return True
        return False

    return False


def _format_new_span(start: int, end: int, sample_span: Any) -> Any:
    """Подстраивает формат добавляемого спана под формат входного списка spans."""
    if sample_span is None:
        return (start, end, TARGET_TYPE)
    n = len(sample_span)
    is_tuple = isinstance(sample_span, tuple)
    if n <= 3:
        return (start, end, TARGET_TYPE) if is_tuple else [start, end, TARGET_TYPE]
    if n == 4:
        vals = (start, end, TARGET_TYPE, 0.90)
        return vals if is_tuple else list(vals)
    vals = (start, end, TARGET_TYPE, 0.90, 'tc_card_expiry')
    return vals if is_tuple else list(vals)


def _base_5dbb_apply(text: str, spans: list) -> list:
    """Правило последнего шага для КАРТА_СРОК.

    Не изменяет и не удаляет существующие ответы в spans; добавляет КАРТА_СРОК
    только на свободные участки текста, не пересекающиеся с уже найденными полями.
    """
    if not text:
        return list(spans)

    card_spans = [(s[0], s[1]) for s in spans if len(s) >= 3 and s[2] in CARD_ANCHOR_TYPES]
    if not card_spans and not _RE_DOC_FAST.search(text):
        return list(spans)

    occupied = [(s[0], s[1]) for s in spans if len(s) >= 2]
    doc_has_card = bool(card_spans) or _has_card_in_slice(text, 0, len(text), card_spans)

    candidates: list[tuple[int, int, str]] = []

    for m in _RE_SLASH.finditer(text):
        if _valid_year(m.group(2)) and not _is_inside_full_date_or_version(text, m.start(), m.end(), '/'):
            candidates.append((m.start(), m.end(), 'slash'))

    for m in _RE_ISO.finditer(text):
        if _valid_year(m.group(1)) and not _is_inside_full_date_or_version(text, m.start(), m.end(), '-'):
            candidates.append((m.start(), m.end(), 'iso'))

    for m in _RE_DOT_DASH.finditer(text):
        sep = m.group(2)
        if _valid_year(m.group(3)) and not _is_inside_full_date_or_version(text, m.start(), m.end(), sep):
            candidates.append((m.start(), m.end(), 'dot_dash'))

    for m in _RE_MONTH_YEAR.finditer(text):
        if _valid_year(m.group(1)):
            candidates.append((m.start(), m.end(), 'month_year'))

    for m in _RE_SPACE_MY.finditer(text):
        if _valid_year(m.group(2)) and not _is_inside_full_date_or_version(text, m.start(), m.end(), ' '):
            candidates.append((m.start(), m.end(), 'space_my'))

    for m in _RE_MMYY.finditer(text):
        if _valid_year(m.group(2)):
            candidates.append((m.start(), m.end(), 'mmyy'))

    for m in _RE_SPOKEN.finditer(text):
        candidates.append((m.start(), m.end(), 'spoken'))

    if not candidates:
        return list(spans)

    sample_span = spans[0] if spans else None
    out = list(spans)

    for start, end, kind in candidates:
        if _overlaps_any(start, end, occupied):
            continue
        if _accept_candidate(text, start, end, kind, card_spans, doc_has_card):
            out.append(_format_new_span(start, end, sample_span))
            occupied.append((start, end))

    return out

# --- Встроенный код исходного правила ---
M = _sys.modules[__name__]

LABEL_WINDOW = 40      # «вплотную»: подпись и значение в одной короткой фразе
SPOKEN_EXP_WINDOW = 300
_RE_LABEL_NEAR = re.compile(
    r'(?i)(?:(?<![а-яё])срок\w*(?!\s+годност)|'
    r'(?:месяц\w*|мм|mm)\s*(?:/|и|,|-)?\s*(?:год\w*|гг(?:гг)?|yy(?:yy)?)(?![а-яёa-z]))'
)


def _candidates(text):
    """Кандидаты по шаблонам и отсечениям базового правила КАРТА_СРОК, с видом записи."""
    out = []
    for m in M._RE_SLASH.finditer(text):
        if M._valid_year(m.group(2)) and not M._is_inside_full_date_or_version(text, m.start(), m.end(), '/'):
            out.append((m.start(), m.end(), 'slash'))
    for m in M._RE_ISO.finditer(text):
        if M._valid_year(m.group(1)) and not M._is_inside_full_date_or_version(text, m.start(), m.end(), '-'):
            out.append((m.start(), m.end(), 'iso'))
    for m in M._RE_DOT_DASH.finditer(text):
        if M._valid_year(m.group(3)) and not M._is_inside_full_date_or_version(text, m.start(), m.end(), m.group(2)):
            out.append((m.start(), m.end(), 'dot_dash'))
    for m in M._RE_MONTH_YEAR.finditer(text):
        if M._valid_year(m.group(1)) and not M._RE_DAY_BEFORE.search(text[max(0, m.start() - 25):m.start()]):
            out.append((m.start(), m.end(), 'month_year'))
    for m in M._RE_SPACE_MY.finditer(text):
        if M._valid_year(m.group(2)) and not M._is_inside_full_date_or_version(text, m.start(), m.end(), ' '):
            out.append((m.start(), m.end(), 'space_my'))
    for m in M._RE_MMYY.finditer(text):
        if M._valid_year(m.group(2)):
            out.append((m.start(), m.end(), 'mmyy'))
    for m in M._RE_SPOKEN.finditer(text):
        out.append((m.start(), m.end(), 'spoken'))
    return out


def _blocked(text, a, b, kind, cs):
    """Защитные фильтры базового правила КАРТА_СРОК в том же порядке."""
    ls, le = M._line_bounds(text, a)
    ss, se = M._sentence_bounds(text, a, b)
    left25 = text[max(ss, a - 25):a]
    if M._RE_TECH_LINE.search(text[ls:le]) and not M._RE_TECH_CARD_KEY.search(text[max(ss, a - 110):a]):
        return True
    if M._RE_NON_EXP_LEFT.search(left25):
        return True
    if M._is_blocked_by_non_bank(text, a, b, cs, ss, se):
        return True
    if kind in ('mmyy', 'space_my'):
        if M._RE_MMYY_TRAP_LEFT.search(left25) or M._RE_MMYY_TRAP_RIGHT.search(text[b:b + 16]):
            return True
    return False


def apply(text, spans, enabled=('L1', 'S1')):
    if not text:
        return list(spans)
    cs = [(s[0], s[1]) for s in spans if len(s) >= 3 and s[2] in M.CARD_ANCHOR_TYPES]
    if not cs and not M._RE_DOC_FAST.search(text):
        return list(spans)
    doc_has_card = bool(cs) or M._has_card_in_slice(text, 0, len(text), cs)
    if not doc_has_card:
        return list(spans)
    occupied = [(s[0], s[1]) for s in spans if len(s) >= 2]
    sample = spans[0] if spans else None
    out = list(spans)
    for a, b, kind in _candidates(text):
        if M._overlaps_any(a, b, occupied) or _blocked(text, a, b, kind, cs):
            continue
        ok = False
        if kind == 'spoken':
            if 'S1' in enabled:
                ok = (bool(M._RE_EXP_STRONG.search(text[max(0, a - SPOKEN_EXP_WINDOW):a]))
                      or bool(M._RE_DO_PREP.search(text[max(0, a - 25):a]))
                      or M._has_near_pan(text, a, b, cs))
        else:
            left = text[max(0, a - LABEL_WINDOW):a]
            if 'L1' in enabled and _RE_LABEL_NEAR.search(left):
                ok = True
        if ok:
            out.append(M._format_new_span(a, b, sample))
            occupied.append((a, b))
    return out

# --- Паспорт правила для реестра группы reserve ---
RULE_ID: str = 'card_expiry_fn'
GROUP: str = "reserve"
STAGE: str = "RESERVE"
STAGE_STEP: int = 2
ORDER_IDX: int = 57
ENV_FLAG: str = 'PII_RESERVE_CARD_EXPIRY_FN'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '175e3cae9799841e627a7e6ace1660d84858718ce3686518e1cf6df78cdae270'
AFFECTED_TYPES: tuple[str, ...] = ('КАРТА_СРОК',)
VENDORED_DEPS: tuple[tuple[str, str], ...] = (('исходное правило КАРТА_СРОК, то же, что в g3/r_card_expiry.py', 'eaffdbaa4a2a09f97e6794a72ba4c96412a3692b0b76e67b014ecc4e03be4662'),)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'reserve:card_expiry_fn'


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

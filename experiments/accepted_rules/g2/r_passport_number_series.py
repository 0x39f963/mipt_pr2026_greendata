"""Правило постобработки для полей ПАСПОРТ_НОМЕР и ПАСПОРТ_СЕРИЯ (один модуль на оба поля).

Автономная копия исходного правила без внешних зависимостей и сетевых вызовов, чтобы его можно
было подключить в образе без сети.
Сохраняет confidence и source на нетронутых Span и гарантирует 0 <= start < end <= len(text).
"""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Sequence

from pii.contracts import Span

RULE_ID: str = 'b11_passport_number_series'
GROUP: str = 'g2'
STAGE: str = 'B11'
ORDER_IDX: int = 1
ENV_FLAG: str = 'PII_B19_PASSPORT_NUMBER_SERIES'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '1dca1725a22ea9ce49b230b763a3f909719c0c73246e304b7982386a7f91e24b'
AFFECTED_TYPES: tuple[str, ...] = ('ПАСПОРТ_НОМЕР', 'ПАСПОРТ_СЕРИЯ')
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = f'tc:{RULE_ID}'

# --- Код исходного правила ---

import re

SpanTuple = tuple[int, int, str]

# Быстрая проверка необходимости запускать парсер на документе.
FAST_PASSPORT_TRIGGER = re.compile(
    r"паспорт|пасп\.?|passport|сери[яию]|сер\.|удостовер|документ|выдан|подразделен|"
    r"уфмс|оуфмс|умвд|оумвд|мвд|овд|увд|гувд",
    re.I,
)

# Год внутри даты вида YYYY-MM-DD, YYYY/MM/DD, YYYY.MM.DD (ложная ПАСПОРТ_СЕРИЯ).
DATE_AFTER_YEAR = re.compile(
    r"(?P<sep>[-/.])(?:0[1-9]|1[0-2])(?P=sep)(?:0[1-9]|[12]\d|3[01])(?!\d)"
)
# Признак, что 4-значный токен является частью даты (до или после).
DATE_BEFORE_4D = re.compile(r"(?:\d{1,2}[./-]\d{1,2}[./-]|\d{1,2}\s+[а-яё]{3,9}\s+)$", re.I)
DATE_AFTER_4D = re.compile(r"^(?:[-/.]\d{2}[-/.]\d{2}(?!\d)|\s*(?:года|году|г\.(?!\s*[А-ЯЁ])))", re.I)

# Продолжение телефонного номера или длинной группы цифр после «DDD DDD».
PHONE_TAIL_AFTER_3_3 = re.compile(r"^[ \u00a0-]\d{2,}")
PHONE_HEAD_BEFORE = re.compile(r"(?:\+7|(?<!\d)8)[ \u00a0(-]{0,3}\d{0,3}[ \u00a0)-]{0,3}$")
INDEX_TAIL_AFTER = re.compile(r"^[ \u00a0]*,[ \u00a0]*(?:г\.|город\b|ул\.|улица\b|обл\.|область\b|край\b|россия\b)", re.I)
# Срок действия справа («действителен до», «годен до») — не внутренний паспорт РФ.
EXPIRY_RIGHT = re.compile(r"^[ \u00a0\t,;–—-]{0,6}(?:действител\w*|годен|срок\s+действия)\s+до\b", re.I)

# Ключевые слова других типов документов и числовых полей (анти-контекст).
NON_PASSPORT_DOC = re.compile(
    r"(?<!\w)(?:в/?у|водительск\w*|удостоверени\w*\s+водител\w*|прав(?:а|ам|ами)?|"
    r"driver(?:'?s)?[ _-]?licen[cs]e|licen[cs]e|"
    r"э?птс|паспорт\w*\s+(?:тс|транспортн\w*)|стс|свидетельств\w*|"
    r"осаго|каско|полис\w*|vin|вин|"
    r"инн|снилс|бик|огрн\w*|кпп|сч[её]т\w*|карт[аыуе]|\bpan\b|cvv|cvc|pin|пин|"
    r"телефон\w*|тел\.?|phone|моб\.?|индекс|zip|postal|postcode|"
    r"код[ _-]?подразделени\w*|к/п|division|department|"
    r"дата\s+(?:выдачи|рождения|регистрации)|дату\s+(?:выдачи|рождения)|"
    r"заказ\w*|артикул\w*|штрих[ -]?код\w*|накладн\w*|контракт\w*|трек[ -]?номер\w*|"
    r"order|tracking|sku|uuid|timestamp|unix|imei|serial|серийн\w*\s+номер\w*)(?!\w)",
    re.I,
)

# Более жесткий барьер между словом «паспорт» и кандидатом.
BETWEEN_BARRIER = re.compile(
    r"(?<!\w)(?:в/?у|водительск\w*|удостоверени\w*\s+водител\w*|driver|licen[cs]e|"
    r"э?птс|паспорт\w*\s+(?:тс|транспортн\w*)|стс|свидетельств\w*|осаго|каско|полис\w*|"
    r"инн|снилс|бик|огрн\w*|кпп|сч[её]т\w*|карт[аыуе]|телефон\w*|тел\.?|phone|"
    r"почтов\w*\s+индекс|индекс|код[ _-]?подразделени\w*|к/п|"
    r"дата\s+(?:выдачи|рождения)|дату\s+(?:выдачи|рождения)|место\s+рождения|"
    r"кем\s+выдан|адрес\w*|email|почт[аые]|зарплат\w*|оклад\w*|заказ\w*|артикул\w*|договор\w*)(?!\w)",
    re.I,
)

# Комбинированная шапка таблицы вида «| паспорт / снилс / инн | », «| паспорт и снилс представителя | ».
TABLE_PASSPORT_HEADER = re.compile(
    r"(?:^|\n|\|)[ \t]*(?:внутренний[ \t]+)?паспорт(?:[ \t]+рф|[ \t]+гражданина[ \t]+рф)?"
    r"(?:[ \t]*(?:/|,|\bи\b)[ \t]*(?:снилс|инн|ву|документ\w*)){0,3}"
    r"(?:[ \t]+[а-яё]{3,20})?[ \t]*\|[ \t]*$",
    re.I,
)

# Паспортный триггер слева (исключая «паспорт тс» / «паспорт транспортного средства» и тех. паспорта).
PASSPORT_WORD = re.compile(
    r"(?<!\w)(?:(?:загран)?паспорт(?:а|у|ом|е|ов|н\w*)?|пасп\.?|passport)"
    r"(?!\s+(?:тс\b|транспортн\w*|объекта\b|изделия\b|оборудования\b|сделки\b|проекта\b|здоровья\b|качества\b|безопасности\b))",
    re.I,
)

# Явные подписи документа без слова «паспорт».
IDENTITY_DOC_KEY = re.compile(
    r"(?<!\w)(?:документ\w*,?\s+удостоверяющ\w*\s+личност\w*|проверк\w*\s+личност\w*|"
    r"сери[яию]\s+и\s+номер\s+документа)(?!\w)",
    re.I,
)

# Правый паспортный контекст после пары (4+6 или 10 слитно).
RIGHT_PASSPORT_CTX = re.compile(
    r"^[ \u00a0\t,.;:–—-]{0,8}(?:"
    r"код[ \u00a0]+подразделени\w*|"
    r"к/п\b|"
    r"кем[ \u00a0]+выдан\b|"
    r"(?:но[ \u00a0]+)?(?:это[ \u00a0]+)?(?:мой[ \u00a0]+|его[ \u00a0]+|е[её][ \u00a0]+|старый[ \u00a0]+|новый[ \u00a0]+)?паспорт\b|"
    r"(?:выдан(?:а|о)?\b.{0,80}?(?:уфмс|оуфмс|умвд|оумвд|мвд|овд|увд|гувд|россии[ \u00a0]+по|по[ \u00a0]+вопросам[ \u00a0]+миграции|\d{2}[./-]\d{2}[./-]\d{4}))"
    r")",
    re.I | re.S,
)
# Код подразделения формата «, 770-001» или «; 770-001» сразу справа.
RIGHT_DEPT_CODE = re.compile(r"^[ \u00a0\t,;.-]{1,4}(?P<code>\d{3}-\d{3})(?!-\d|\d)")

# Прямая склейка слова «паспорт/серия» с цифрами без пробела.
DIRECT_ATTACHED_WORD = re.compile(r"(?:паспорт\w*|сери[яию]|номер\w*)$", re.I)

# Запрет для слитных 10 цифр в технических ключах.
TECH_KEY_LEFT = re.compile(
    r"(?:id|uid|pid|tid|ts|time|timestamp|unix|order|track|phone|tel|inn|snils|bik|card|pan|acc|account|ref|num|code|key|token|hash)"
    r"[ \u00a0]*[:=][ \u00a0]*[\"']?$",
    re.I,
)

# Связка справа от существующей ПАСПОРТ_СЕРИЯ -> ПАСПОРТ_НОМЕР.
AFTER_SERIES_NUM = re.compile(
    r"^(?P<gap>"
    r"[ \u00a0\t]*[\"']?[ \u00a0\t]*,[ \u00a0\t]*[\"']?(?:номер|number|num|no)[\"']?[ \u00a0\t]*:[ \u00a0\t]*[\"']?"
    r"|[ \u00a0\t]*\r?\n[ \u00a0\t]*(?:номер(?:[ \u00a0]+(?:паспорта|документа))?|№)[ \u00a0\t:;–—-]{0,6}"
    r"|[ \u00a0\t,.;:–—/#-]{0,6}(?:(?:и|а)[ \u00a0\t]+)?(?:номер(?:а|ом)?|ном\.?|№|no\.?|num(?:ber)?|n)(?:[ \u00a0\t]+(?:паспорта|документа))?[ \u00a0\t:;–—№#=\"'.,-]{0,8}"
    r"|[ \u00a0\t,]+[иИ][ \u00a0\t]+"
    r"|[ \u00a0\t]*[–—-][ \u00a0\t]*"
    r"|[ \u00a0\t]{1,3}"
    r")(?P<num>(?!000000)(?:\d{6}|\d{3}[ \u00a0]\d{3}))(?!\d)",
    re.I,
)

# Связка слева от существующего ПАСПОРТ_НОМЕР <- ПАСПОРТ_СЕРИЯ.
BEFORE_NUMBER_SER = re.compile(
    r"(?<!\d)(?P<ser>(?!00)\d{2}[ \u00a0-]?\d{2})(?P<gap>"
    r"[ \u00a0\t]*[\"']?[ \u00a0\t]*,[ \u00a0\t]*[\"']?(?:номер|number|num|no)[\"']?[ \u00a0\t]*:[ \u00a0\t]*[\"']?"
    r"|[ \u00a0\t]*[–—-][ \u00a0\t]*серия(?:[ \u00a0\t]+паспорта)?[ \u00a0\t]*\r?\n[ \u00a0\t]*(?:(?:номер(?:[ \u00a0\t]+паспорта)?|№)[ \u00a0\t:;–—-]{0,6})?"
    r"|[ \u00a0\t,.;:–—/#-]{0,6}(?:(?:и|а)[ \u00a0\t]+)?(?:номер(?:а|ом)?|ном\.?|№|no\.?|num(?:ber)?|n)(?:[ \u00a0\t]+(?:паспорта|документа))?[ \u00a0\t:;–—№#=\"'.,-]{0,8}"
    r"|[ \u00a0\t,]+[иИ][ \u00a0\t]+"
    r"|[ \u00a0\t]*[–—-][ \u00a0\t]*"
    r"|[ \u00a0\t]{1,3}"
    r")\Z",
    re.I,
)

# Разделённая пара: серия (4 цифры, возможно с пробелом/дефисом; 00xx допускается только при явном «паспорт» слева) + связка + номер (6 цифр или 3+3).
SPLIT_PAIR_RE = re.compile(
    r"(?<!\d)(?P<ser>(?!0000)\d{2}[ \u00a0-]?\d{2})(?P<gap>"
    r"[ \u00a0\t]*[\"']?[ \u00a0\t]*,[ \u00a0\t]*[\"']?(?:номер|number|num|no)[\"']?[ \u00a0\t]*:[ \u00a0\t]*[\"']?"
    r"|[ \u00a0\t]*\r?\n[ \u00a0\t]*(?:номер(?:[ \u00a0\t]+(?:паспорта|документа))?|№)[ \u00a0\t:;–—-]{0,6}"
    r"|[ \u00a0\t,.;:–—/#-]{0,6}(?:(?:и|а)[ \u00a0\t]+)?(?:номер(?:а|ом)?|ном\.?|№|no\.?|num(?:ber)?|n)(?:[ \u00a0\t]+(?:паспорта|документа))?[ \u00a0\t:;–—№#=\"'.,-]{0,8}"
    r"|[ \u00a0\t,]+[иИ][ \u00a0\t]+"
    r"|[ \u00a0\t№#-]{1,5}"
    r")(?P<num>(?!000000)(?:\d{6}|\d{3}[ \u00a0]\d{3}))(?!\d)",
    re.I,
)

# Слитная 10-значная пара: 4 цифры серии + 6 цифр номера подряд.
GLUED_PAIR_RE = re.compile(
    r"(?<!\d)(?P<ser>(?!00)\d{4})(?P<num>(?!000000)\d{6})(?!\d)"
)

# Одиночный номер формата «DDD DDD» с явной подписью слева.
NUM_3_3_RE = re.compile(r"(?<!\d)(?!000[ \u00a0]000)\d{3}[ \u00a0]\d{3}(?!\d)")
NUM_3_3_LABEL = re.compile(
    r"(?<!\w)(?:номер(?:[ \u00a0]+(?:паспорта|документа))?|ном\.?|№)[ \u00a0\t:;–—-]{0,6}\Z",
    re.I,
)

# Одиночная серия «DD DD» с явной подписью «серия ... —» в паспортном документе.
SINGLE_SERIES_2_2_RE = re.compile(r"(?<!\d)(?!00)\d{2}[ \u00a0]\d{2}(?!\d)")
SINGLE_SERIES_LABEL = re.compile(
    r"(?<!\w)сери[яию](?:[ \u00a0]+(?:паспорта|документа|вот|такая|такой|его|е[её]|моя)){0,3}[ \u00a0\t:;–—-]{1,5}\Z",
    re.I,
)

# Русские числительные для словесной 4-значной серии паспорта.
UNITS_MAP = {
    "ноль": 0, "нуль": 0, "один": 1, "одна": 1, "два": 2, "две": 2,
    "три": 3, "четыре": 4, "пять": 5, "шесть": 6, "семь": 7, "восемь": 8, "девять": 9,
}
TEENS_MAP = {
    "десять": 10, "одиннадцать": 11, "двенадцать": 12, "тринадцать": 13, "четырнадцать": 14,
    "пятнадцать": 15, "шестнадцать": 16, "семнадцать": 17, "восемнадцать": 18, "девятнадцать": 19,
}
TENS_MAP = {
    "двадцать": 20, "тридцать": 30, "сорок": 40, "пятьдесят": 50,
    "шестьдесят": 60, "семьдесят": 70, "восемьдесят": 80, "девяносто": 90,
}
ALL_NUM_WORDS = sorted(set(UNITS_MAP) | set(TEENS_MAP) | set(TENS_MAP), key=len, reverse=True)
NUM_WORD_ALT = "|".join(ALL_NUM_WORDS)
NUM_WORDS_SEQ_RE = re.compile(
    rf"(?<![а-яёА-ЯЁa-zA-Z0-9])(?:{NUM_WORD_ALT})(?:[ \u00a0]+(?:{NUM_WORD_ALT})){{1,3}}(?![а-яёА-ЯЁa-zA-Z0-9])",
    re.I,
)
AFTER_WORDS_SERIES_NUM = re.compile(
    r"^(?:[ \u00a0]*[.,;][ \u00a0]*(?:(?:а|и)[ \u00a0]+)?|[ \u00a0]+(?:и|а)[ \u00a0]+)"
    r"(?:номер(?:[ \u00a0]+(?:паспорта|документа))?|№)"
    r"[ \u00a0,:;–—-]{0,8}"
    r"(?P<num>(?!000000)(?:\d{6}|\d{3}[ \u00a0]\d{3}))?(?!\d)",
    re.I,
)


def _overlaps(start: int, end: int, occupied: list[tuple[int, int]]) -> bool:
    for os_, oe in occupied:
        if start < oe and os_ < end:
            return True
    return False


def _is_valid_two_digit_words(words: list[str]) -> tuple[bool, int]:
    """Проверяет, кодируют ли 1-2 слова ровно 2 цифры (00..99)."""
    if len(words) == 1:
        w = words[0]
        if w in TEENS_MAP:
            return True, TEENS_MAP[w]
        if w in TENS_MAP:
            return True, TENS_MAP[w]
        return False, -1
    if len(words) == 2:
        w1, w2 = words
        if w1 in TENS_MAP and w2 in UNITS_MAP and UNITS_MAP[w2] != 0:
            return True, TENS_MAP[w1] + UNITS_MAP[w2]
        if w1 in UNITS_MAP and w2 in UNITS_MAP:
            return True, UNITS_MAP[w1] * 10 + UNITS_MAP[w2]
    return False, -1


def _is_four_digit_numwords(phrase: str) -> bool:
    """Проверяет, что последовательность из 2..4 русских числительных задаёт ровно 4 цифры."""
    words = [w.lower() for w in phrase.split()]
    n = len(words)
    if n < 2 or n > 4:
        return False
    for split in (1, 2):
        if 1 <= n - split <= 2:
            ok1, v1 = _is_valid_two_digit_words(words[:split])
            ok2, v2 = _is_valid_two_digit_words(words[split:])
            if ok1 and ok2 and v1 > 0:
                return True
    return False


def _valid_left_boundary(text: str, pos: int) -> bool:
    if pos == 0:
        return True
    ch = text[pos - 1]
    if ch.isdigit():
        return False
    if ch.isalpha() or ch == "_":
        return bool(DIRECT_ATTACHED_WORD.search(text[max(0, pos - 20):pos]))
    return True


def _valid_right_boundary(text: str, pos: int, is_3_3: bool) -> bool:
    if pos >= len(text):
        return True
    ch = text[pos]
    if ch.isdigit() or ch.isalpha() or ch == "_":
        return False
    if is_3_3 and PHONE_TAIL_AFTER_3_3.match(text[pos:pos + 6]):
        return False
    return True


def _series_looks_like_date(text: str, ss: int, se: int) -> bool:
    if DATE_BEFORE_4D.search(text[max(0, ss - 25):ss]):
        return True
    if DATE_AFTER_4D.match(text[se:se + 12]):
        return True
    return False


def _has_non_passport_left(text: str, pos: int, window: int = 40) -> bool:
    left = text[max(0, pos - window):pos]
    if TABLE_PASSPORT_HEADER.search(left):
        return False
    chunk = re.split(r"[;\n|]", left)[-1]
    if NON_PASSPORT_DOC.search(chunk):
        last_non = max((m.end() for m in NON_PASSPORT_DOC.finditer(chunk)), default=-1)
        last_pasp = max((m.end() for m in PASSPORT_WORD.finditer(chunk)), default=-1)
        if last_pasp <= last_non:
            return True
    return False


def _has_passport_left_context(text: str, ss: int, *, glued: bool) -> bool:
    left = text[max(0, ss - 80):ss]
    if TABLE_PASSPORT_HEADER.search(left):
        return True
    matches = list(PASSPORT_WORD.finditer(left))
    if matches:
        last_m = matches[-1]
        between = left[last_m.end():]
        max_len = 55 if not glued else 50
        if len(between) <= max_len and between.count("\n") <= 1:
            if not BETWEEN_BARRIER.search(between):
                if not re.search(r"\d{6,}", between):
                    return True
    if not glued:
        id_matches = list(IDENTITY_DOC_KEY.finditer(left))
        if id_matches:
            between = left[id_matches[-1].end():]
            if len(between) <= 35 and between.count("\n") <= 1 and not BETWEEN_BARRIER.search(between):
                wide = text[max(0, ss - 140):min(len(text), ss + 80)]
                if not re.search(r"(?<!\w)(?:в/?у|водительск\w*|э?птс|стс|свидетельств\w*|осаго|полис\w*)(?!\w)", wide, re.I):
                    return True
    return False


def _has_passport_right_context(
    text: str,
    ne: int,
    *,
    glued: bool,
    has_doc_pasp_anchor: bool,
    dept_spans: list[tuple[int, int]],
) -> bool:
    right = text[ne:min(len(text), ne + 100)]
    if RIGHT_PASSPORT_CTX.match(right):
        return True
    dm = RIGHT_DEPT_CODE.match(right)
    if dm:
        cs, ce = ne + dm.start("code"), ne + dm.end("code")
        if any(cs == a and ce == b for a, b in dept_spans):
            return True
        if has_doc_pasp_anchor:
            return True
        if re.search(r"(?:выдан|подразделен|россии\s+по|уфмс|умвд|мвд|овд|паспорт|отдел)", text[ne:min(len(text), ne + 140)], re.I):
            return True
    return False


def _near_anchor_span_strict(
    text: str,
    ss: int,
    ne: int,
    anchor_spans: list[tuple[int, int]],
    vu_spans: list[tuple[int, int]],
    has_existing_pasp_pair: bool,
    max_dist: int = 150,
) -> bool:
    """Контекст по соседнему ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ / ПАСПОРТ_КЕМ_ВЫДАН.

    Срабатывает только если в документе ещё нет пары ПАСПОРТ_СЕРИЯ/ПАСПОРТ_НОМЕР,
    справа нет срока действия «до ...», а слева нет чужой подписи «<слово> номер » или CSV-ключа.
    """
    if not anchor_spans or has_existing_pasp_pair:
        return False
    best_pasp = min(min(abs(a - ne), abs(ss - b)) for a, b in anchor_spans)
    if best_pasp > max_dist:
        return False
    if vu_spans:
        best_vu = min(min(abs(a - ne), abs(ss - b)) for a, b in vu_spans)
        if best_vu <= best_pasp:
            return False
    # Отсекаем «<чужой документ> номер 1234-567890, действителен до ...» и табличные строки «<поле>;1234567890».
    if EXPIRY_RIGHT.match(text[ne:ne + 35]):
        return False
    left25 = text[max(0, ss - 25):ss]
    if re.search(r"(?<!\w)номер[ \u00a0:;–—-]{1,4}\Z", left25, re.I) and not PASSPORT_WORD.search(text[max(0, ss - 55):ss]):
        return False
    if re.search(r"\n[^\n;]{1,30};\s*\Z", text[max(0, ss - 35):ss]):
        return False
    return True


def apply(text: str, spans: list[SpanTuple]) -> list[SpanTuple]:
    """Применяет постобработку для ПАСПОРТ_СЕРИЯ и ПАСПОРТ_НОМЕР."""
    if not text:
        return list(spans)

    # Шаг 1. Удаляем явные ложные ПАСПОРТ_СЕРИЯ (год в дате YYYY-MM-DD / YYYY/MM/DD).
    kept: list[SpanTuple] = []
    for s, e, t in spans:
        if (
            t == "ПАСПОРТ_СЕРИЯ"
            and 0 <= s < e <= len(text)
            and e - s == 4
            and text[s:e].isdigit()
            and DATE_AFTER_YEAR.match(text[e:e + 8])
        ):
            continue
        kept.append((s, e, t))

    # Быстрый выход: если нет ни существующих паспортных спанов, ни якорных слов в тексте.
    has_pasp_span = any(
        t in ("ПАСПОРТ_СЕРИЯ", "ПАСПОРТ_НОМЕР", "ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ", "ПАСПОРТ_КЕМ_ВЫДАН")
        for _, _, t in kept
    )
    if not has_pasp_span and not FAST_PASSPORT_TRIGGER.search(text):
        return kept

    occupied: list[tuple[int, int]] = [(s, e) for s, e, _ in kept]
    added: list[SpanTuple] = []

    def try_add(a: int, b: int, kind: str) -> bool:
        if not (0 <= a < b <= len(text)):
            return False
        if _overlaps(a, b, occupied):
            return False
        occupied.append((a, b))
        added.append((a, b, kind))
        return True

    # Шаг 2. Дополняем половинку уже найденной пары (ПАСПОРТ_СЕРИЯ <-> ПАСПОРТ_НОМЕР).
    existing_series = [(s, e) for s, e, t in kept if t == "ПАСПОРТ_СЕРИЯ"]
    existing_numbers = [(s, e) for s, e, t in kept if t == "ПАСПОРТ_НОМЕР"]

    for ss, se in existing_series:
        tail = text[se:min(len(text), se + 65)]
        m = AFTER_SERIES_NUM.match(tail)
        if not m:
            continue
        gap = m.group("gap")
        if NON_PASSPORT_DOC.search(gap):
            continue
        ns = se + m.start("num")
        ne = se + m.end("num")
        is_3_3 = " " in m.group("num") or "\u00a0" in m.group("num")
        if not _valid_right_boundary(text, ne, is_3_3):
            continue
        if INDEX_TAIL_AFTER.match(text[ne:ne + 25]) and not re.search(r"номер|№", gap, re.I):
            continue
        try_add(ns, ne, "ПАСПОРТ_НОМЕР")

    for ns, ne in existing_numbers:
        head_start = max(0, ns - 65)
        head = text[head_start:ns]
        m = BEFORE_NUMBER_SER.search(head)
        if not m:
            continue
        gap = m.group("gap")
        if NON_PASSPORT_DOC.search(gap):
            continue
        ss = head_start + m.start("ser")
        se = head_start + m.end("ser")
        if not _valid_left_boundary(text, ss):
            continue
        if _series_looks_like_date(text, ss, se):
            continue
        if _has_non_passport_left(text, ss, window=30):
            continue
        try_add(ss, se, "ПАСПОРТ_СЕРИЯ")

    # Обновляем списки опорных спанов.
    all_cur = kept + added
    dept_spans = [(s, e) for s, e, t in all_cur if t == "ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ"]
    anchor_spans = [(s, e) for s, e, t in all_cur if t in ("ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ", "ПАСПОРТ_КЕМ_ВЫДАН")]
    vu_spans = [(s, e) for s, e, t in all_cur if t in ("ВУ_СЕРИЯ", "ВУ_НОМЕР", "ПТС")]
    has_existing_pasp_pair = any(t in ("ПАСПОРТ_СЕРИЯ", "ПАСПОРТ_НОМЕР") for _, _, t in all_cur)
    has_doc_pasp_anchor = bool(anchor_spans) or bool(PASSPORT_WORD.search(text))

    # Шаг 3. Поиск пропущенных полных разделённых пар «серия + номер».
    for m in SPLIT_PAIR_RE.finditer(text):
        ss, se = m.start("ser"), m.end("ser")
        ns, ne = m.start("num"), m.end("num")
        ser_val = m.group("ser")
        gap = m.group("gap")
        is_3_3 = " " in m.group("num") or "\u00a0" in m.group("num")

        if _overlaps(ss, se, occupied) or _overlaps(ns, ne, occupied):
            continue
        if not _valid_left_boundary(text, ss) or not _valid_right_boundary(text, ne, is_3_3):
            continue
        if _series_looks_like_date(text, ss, se):
            continue
        if PHONE_HEAD_BEFORE.search(text[max(0, ss - 12):ss]):
            continue
        if NON_PASSPORT_DOC.search(gap):
            continue
        if _has_non_passport_left(text, ss, window=45):
            continue
        if INDEX_TAIL_AFTER.match(text[ne:ne + 25]) and not re.search(r"паспорт|сери", text[max(0, ss - 40):ss], re.I):
            continue

        left_ok = _has_passport_left_context(text, ss, glued=False)
        # Серия вида «00xx» допускается только при явном слове «паспорт» слева.
        if ser_val.startswith("00") and not left_ok:
            continue

        right_ok = _has_passport_right_context(
            text, ne, glued=False, has_doc_pasp_anchor=has_doc_pasp_anchor, dept_spans=dept_spans
        )
        anc_ok = _near_anchor_span_strict(
            text, ss, ne, anchor_spans, vu_spans, has_existing_pasp_pair, max_dist=150
        )
        if not (left_ok or right_ok or anc_ok):
            continue

        try_add(ss, se, "ПАСПОРТ_СЕРИЯ")
        try_add(ns, ne, "ПАСПОРТ_НОМЕР")

    # Шаг 4. Поиск слитных 10-значных пар «DDDDDDDDDD» -> (4 серия, 6 номер).
    # Только прямой левый или прямой правый паспортный контекст (без дальнего anchor-only).
    for m in GLUED_PAIR_RE.finditer(text):
        ss, se = m.start("ser"), m.end("ser")
        ns, ne = m.start("num"), m.end("num")

        if _overlaps(ss, ne, occupied):
            continue
        if not _valid_left_boundary(text, ss) or not _valid_right_boundary(text, ne, False):
            continue
        if PHONE_HEAD_BEFORE.search(text[max(0, ss - 12):ss]):
            continue
        if TECH_KEY_LEFT.search(text[max(0, ss - 25):ss]):
            continue
        if _has_non_passport_left(text, ss, window=45):
            continue

        left_ok = _has_passport_left_context(text, ss, glued=True)
        right_ok = _has_passport_right_context(
            text, ne, glued=True, has_doc_pasp_anchor=has_doc_pasp_anchor, dept_spans=dept_spans
        )
        if not (left_ok or right_ok):
            continue

        try_add(ss, se, "ПАСПОРТ_СЕРИЯ")
        try_add(ns, ne, "ПАСПОРТ_НОМЕР")

    # Шаг 5. Словесная запись 4-значной серии паспорта + парный номер (включая «DDD DDD»).
    all_cur = kept + added
    cur_numbers = [(s, e) for s, e, t in all_cur if t == "ПАСПОРТ_НОМЕР"]
    for m in NUM_WORDS_SEQ_RE.finditer(text):
        ss, se = m.start(), m.end()
        if _overlaps(ss, se, occupied):
            continue
        if not _is_four_digit_numwords(m.group(0)):
            continue
        if _has_non_passport_left(text, ss, window=35):
            continue

        tail = text[se:min(len(text), se + 45)]
        rm = AFTER_WORDS_SERIES_NUM.match(tail)
        has_num_right = False
        cand_num: tuple[int, int, bool] | None = None
        if rm:
            if rm.group("num"):
                ns = se + rm.start("num")
                ne = se + rm.end("num")
                is_3_3 = " " in rm.group("num") or "\u00a0" in rm.group("num")
                if _valid_right_boundary(text, ne, is_3_3):
                    has_num_right = True
                    cand_num = (ns, ne, is_3_3)
            else:
                after_lbl = se + rm.end()
                if any(0 <= ns - after_lbl <= 6 for ns, _ in cur_numbers):
                    has_num_right = True

        if not has_num_right:
            continue

        left_w = text[max(0, ss - 60):ss]
        wide_ctx = text[max(0, ss - 220):min(len(text), se + 140)]
        if re.search(r"(?<!\w)(?:в/?у|водительск\w*|э?птс|стс|свидетельств\w*|осаго)(?!\w)", wide_ctx, re.I):
            continue
        if not (
            re.search(r"(?<!\w)(?:сери[яию]|сер\.|паспорт\w*|пасп\.?)(?!\w)", left_w, re.I)
            or has_doc_pasp_anchor
            or any(abs(ns - se) <= 45 for ns, _ in cur_numbers)
        ):
            continue

        try_add(ss, se, "ПАСПОРТ_СЕРИЯ")
        if cand_num is not None:
            ns, ne, _ = cand_num
            try_add(ns, ne, "ПАСПОРТ_НОМЕР")

    # Шаг 6. Одиночный ПАСПОРТ_НОМЕР формата «DDD DDD» и одиночная серия «DD DD» с явной подписью.
    for m in NUM_3_3_RE.finditer(text):
        ns, ne = m.start(), m.end()
        if _overlaps(ns, ne, occupied):
            continue
        if not _valid_left_boundary(text, ns) or not _valid_right_boundary(text, ne, True):
            continue
        if PHONE_HEAD_BEFORE.search(text[max(0, ns - 12):ns]):
            continue
        left = text[max(0, ns - 55):ns]
        if not NUM_3_3_LABEL.search(left):
            continue
        if _has_non_passport_left(text, ns, window=55):
            continue
        wide = text[max(0, ns - 160):min(len(text), ne + 80)]
        if re.search(r"(?<!\w)(?:в/?у|водительск\w*|э?птс|стс|свидетельств\w*|осаго|полис\w*)(?!\w)", wide, re.I):
            continue
        if re.search(r"паспорт\w*|пасп\.?|сери[яию]|код[ \u00a0]+подразделени|кем[ \u00a0]+выдан", wide, re.I) or anchor_spans:
            try_add(ns, ne, "ПАСПОРТ_НОМЕР")

    if PASSPORT_WORD.search(text):
        for m in SINGLE_SERIES_2_2_RE.finditer(text):
            ss, se = m.start(), m.end()
            if _overlaps(ss, se, occupied):
                continue
            if not _valid_left_boundary(text, ss) or not _valid_right_boundary(text, se, False):
                continue
            if _series_looks_like_date(text, ss, se):
                continue
            left = text[max(0, ss - 40):ss]
            if not SINGLE_SERIES_LABEL.search(left):
                continue
            if _has_non_passport_left(text, ss, window=45):
                continue
            wide = text[max(0, ss - 140):min(len(text), se + 80)]
            if re.search(r"(?<!\w)(?:в/?у|водительск\w*|э?птс|стс|свидетельств\w*|осаго|полис\w*)(?!\w)", wide, re.I):
                continue
            if PASSPORT_WORD.search(wide):
                try_add(ss, se, "ПАСПОРТ_СЕРИЯ")

    if not added and len(kept) == len(spans):
        return kept
    result = kept + added
    result.sort(key=lambda x: (x[0], x[1], x[2]))
    return result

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

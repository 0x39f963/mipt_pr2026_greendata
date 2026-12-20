"""Правило для поля БИК (банковский идентификационный код).

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети. Ниже встроен код правила и обертка apply_spans,
через которую правило вызывается из реестра группы.
"""
from __future__ import annotations

from collections import defaultdict as _defaultdict, deque as _deque
from dataclasses import dataclass as _dataclass
from typing import Sequence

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
"""Правило последнего шага для типа БИК (затрагивает только этот тип).

Основано на стандарте БИК Банка России (Положение № 762-П):
- Российский БИК всегда состоит ровно из 9 цифр и начинается с «04» (код РФ),
  причем не может быть вырожденным «040000000».
- Допускаются печатные группировки 2-2-2-3 («04 45 25 225») и 3-3-3 («044 525 225»)
  с пробелом или дефисом, а также прописная запись цифрами словами («ноль четыре ...»).

Строгий однотиповый вариант (правило по форме значения):
- Все существующие спаны любых других типов (type != 'БИК') сохраняются без
  удалений, изменений границ, перетипизаций и перестановок:
  [s for s in out if s[2] != 'БИК'] == [s for s in spans if s[2] != 'БИК'].
- Три шага (без моделей, без сети, только стандартная библиотека):
  1. Проверка и расширение уже найденных БИК: расширение обрезанного 3-значного
     префикса «04X» в группировке «04X YYY ZZZ» (только если расширение не
     пересекает ни один другой спан); отсев невалидных предсказаний БИК
     (не 9 цифр, не начинается на «04» или вырожденное «040000000»).
  2. Детекция пропущенных числовых БИК формата «04...» (слитно, 2-2-2-3, 3-3-3)
     строго на свободных (непересекающихся ни с одним существующим спаном любого
     типа) местах в банковском/реквизитном контексте с жесткой защитой от КПП,
     телефонов, дат, URL и служебных ID.
  3. Детекция БИК, записанных русскими числительными прописью («ноль четыре ...»
     -> ровно 9 цифр с префиксом «04») строго на свободных местах в банковском
     контексте.
"""

import re

# 1-к-1 нормализация пробелов и тире (длины и смещения символов сохраняются точно)
_NORMALIZE = str.maketrans({
    **dict.fromkeys('\u00a0\u202f\u205f' + ''.join(map(chr, range(0x2002, 0x200b))), ' '),
    **dict.fromkeys('\u2011\u2013\u2014\u2212', '-'),
})

_WORD_CHAR_RE = re.compile(r'[\dA-Za-zА-Яа-яЁё_]')

# Числовые форматы 9-значного БИК с префиксом 04 (слитно, 2-2-2-3, 3-3-3)
_BIK_NUM_BODY = r'04\d{7}|04([ -])\d{2}\1\d{2}\1\d{3}|04\d([ -])\d{3}\2\d{3}'
_BIK_CAND_RE = re.compile(
    rf'(?<![\dA-Za-zА-Яа-яЁё_+])(?<!\d[./:-])(?:{_BIK_NUM_BODY})(?![\dA-Za-zА-Яа-яЁё_]|[./:-]\d)'
)
_BIK_TRUNC3_RE = re.compile(r'04\d\Z')
_BIK_TRUNC3_TAIL_RE = re.compile(r'([ -])\d{3}\1\d{3}(?![\dA-Za-zА-Яа-яЁё_]|[./:-]\d)')

# Жесткий запрет левого контекста: КПП, другие реквизиты, телефоны, служебные ID
_LEFT_NEG_RE = re.compile(
    r'(?<!\w)(?:'
    r'кпп|kpp|инн|inn|огрн(?:ип)?|ogrn(?:ip)?|снилс|snils|октмо|окато|окпо|'
    r'тел(?:ефон\w*)?\.?|моб(?:ильн\w*)?\.?|факс|phone|tel\.?|fax|'
    r'заказ\w*|договор\w*|контракт\w*|артикул\w*|накладн\w*|приказ\w*|заявк\w*|'
    r'сч[её]т[- ]?фактур\w*|акт\w*|номер\s+документ\w*|'
    r'паспорт\w*|серия|птс|стс|полис\w*|осаго|каско|карт\w*|код\s+подразделен\w*|'
    r'id|uuid|order|sku|tracking|invoice|ticket|ref|build|version|port|pid|uid|gid|'
    r'token|cookie|session|hash|sha\d*|md5'
    r')[\s"\'«»:№#=.,/()–—-]{0,16}\Z',
    re.I,
)
# Пара «ИНН / КПП»: 10-значный ИНН и слеш перед 9-значным КПП (например, Алтай 04...)
_INN_SLASH_RE = re.compile(r'(?<!\d)\d{10}\s*[/\\]\s*\Z')

# Банковский / реквизитный контекст (русский и явные английские термины; без общего слова "account")
_BANK_CTX_WINDOW_RE = re.compile(
    r'(?<!\w)(?:'
    r'бик|bik|bic|ркц|гркц|мфо|свифт|swift|iban|'
    r'банк\w*|банковск\w*|р/с|к/с|р\.?\s*сч\.?|к\.?\s*сч\.?|корсч[её]т\w*|'
    r'расч[её]тн\w*\s+сч[её]т\w*|корр\w*\s+сч[её]т\w*|'
    r'реквизит\w*|инн|кпп|огрн|получател\w*|плательщик\w*|сч[её]т\w*|'
    r'bank\s+(?:code|details|identif\w*|bik|bic)|routing\s+(?:number|code)|correspondent\s+account'
    r')(?!\w)',
    re.I,
)
_ACC20_RE = re.compile(r'(?<!\d)(?:30101|40[5-8]\d{2}|42[36]0\d)\d{15}(?!\d)')
_FIN_PRED_TYPES = frozenset({
    'БАНК', 'РАСЧЕТНЫЙ_СЧЕТ', 'КОРР_СЧЕТ', 'СЧЕТ',
    'ИНН_ЮЛ', 'ОГРН', 'SWIFT', 'IBAN', 'БИК',
})

# Прописные русские числительные
_UNITS = {
    'ноль': 0, 'нуль': 0, 'один': 1, 'одна': 1, 'одно': 1,
    'два': 2, 'две': 2, 'три': 3, 'четыре': 4, 'пять': 5,
    'шесть': 6, 'семь': 7, 'восемь': 8, 'девять': 9,
}
_TEENS = {
    'десять': 10, 'одиннадцать': 11, 'двенадцать': 12, 'тринадцать': 13,
    'четырнадцать': 14, 'пятнадцать': 15, 'шестнадцать': 16,
    'семнадцать': 17, 'восемнадцать': 18, 'девятнадцать': 19,
}
_TENS = {
    'двадцать': 20, 'тридцать': 30, 'сорок': 40, 'пятьдесят': 50,
    'шестьдесят': 60, 'семьдесят': 70, 'восемьдесят': 80, 'девяносто': 90,
}
_HUNDREDS = {
    'сто': 100, 'двести': 200, 'триста': 300, 'четыреста': 400, 'пятьсот': 500,
    'шестьсот': 600, 'семьсот': 700, 'восемьсот': 800, 'девятьсот': 900,
}
_ALL_NUM_WORDS = frozenset(_UNITS) | frozenset(_TEENS) | frozenset(_TENS) | frozenset(_HUNDREDS)
_NUM_WORD_ALT = '|'.join(sorted(_ALL_NUM_WORDS, key=len, reverse=True))
_SPELLED_RUN_RE = re.compile(
    rf'(?<![А-Яа-яЁёA-Za-z\d_])(?:ноль|нуль)(?:[ ]+(?:{_NUM_WORD_ALT})){{4,10}}(?![А-Яа-яЁёA-Za-z\d_])',
    re.I,
)


def _valid_bik_digits(digits: str) -> bool:
    """Проверка 9-значного российского БИК: префикс 04, не вырожденный 040000000."""
    return len(digits) == 9 and digits.startswith('04') and digits[2:] != '0000000'


def _parse_spelled_digits(phrase: str) -> str | None:
    """Преобразует последовательность русских числительных в строку цифр.

    Поддерживает поцифровую запись («ноль четыре четыре ...») и группировки
    десятками/сотнями («ноль четыре сорок пять двадцать пять двести двадцать пять»).
    """
    words = [w.lower().replace('ё', 'е') for w in phrase.split()]
    if not words or words[0] not in ('ноль', 'нуль'):
        return None
    out: list[str] = []
    i = 0
    n = len(words)
    while i < n:
        w = words[i]
        if w in _HUNDREDS:
            val = _HUNDREDS[w]
            i += 1
            if i < n and words[i] in _TEENS:
                val += _TEENS[words[i]]
                i += 1
            elif i < n and words[i] in _TENS:
                val += _TENS[words[i]]
                i += 1
                if i < n and words[i] in _UNITS and _UNITS[words[i]] > 0:
                    val += _UNITS[words[i]]
                    i += 1
            elif i < n and words[i] in _UNITS and _UNITS[words[i]] > 0:
                val += _UNITS[words[i]]
                i += 1
            out.append(str(val))
        elif w in _TENS:
            val = _TENS[w]
            i += 1
            if i < n and words[i] in _UNITS and _UNITS[words[i]] > 0:
                val += _UNITS[words[i]]
                i += 1
            out.append(str(val))
        elif w in _TEENS:
            out.append(str(_TEENS[w]))
            i += 1
        elif w in _UNITS:
            out.append(str(_UNITS[w]))
            i += 1
        else:
            return None
    return ''.join(out)


def _is_left_blocked(norm: str, s: int) -> bool:
    left48 = norm[max(0, s - 48):s]
    if _LEFT_NEG_RE.search(left48) or _INN_SLASH_RE.search(left48):
        return True
    # Внутри URL / пути вроде https://host/041234567
    if s > 0 and norm[s - 1] == '/' and '://' in norm[max(0, s - 80):s]:
        return True
    return False


def _has_bank_context(
    norm: str,
    s: int,
    e: int,
    spans: list[tuple[int, int, str]],
    has_acc20_doc: bool,
) -> bool:
    win = norm[max(0, s - 250):min(len(norm), e + 250)]
    if _BANK_CTX_WINDOW_RE.search(win):
        return True
    if has_acc20_doc:
        return True
    for ps, pe, pt in spans:
        if pt in _FIN_PRED_TYPES and (abs(ps - e) <= 300 or abs(s - pe) <= 300):
            return True
    return False


def _overlaps(a: tuple[int, int], b: tuple[int, int]) -> bool:
    return max(a[0], b[0]) < min(a[1], b[1])


def apply(text: str, spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """Применяет правило последнего шага для БИК, затрагивающее только этот тип.

    Ни один спан с типом != 'БИК' не удаляется, не изменяется и не переставляется.
    """
    if not text:
        return list(spans)

    norm = text.translate(_NORMALIZE)
    n_len = len(norm)
    has_acc20_doc = bool(_ACC20_RE.search(norm))

    # Неприкосновенные спаны всех остальных 50 типов (в исходном порядке)
    non_bik: list[tuple[int, int, str]] = [sp for sp in spans if sp[2] != 'БИК']
    non_bik_ivs: list[tuple[int, int]] = [(s, e) for s, e, _ in non_bik if s < e]

    # Шаг 1: валидация и безопасное расширение уже предсказанных БИК
    bik_out: list[tuple[int, int, str]] = []
    for s, e, t in spans:
        if t != 'БИК':
            continue
        if not (0 <= s < e <= n_len):
            continue
        val = norm[s:e]

        # Расширение обрезанного «04X» в группировке «04X YYY ZZZ» (только если не пересекает другие спаны)
        if _BIK_TRUNC3_RE.fullmatch(val):
            tail = _BIK_TRUNC3_TAIL_RE.match(norm, e)
            left_ok = s == 0 or not _WORD_CHAR_RE.match(norm[s - 1])
            if tail and left_ok:
                cand_e = tail.end()
                if not any(_overlaps((s, cand_e), iv) for iv in non_bik_ivs) and not any(
                    _overlaps((s, cand_e), (bs, be)) for bs, be, _ in bik_out
                ):
                    e = cand_e
                    val = norm[s:e]

        # Валидация числовой или прописной формы БИК
        valid = False
        if re.fullmatch(r'[\d -]+', val):
            digs = ''.join(c for c in val if c.isdigit())
            valid = _valid_bik_digits(digs)
        else:
            spelled = _parse_spelled_digits(val)
            valid = spelled is not None and _valid_bik_digits(spelled)

        if not valid:
            continue
        if any(_overlaps((s, e), (bs, be)) for bs, be, _ in bik_out):
            continue
        bik_out.append((s, e, 'БИК'))

    # Шаги 2–3: добор пропущенных числовых и прописных БИК строго на свободных местах
    # Повторяем до неподвижной точки (обычно 1 проход), чтобы гарантировать строгую идемпотентность.
    while True:
        ctx_spans = non_bik + bik_out
        newly_added: list[tuple[int, int, str]] = []

        # Шаг 2: числовые БИК (04..., 9 цифр) на свободных местах
        for m in _BIK_CAND_RE.finditer(norm):
            cs, ce = m.start(), m.end()
            digs = ''.join(c for c in m.group(0) if c.isdigit())
            if not _valid_bik_digits(digs):
                continue
            if any(_overlaps((cs, ce), iv) for iv in non_bik_ivs):
                continue
            if any(_overlaps((cs, ce), (bs, be)) for bs, be, _ in bik_out):
                continue
            if any(_overlaps((cs, ce), (as_, ae_)) for as_, ae_, _ in newly_added):
                continue
            if _is_left_blocked(norm, cs):
                continue
            if not _has_bank_context(norm, cs, ce, ctx_spans, has_acc20_doc):
                continue
            newly_added.append((cs, ce, 'БИК'))

        # Шаг 3: прописные БИК русскими числительными («ноль четыре ...» -> 9 цифр 04...) на свободных местах
        for m in _SPELLED_RUN_RE.finditer(norm):
            cs, ce = m.start(), m.end()
            digs = _parse_spelled_digits(m.group(0))
            if digs is None or not _valid_bik_digits(digs):
                continue
            if any(_overlaps((cs, ce), iv) for iv in non_bik_ivs):
                continue
            if any(_overlaps((cs, ce), (bs, be)) for bs, be, _ in bik_out):
                continue
            if any(_overlaps((cs, ce), (as_, ae_)) for as_, ae_, _ in newly_added):
                continue
            if _is_left_blocked(norm, cs):
                continue
            if not _has_bank_context(norm, cs, ce, ctx_spans, has_acc20_doc):
                continue
            newly_added.append((cs, ce, 'БИК'))

        if not newly_added:
            break
        bik_out.extend(newly_added)

    # Стабильное слияние: относительный порядок всех non-БИК спанов сохранен абсолютно точно
    bik_out.sort(key=lambda x: (x[0], x[1], x[2]))
    out: list[tuple[int, int, str]] = []
    i = 0
    j = 0
    n_nb = len(non_bik)
    n_bk = len(bik_out)
    while i < n_nb and j < n_bk:
        nb = non_bik[i]
        bk = bik_out[j]
        if (nb[0], nb[1], nb[2]) <= bk:
            out.append(nb)
            i += 1
        else:
            out.append(bk)
            j += 1
    if i < n_nb:
        out.extend(non_bik[i:])
    if j < n_bk:
        out.extend(bik_out[j:])
    return out


# --- Параметры правила для реестра группы g6 ---
RULE_ID: str = "bik"
GROUP: str = "g6"
STAGE: str = "B23"
STAGE_STEP: int = 2
ORDER_IDX: int = 48
ENV_FLAG: str = "PII_B23_BIK"
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = "1fef19842ef6149fa6692f72fc2390352e59d68b6f21678205e21931761adf2e"
AFFECTED_TYPES: tuple[str, ...] = ("БИК",)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = "b23:bik"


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

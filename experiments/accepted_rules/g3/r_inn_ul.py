"""Правило постобработки для поля ИНН_ЮЛ.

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
"""Постобработка для ИНН_ЮЛ.

Добавляет пропущенные 10-значные ИНН юридических лиц только на свободные интервалы,
не изменяя и не удаляя существующие предсказания других типов.

Компоненты правила выводятся из стандартного формата ИНН ЮЛ (10 цифр, контрольная
сумма ФНС по весам 2,4,10,3,5,9,4,6,8, группировка 2-2-5-1) и общепринятой
разметки реквизитов в документах, таблицах и JSON:
1. table_kpp  — явные табличные и парные подписи «ИНН / КПП», «ИНН / КПП / ОГРН»,
                «| ИНН | ... |» (разделители |, ||, пробелы вокруг /, Markdown **).
2. grouped    — стандартная группировка ФНС «XX XX XXXXX X» (2-2-5-1) с обязательной
                проверкой контрольной суммы ФНС при налоговой подписи или КПП рядом.
3. ext_label  — краткие русскоязычные подписи «идентификационный номер» и «налоговый»
                с обязательной проверкой контрольной суммы ФНС.
4. json_key   — составные ключи JSON/KV вида «org_inn», «company_inn», «инн_...»
                (где подчёркивание блокировало границу слова \\w в штатном правиле).
5. kpp_right  — 10-значный номер, непосредственно за которым следует «КПП <9 знаков>».
"""

import re
from typing import Iterable

# Односимвольная нормализация пробелов и тире (сохраняет смещения исходной строки 1:1).
_NORMALIZE = str.maketrans({
    **dict.fromkeys("\u00a0\u202f\u205f" + "".join(map(chr, range(0x2002, 0x200b))), " "),
    **dict.fromkeys("\u2011\u2013\u2212", "-"),
})

_FNS_WEIGHTS_10 = (2, 4, 10, 3, 5, 9, 4, 6, 8)


def is_valid_inn10(digits: list[int]) -> bool:
    """Контрольная сумма 10-значного ИНН ЮЛ по алгоритму ФНС РФ."""
    if len(digits) != 10 or not any(digits):
        return False
    return sum(w * d for w, d in zip(_FNS_WEIGHTS_10, digits)) % 11 % 10 == digits[9]


def _extract_digits(value: str) -> list[int]:
    return [int(ch) for ch in value if ch.isdecimal()]


# Кандидаты значений 10-значного ИНН ЮЛ:
# - сплошные 10 цифр;
# - группировка ФНС 2-2-5-1 (с единым разделителем: пробел, дефис или точка);
# - группировки 4+6 и 2-2-2-2-2 (как в штатном finance.py).
_INN10_CANDIDATE = re.compile(
    r"(?<![\w+])(?:"
    r"\d{10}"
    r"|\d{2}([ .-])\d{2}\1\d{5}\1\d"
    r"|\d{4}[ .-]\d{6}"
    r"|\d{2}([ .-])\d{2}\2\d{2}\2\d{2}\2\d{2}"
    r")(?!\w)"
)

_GROUPED_2251 = re.compile(r"^\d{2}([ .-])\d{2}\1\d{5}\1\d$")

# Запрет продолжения числа слева/справа (защита от обрезки телефонов, дат, 12-значных ИНН ФЛ, версий, IP).
_LEFT_NUM_CONT = re.compile(r"(?:\d[.,:/-]|[+]\d?|\(\d{3}\)\s*)$")
_RIGHT_NUM_CONT = re.compile(r"^(?:[.,:-]\d|[ \t]*\d{2}(?!\d|[./:-]\d)|[a-fA-F]{2,}\b)")
_RIGHT_HEX_OR_UNIT = re.compile(r"^(?:-[0-9a-fA-F]{4}-|\s*(?:руб|₽|р\.|usd|eur|г\.|года|км|м\b|кг|шт|%|px|ms|sec))", re.I)

# Защита от чужих/служебных подписей непосредственно перед значением.
_BLOCK_LEFT = re.compile(
    r"(?<!\w)(?:тел\.?|телефон\w*|факс|phone|fax|mob(?:ile)?|снилс|snils|огрн(?:ип)?|ogrn|"
    r"паспорт\w*|карт[аыуе]|card|pan|сч[её]т\w*|бик|bik|bic|кпп|kpp|"
    r"верси\w*|сборк\w*|релиз\w*|version|build|uuid|order|tracking|sku|imei|"
    r"артикул\w*|заказ\w*|договор\w*|полис\w*|накладн\w*|штрих-?код|"
    r"timestamp|epoch|unix|time_?ms|created_?at|updated_?at|port|pid|uid|gid|"
    r"инн\s*(?:фл|физ\.?\s*лица|физического\s+лица|ип))"
    r"[\s\"'«»:№#=.,–—-]{0,10}$",
    re.I,
)

# Проверка обратной пары «КПП / ИНН» — первый номер после неё является КПП, не ИНН.
_KPP_SLASH_INN_LEFT = re.compile(
    r"(?<!\w)(?:кпп|kpp)\s*/\s*(?:инн|inn)[\s\"'«»*|:№#=.,–—-]{0,16}$",
    re.I,
)

# 1a. Парные подписи «ИНН / КПП» и «ИНН / КПП / ОГРН» (включая Markdown **, таблицы | и ||, пробелы вокруг /).
_PARTY = (
    r"(?:юл|юр\.?\s*лица|юридического\s+лица|организации|компании|фирмы|банка|"
    r"получателя|плательщика|контрагента|поставщика|покупателя|продавца|"
    r"заказчика|исполнителя|подрядчика|клиента|работодателя|арендодателя|арендатора)"
)
_PAIRED_INN_KPP = re.compile(
    rf"(?<!\w)(?:инн|inn)(?:\s+{_PARTY})?\s*/\s*(?:кпп|kpp)(?:\s*/\s*(?:огрн|ogrn))?"
    rf"(?:\s+{_PARTY})?"
    r"[\s\"'«»*_|:=№#.,–—-]{1,18}$",
    re.I,
)

# 1b. Табличная строка «| ИНН | 7712345678 |» (обязателен разделитель | или || между подписью и значением).
_PIPE_INN_ROW = re.compile(
    rf"(?:^|\n|\|)\s*(?:\*\*|__)?(?:инн|inn)(?:\s+{_PARTY})?(?:\*\*|__)?\s*\|{{1,2}}\s*$",
    re.I,
)

# 2. Подпись для сгруппированного ИНН «XX XX XXXXX X» (2-2-5-1).
_GROUPED_LEFT = re.compile(
    rf"(?<!\w)(?:(?:инн|inn)(?:\s+{_PARTY})?|"
    r"налогов\w*(?:\s+номер\w*)?|"
    rf"идентификационн\w*\s+номер\w*(?:\s+(?:налогоплательщика|{_PARTY}))?)"
    r"[\s\"'«»*|:№#=.,–—-]{1,14}$",
    re.I,
)

# 3. Расширенные русскоязычные подписи «идентификационный номер» и «налоговый» (только с валидной КС ФНС).
_EXT_ID_LEFT = re.compile(
    rf"(?<!\w)идентификационн\w*\s+номер\w*(?:\s+(?:налогоплательщика|{_PARTY}))?"
    r"[\s\"'«»*|:№#=.,–—-]{1,14}$",
    re.I,
)
_EXT_TAX_LEFT = re.compile(
    r"(?<!\w)налогов\w*(?:\s+номер\w*)?[\s\"'«»*|:№#=.,–—-]{1,12}$",
    re.I,
)
_REQUISITE_CTX = re.compile(
    r"(?<!\w)(?:кпп|kpp|огрн|ogrn|бик|bik|окпо|р/с|к/с|ооо|пао|ао|зао|оао|"
    r"организац\w*|компан\w*|фирм\w*|контрагент\w*|реквизит\w*|получател\w*|плательщик\w*)(?!\w)",
    re.I,
)

# 4. Составные ключи JSON/KV вида "org_inn": "7712345678", "инн_компании": "7712345678".
# Обязательны кавычки JSON (чтобы не цеплять случайные переменные в коде) и подчёркивание или префикс/суффикс.
_JSON_INN_KEY = re.compile(
    r"""["'](?P<key>(?:[a-zа-яё][a-zа-яё0-9]*_)?(?:inn|инн)(?:_[a-zа-яё][a-zа-яё0-9]*)?)["']\s*:\s*["']?$""",
    re.I,
)
_JSON_FL_SUFFIX = re.compile(r"(?:^|_)(?:fl|фл|phys|физ|person|ip|ип)(?:_|$)", re.I)

# 5. Правый контекст: «; КПП <9 знаков>» / «, КПП <9 знаков>» / « / <9 знаков КПП>».
_RIGHT_KPP_EXPLICIT = re.compile(
    r"^[\s,;:|/]{1,6}(?:кпп|kpp)[\s:=№#–—-]{1,8}\d{4}[0-9A-Za-z]{2}\d{3}(?!\w)",
    re.I,
)
_RIGHT_SLASH_KPP = re.compile(r"^\s*/\s*\d{4}[0-9A-Za-z]{2}\d{3}(?!\w)")

ALL_MODES = ("table_kpp", "grouped", "ext_label", "json_key", "kpp_right")


def _is_blocked_boundary(norm_text: str, start: int, end: int) -> bool:
    left_near = norm_text[max(0, start - 16):start]
    right_near = norm_text[end:min(len(norm_text), end + 24)]
    if _LEFT_NUM_CONT.search(left_near):
        return True
    if _RIGHT_NUM_CONT.match(right_near):
        return True
    if _RIGHT_HEX_OR_UNIT.match(right_near):
        return True
    return False


def apply(
    text: str,
    spans: list[tuple[int, int, str]],
    *,
    modes: Iterable[str] | None = None,
) -> list[tuple[int, int, str]]:
    """Применяет постобработку для ИНН_ЮЛ.

    Вход:
        text  — исходный текст документа.
        spans — список интервалов (start, end, type).
        modes — опциональный набор подправил для абляции (по умолчанию все принятые).
    Выход:
        новый список интервалов (start, end, type), отсортированный по (start, end, type).
        Существующие интервалы не изменяются и не удаляются.
    """
    if not text:
        return list(spans)

    active = set(ALL_MODES) if modes is None else set(modes)
    if not active:
        return list(spans)

    norm_text = text.translate(_NORMALIZE)
    n = len(norm_text)

    occupied = bytearray(n)
    for sp in spans:
        s, e = sp[0], sp[1]
        if 0 <= s < e <= n:
            occupied[s:e] = b"\x01" * (e - s)

    added: list[tuple[int, int, str]] = []

    for m in _INN10_CANDIDATE.finditer(norm_text):
        start, end = m.span()
        if any(occupied[start:end]):
            continue
        if _is_blocked_boundary(norm_text, start, end):
            continue

        raw_val = m.group(0)
        digits = _extract_digits(raw_val)
        if len(digits) != 10 or not any(digits):
            continue
        # Защита от вырожденных последовательностей вроде 1111111111 (при невалидной КС).
        if len(set(digits)) == 1:
            continue

        is_decimal = raw_val.isdecimal()
        ks_ok = is_valid_inn10(digits)

        left96 = norm_text[max(0, start - 96):start]
        right64 = norm_text[end:min(n, end + 64)]

        # Не срабатывать после обратного заголовка «КПП / ИНН» (там первый номер — КПП).
        if _KPP_SLASH_INN_LEFT.search(left96):
            continue

        matched = False

        # 1. Табличные и парные подписи: «ИНН / КПП», «ИНН / КПП / ОГРН», «| ИНН |».
        if not matched and "table_kpp" in active:
            if _PAIRED_INN_KPP.search(left96):
                # В парной подписи «ИНН / КПП» сплошные 10 цифр берём как в finance.py
                # (допускается синтетический/опечаточный ИНН без КС), с разделителями — только с КС.
                if is_decimal or ks_ok:
                    matched = True
            elif _PIPE_INN_ROW.search(left96):
                # В ячейке «| ИНН | 7712345678 |» проверяем, что ячейка заканчивается на значении или /КПП.
                if (is_decimal or ks_ok) and (
                    re.match(r"^\s*(?:\||$|\n)", right64) or _RIGHT_SLASH_KPP.match(right64)
                ):
                    matched = True

        # 2. Группировка ФНС 2-2-5-1 («XX XX XXXXX X») с обязательной КС ФНС.
        if not matched and "grouped" in active:
            if ks_ok and _GROUPED_2251.fullmatch(raw_val):
                if not _BLOCK_LEFT.search(left96):
                    if _GROUPED_LEFT.search(left96) or _RIGHT_KPP_EXPLICIT.match(right64):
                        matched = True

        # 3. Расширенные подписи «идентификационный номер» и «налоговый» с обязательной КС ФНС.
        if not matched and "ext_label" in active:
            if ks_ok and not _BLOCK_LEFT.search(left96):
                if _EXT_ID_LEFT.search(left96):
                    matched = True
                elif _EXT_TAX_LEFT.search(left96):
                    # Для краткой подписи «налоговый» требуем реквизитный контекст рядом.
                    window = norm_text[max(0, start - 160):min(n, end + 120)]
                    if _REQUISITE_CTX.search(window):
                        matched = True

        # 4. Составные ключи JSON ("org_inn": "7712345678", "инн_компании": "7712345678").
        if not matched and "json_key" in active and is_decimal:
            jm = _JSON_INN_KEY.search(left96)
            if jm and not _JSON_FL_SUFFIX.search(jm.group("key")):
                # Проверяем закрытие кавычки/разделителя JSON справа.
                if re.match(r"""^["']?\s*[,}\]]""", right64):
                    matched = True

        # 5. Явный КПП сразу справа («ООО Ромашка, 7712345678; КПП 771201001»).
        if not matched and "kpp_right" in active:
            if (is_decimal or ks_ok) and not _BLOCK_LEFT.search(left96):
                if _RIGHT_KPP_EXPLICIT.match(right64):
                    matched = True

        if matched:
            occupied[start:end] = b"\x01" * (end - start)
            added.append((start, end, "ИНН_ЮЛ"))

    if not added:
        return list(spans)

    out = list(spans) + added
    out.sort(key=lambda x: (x[0], x[1], x[2]))
    return out

# --- Подключение к общему контракту Span ---
RULE_ID: str = 'inn_ul'
GROUP: str = "g3"
STAGE: str = 'B14'
STAGE_STEP: int = 3
ORDER_IDX: int = 21
ENV_FLAG: str = 'PII_B19_INN_UL'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = 'eec4c22621baa734890b73647486ea834413ad9a2803e700738ca42402b47afe'
AFFECTED_TYPES: tuple[str, ...] = ('ИНН_ЮЛ',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b19:inn_ul'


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

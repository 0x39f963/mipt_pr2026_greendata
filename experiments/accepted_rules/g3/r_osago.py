"""Правило постобработки для поля ОСАГО.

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
"""Постобработка для номеров полисов ОСАГО с группировкой цифр.

Без моделей, весов и сети. Только стандартная библиотека Python.

Причина пропусков базового детектора (`pii/rules/identity.py`):
штатный шаблон `ОСАГО` ищет 3 буквы серии + разделитель + строго 10 слитных цифр (`\\d{10}`),
но не распознает стандартную типографскую группировку 10-значного номера полиса ОСАГО
по 3-3-4 цифры через пробел или дефис (например, `ХХХ 012 345 6789` или `ААС-012-345-6789`).

Правило формы (объяснимо без набора данных):
- Серия из 3 букв алфавита полисов ОСАГО (`АВЕКМНОРСТУХ` и латинские двойники `ABEKMHOPCTYX`),
  затем необязательный разделитель (` `, `№`, `-`, тире; без переноса строки, до 4 знаков),
  затем 10 цифр в группировке `3-3-4` с одинаковым разделителем пробелом или дефисом
  (`\\d{3}(?P<sep>[ -])\\d{3}(?P=sep)\\d{4}`), ограниченные `(?<!\\w)` и `(?!\\w)`.
- Все 10 цифр не могут быть нулями (`000 000 0000`).
- Подтверждение по той же логике, что в `pii/rules/identity.py`:
  1) либо явная подпись ОСАГО/полиса слева в окне 96 знаков (без служебных подписей версии/OTP);
  2) либо серия (в верхнем регистре после приведения латинских двойников к кириллице) входит в
     официальный список серий РСА `POLICIES` и слева нет исключающих подписей (`OTHER`, `OTHER_DOC`, `SERVICE`).
- Не трогает и не перекрывает существующие спаны (гарантирует 0 потерь и 0 изменений по остальным 50 типам).
"""

import re
from typing import Iterable

TYPE_NAME = "ОСАГО"

# 1-в-1 нормализация пробелов и тире (сохраняет символьные смещения исходной строки),
# идентична `pii/rules/core.py`.
NORMALIZE = str.maketrans({
    **dict.fromkeys("\u00a0\u202f\u205f" + "".join(map(chr, range(0x2002, 0x200b))), " "),
    **dict.fromkeys("\u2011\u2013\u2014\u2212", "-"),
})

PLATE = r"[авекмнорстухabekmhopctyx]"
CYRILLIC = str.maketrans("ABEKMHOPCTYX", "АВЕКМНОРСТУХ")

# Официальные серии бланков ОСАГО РСА (совпадают с `pii/rules/identity.py`).
POLICIES = frozenset(
    "ААА ВВВ ССС ЕЕЕ ККК МММ ННН РРР ХХХ ТТТ "
    "ААВ ААС ААК ААМ ААН ЕЕК ХХС ТТХ".split()
)

# 3 буквы серии + до 4 знаков разделителя (без перевода строки) + 10 цифр группами 3-3-4.
OSAGO_GROUPED = re.compile(
    rf"(?<!\w)(?P<series>{PLATE}{{3}})[ №-]{{0,4}}"
    r"(?P<d1>\d{3})(?P<sep>[ -])(?P<d2>\d{3})(?P=sep)(?P<d3>\d{4})(?!\w)",
    re.I,
)


def _label(body: str) -> re.Pattern[str]:
    return re.compile(r"(?<!\w)(?:" + body + r""")[\s"'«»:№#=.,*()–—-]{0,12}\Z""", re.I)


# Подписи и исключения из `pii/rules/identity.py` и `pii/rules/core.py`.
OSAGO_KEY = _label(
    r"(?:номер )?(?:(?:е[ -]?)?осаго|полис(?:а)?(?: (?:е[ -]?)?осаго)?|"
    r"(?:e[ -]?)?osago(?:[ _]policy)?|policy[ _](?:no|number))"
)
SERVICE = _label(
    r"верси\w*(?: (?:по|программы|приложения|прошивки))?|сборк\w*|релиз\w*|v|ver|version|build|"
    r"(?:otp|sms|смс|одноразовый)(?:[ :.=–—-]{0,6}(?:код|пароль|pin|пин)(?:-код)?)?|код подтверждения"
)
OTHER = _label(
    r"артикул(?: детали| товара)?|(?:номер )?(?:заказ(?:а|-наряд)?|контракт[а]?|договора?|накладн(?:ая|ой))|"
    r"штрих-?код|id|uuid|order|"
    r"(?:order|shipment|tracking)[ _-]?(?:ref|id|code|number)|трек[ -]?номер|огрнип|imei|"
    r"заявк[аи](?: на доставку)?|код (?:паллеты|товара)|serial(?:[ _-]?(?:no|number))?|"
    r"серийный (?:номер|код)(?: \w{1,20})?\)?|sku|инвентарный номер|"
    r"стс|свидетельство о регистрации(?: тс)?|каско"
)
OTHER_DOC = _label(r"телефон|тел|инн|код|гост")


def _extract_triplet(span) -> tuple[int, int, str]:
    if hasattr(span, "start"):
        return int(span.start), int(span.end), str(span.type)
    return int(span[0]), int(span[1]), str(span[2])


def _is_valid_osago_candidate(norm_text: str, m: re.Match[str], *, require_upper_without_label: bool = True) -> bool:
    digits = m.group("d1") + m.group("d2") + m.group("d3")
    if digits == "0000000000":
        return False

    start = m.start()
    left = norm_text[max(0, start - 96):start]
    if SERVICE.search(left):
        return False

    if OSAGO_KEY.search(left):
        return True

    if OTHER.search(left) or OTHER_DOC.search(left):
        return False

    series_raw = m.group("series")
    if require_upper_without_label and not series_raw.isupper():
        return False

    series_cyr = series_raw.upper().translate(CYRILLIC)
    return series_cyr in POLICIES


def apply(
    text: str,
    spans: Iterable[tuple[int, int, str]],
) -> list[tuple[int, int, str]]:
    """Добавляет пропущенные полисы ОСАГО с группировкой цифр 3-3-4 на свободные места.

    Не изменяет и не удаляет существующие спаны.
    """
    existing = [_extract_triplet(s) for s in spans]
    if not text:
        return existing

    norm_text = text.translate(NORMALIZE)
    added: list[tuple[int, int, str]] = []

    for m in OSAGO_GROUPED.finditer(norm_text):
        a, b = m.start(), m.end()
        # Не пересекаем ни один существующий или уже добавленный спан.
        if any(a < e and s < b for s, e, _ in existing):
            continue
        if any(a < e and s < b for s, e, _ in added):
            continue
        if _is_valid_osago_candidate(norm_text, m):
            added.append((a, b, TYPE_NAME))

    if not added:
        return existing

    out = existing + added
    out.sort(key=lambda x: (x[0], x[1], x[2]))
    return out

# --- Подключение к общему контракту Span ---
RULE_ID: str = 'osago'
GROUP: str = "g3"
STAGE: str = 'B16'
STAGE_STEP: int = 2
ORDER_IDX: int = 30
ENV_FLAG: str = 'PII_B19_OSAGO'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '1224c387ea0c6cf1e4264836f99aef8499ad890834795edfcf339fac93089328'
AFFECTED_TYPES: tuple[str, ...] = ('ОСАГО',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b19:osago'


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

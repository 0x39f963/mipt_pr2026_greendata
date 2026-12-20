"""Правило постобработки для поля ПТС.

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
"""Постобработка для класса ПТС.

Основаны на формальных стандартах документа без подбора по данным:
1. Бумажный ПТС: 2 цифры региона (не 00), 2 буквы серии, 6 цифр номера
   (например, «77 УУ 123456», «77УУ №123456»).
2. Электронный ПТС (ЭПТС, Решение Коллегии ЕЭК № 122): 15 цифр с префиксом
   государства ЕАЭС («164301»–«164304» для РФ) и контрольной цифрой по модулю 11,
   допускаются пробельные или дефисные разделители групп цифр
   (например, «164 301 000 123 456»).
3. Фильтрация ложных срабатываний:
   - невалидная форма (например, 6-значный номер паспорта без серии);
   - 15-значные числа вне стандарта ЭПТС (в частности ОГРНИП с первой цифрой 3/4)
     без явной подписи ПТС;
   - бумажный формат под подписью удостоверения / водительского удостоверения
     без подписи ПТС.

Другие классы сущностей не изменяются.
"""

import re

# Нормализация 1-к-1 (сохраняет смещения в исходной строке).
_NORM_TABLE = str.maketrans({
    **dict.fromkeys("\u00a0\u202f\u205f" + "".join(map(chr, range(0x2002, 0x200b))), " "),
    **dict.fromkeys("\u2011\u2013\u2014\u2212", "-"),
})

# Допустимые формы ПТС.
_PAPER_PTS_RE = re.compile(
    r"^(?!00)\d{2}[ -]?[а-яёa-z]{2}[ №#-]{0,4}\d{6}$",
    re.I,
)
_EPTS_SHAPE_RE = re.compile(r"^\d(?:[ -]?\d){14}$")

# Префиксы ЭПТС государств-членов ЕАЭС (Решение Коллегии ЕЭК № 122):
# 1 + код страны ISO 3166-1 (643 РФ, 112 РБ, 398 РК, 051 РА, 417 КР) + 01..04.
_EAEU_EPTS_PREFIX_RE = re.compile(r"^1(?:643|112|398|051|417)0[1-4]")

# Поиск 15-значного ЭПТС РФ (слитно или с однотипными разделителями групп).
_RF_EPTS_CAND_RE = re.compile(
    r"(?<!\w)(?:"
    r"16430[1-4]\d{9}|"
    r"164(?P<s1>[ -])30[1-4](?:(?P=s1)\d{3}){3}|"
    r"1643(?P<s2>[ -])0[1-4]\d{2}(?P=s2)\d{4}(?P=s2)\d{3}|"
    r"16430[1-4](?P<s3>[ -])\d{3}(?P=s3)\d{3}(?P=s3)\d{3}|"
    r"16430[1-4][ -]\d{9}|"
    r"1(?P<s4>[ -])643(?P=s4)0[1-4](?:(?P=s4)\d{3}){3}"
    r")(?!\w)"
)

# Явные подписи ПТС / ЭПТС (включая падежные формы и «паспорт автомобиля»).
_PTS_CUE_RE = re.compile(
    r"(?<!\w)(?:"
    r"э[\s-]?птс|птс|e[\s-]?pts|pts|"
    r"(?:электронн\w+\s+)?паспорт\w*\s+(?:тс|транспортн\w+\s+средств\w*|автомобил\w*|машин\w*|авто)"
    r")(?!\w)",
    re.I,
)

# Подпись ПТС непосредственно перед значением.
_PTS_IMMEDIATE_RE = re.compile(
    r"(?<!\w)(?:"
    r"э[\s-]?птс|птс|e[\s-]?pts|pts|"
    r"(?:электронн\w+\s+)?паспорт\w*\s+(?:тс|транспортн\w+\s+средств\w*|автомобил\w*|машин\w*|авто)"
    r")(?:[\s\"'«»:№#=.,*()–—-]|сери[яию]|сер\.|номер\w*|ном\.|no\.?|number){0,24}\Z",
    re.I,
)

# Явные подписи чужих 15-значных идентификаторов непосредственно перед значением.
_NON_PTS_15_IMMEDIATE_RE = re.compile(
    r"(?<!\w)(?:огрнип|ogrnip|imei|омс|енп)"
    r"[\s\"'«»:№#=.,*()–—-]{0,12}\Z",
    re.I,
)
_NON_PTS_15_GAP_RE = re.compile(r"(?<!\w)(?:огрнип|ogrnip|imei|омс|енп)(?!\w)", re.I)

# Подпись удостоверения / водительского удостоверения перед значением бумажного формата.
_VU_OR_UDOS_LABEL_RE = re.compile(
    r"(?<!\w)(?:"
    r"в/?у|водительск\w*(?:\s+(?:удостоверени\w*|прав\w*))?|"
    r"удостоверени\w*(?:\s+водителя)?|"
    r"driver(?:'s|s)?[\s_-]*licen[cs]e"
    r")(?:[\s\"'«»:№#=.,*()–—-]{0,12}(?:сери[яию](?:\s+и\s+номер\w*)?|сер\.|номер\w*|ном\.|№|no\.?))?"
    r"[\s\"'«»:№#=.,*()–—-]{0,12}\Z",
    re.I,
)

# Запрещенные контексты перед добавлением нового ЭПТС без явной подписи ПТС.
_ADD_BLOCK_RE = re.compile(
    r"(?<!\w)(?:огрнип|ogrnip|imei|омс|енп|телефон\w*|тел\.?|инн|снилс|гост|"
    r"верси\w*|сборк\w*|релиз\w*|штрих-?код|трек[ -]?номер|заказ\w*|договор\w*|артикул\w*)"
    r"[\s\"'«»:№#=.,*()–—-]{0,12}\Z",
    re.I,
)


def _epts_checksum_ok(digits: str) -> bool:
    return len(digits) == 15 and digits.isdecimal() and (int(digits[:-1]) % 11 % 10 == int(digits[-1]))


def _overlaps_any(start: int, end: int, intervals: list[tuple[int, int]]) -> bool:
    for a, b in intervals:
        if a < end and start < b:
            return True
    return False


def apply(
    text: str,
    spans: list[tuple[int, int, str]],
    *,
    enable_filter_shape: bool = True,
    enable_filter_epts15: bool = True,
    enable_filter_vu: bool = True,
    enable_add_spaced: bool = True,
    enable_add_context: bool = True,
) -> list[tuple[int, int, str]]:
    """Применяет постобработку для класса ПТС.

    Параметры enable_* оставлены для воспроизводимой проверки вклада подправил;
    в рабочем вызове apply(text, spans) все подправила включены.
    """
    if not text:
        return list(spans)

    t_norm = text.translate(_NORM_TABLE)
    out: list[tuple[int, int, str]] = []

    for sp in spans:
        a, b, kind = int(sp[0]), int(sp[1]), sp[2]
        if kind != "ПТС":
            out.append((a, b, kind))
            continue

        val = t_norm[a:b]
        is_paper = bool(_PAPER_PTS_RE.fullmatch(val))
        is_epts15 = bool(_EPTS_SHAPE_RE.fullmatch(val))

        if enable_filter_shape and not (is_paper or is_epts15):
            continue

        left96 = t_norm[max(0, a - 96):a]

        if enable_filter_epts15 and is_epts15:
            digits = re.sub(r"\D", "", val)
            if _NON_PTS_15_IMMEDIATE_RE.search(left96):
                continue
            if not _EAEU_EPTS_PREFIX_RE.match(digits) and not _PTS_IMMEDIATE_RE.search(left96):
                continue

        if enable_filter_vu and is_paper:
            if _VU_OR_UDOS_LABEL_RE.search(left96) and not _PTS_IMMEDIATE_RE.search(left96):
                continue

        out.append((a, b, kind))

    if enable_add_spaced or enable_add_context:
        occupied = [(a, b) for a, b, _ in out]
        for m in _RF_EPTS_CAND_RE.finditer(t_norm):
            s, e = m.span()
            if _overlaps_any(s, e, occupied):
                continue
            raw = t_norm[s:e]
            digits = re.sub(r"\D", "", raw)
            is_spaced = not raw.isdecimal()
            left96 = t_norm[max(0, s - 96):s]
            if _ADD_BLOCK_RE.search(left96):
                continue

            accept = False
            if enable_add_spaced and is_spaced and _epts_checksum_ok(digits):
                accept = True
            elif enable_add_context:
                pts_hits = list(_PTS_CUE_RE.finditer(left96))
                if pts_hits:
                    gap = left96[pts_hits[-1].end():]
                    if gap.count("\n") <= 1 and not _NON_PTS_15_GAP_RE.search(gap):
                        accept = True

            if accept:
                out.append((s, e, "ПТС"))
                occupied.append((s, e))

    out.sort(key=lambda x: (x[0], x[1], x[2]))
    return out

# --- Подключение к общему контракту Span ---
RULE_ID: str = 'pts'
GROUP: str = "g3"
STAGE: str = 'B15'
STAGE_STEP: int = 5
ORDER_IDX: int = 26
ENV_FLAG: str = 'PII_B19_PTS'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '55aa2fea5889fcaf91deb51a2da0aa652c7d3bed3615ab27eda6595f27f2f139'
AFFECTED_TYPES: tuple[str, ...] = ('ПТС',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b19:pts'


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

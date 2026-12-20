"""Правило для поля IBAN (международный номер банковского счета).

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
"""Правило последнего шага для типа IBAN (ISO 13616: контроль длины и mod-97, добор валидных IBAN).

Только стандартная библиотека Python, без моделей, сети и подгонки под отдельные документы.
Интерфейс: apply(text: str, spans: list) -> list.
"""

import re

TARGET_TYPE = "IBAN"

# Официальный реестр национальных длин IBAN по стандарту ISO 13616 (86 стран).
ISO_IBAN_LENGTHS: dict[str, int] = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22,
    "BH": 22, "BI": 27, "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24,
    "DE": 22, "DJ": 27, "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24, "FI": 18,
    "FK": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27,
    "GT": 28, "HN": 28, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23, "IS": 26,
    "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LC": 32, "LI": 21, "LT": 20,
    "LU": 20, "LV": 21, "LY": 25, "MC": 27, "MD": 24, "ME": 22, "MK": 19, "MN": 20,
    "MR": 27, "MT": 31, "MU": 30, "NI": 28, "NL": 18, "NO": 15, "OM": 23, "PK": 24,
    "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "RU": 33, "SA": 24,
    "SC": 31, "SD": 18, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "SO": 23, "ST": 25,
    "SV": 28, "TL": 23, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20,
    "YE": 30,
}

# Односимвольная нормализация пробелов и тире (сохраняет индексы символов).
_NORMALIZE = str.maketrans({
    **dict.fromkeys("\u00a0\u202f\u205f" + "".join(map(chr, range(0x2002, 0x200b))), " "),
    **dict.fromkeys("\u2011\u2013\u2212", "-"),
})

# Явная подпись IBAN перед значением.
_IBAN_LABEL = re.compile(
    r"(?<!\w)(?:iban(?:[\s_-]*(?:number|no\.?|code|номер))?|ибан|"
    r"международн\w*\s+номер\w*\s+(?:банковск\w*\s+)?сч[её]т\w*)"
    r"[\s\"'«:№#=.,()\-–—]{0,16}\Z",
    re.I,
)

# Банковский/платежный контекст (для добора mod-97 валидных IBAN с нестандартной длиной).
_BANK_CONTEXT = re.compile(
    r"(?<!\w)(?:iban|ибан|swift|bic|свифт|бик|bank|банк\w*|account|счет\w*|сч[её]т\w*|"
    r"payment|платеж\w*|плат[её]ж\w*|transfer|перевод\w*|beneficiary|получател\w*|реквизит\w*|wire|sepa)(?!\w)",
    re.I,
)

# Кандидат IBAN: допускает одиночный пробел/дефис в любом месте, включая разрыв контрольных цифр ("GB8 2...").
_IBAN_CAND = re.compile(
    r"(?<!\w)[A-Z]{2}[ -]?\d[ -]?\d(?:[ -]?[A-Z0-9]){11,30}(?!\w)"
)

# Отдельная строка с печатной 4-символьной группировкой IBAN (для проверки на точной длине).
_STANDALONE_GRP4_LINE = re.compile(
    r"^[ \t]*([A-Z]{2}\d{2}(?: [A-Z0-9]{4}){3,7}(?: [A-Z0-9]{1,3})?)[ \t]*$"
)


def _mod97_ok(compact: str) -> bool:
    """Проверка контрольной суммы ISO 13616 (MOD 97-10)."""
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", compact):
        return False
    rearranged = compact[4:] + compact[:4]
    rem = 0
    for ch in rearranged:
        if ch.isdigit():
            rem = (rem * 10 + (ord(ch) - 48)) % 97
        else:
            val = ord(ch) - 55  # 'A' -> 10 .. 'Z' -> 35
            rem = (rem * 100 + val) % 97
    return rem == 1


def _has_iban_overlap(a: int, b: int, spans: list) -> bool:
    for s in spans:
        if s[2] == TARGET_TYPE and a < s[1] and s[0] < b:
            return True
    return False


def apply(
    text: str,
    spans: list,
    *,
    enable_filter: bool = True,
    enable_mod97_recall: bool = True,
    enable_standalone_grp4: bool = True,
) -> list:
    """Фильтрует ложные IBAN без mod-97 и национальной длины и добирает пропущенные валидные IBAN.

    Другие типы в spans не изменяются и не удаляются.
    """
    if not text:
        return list(spans)

    norm = text.translate(_NORMALIZE)
    out: list = []

    # 1. Фильтрация ложных IBAN: если у предсказанного IBAN одновременно неверна контрольная
    # сумма ISO 13616 (mod-97 != 1), не совпадает национальная длина реестра ISO 13616
    # и нет явной подписи IBAN слева, такой спан снимается.
    for s in spans:
        if s[2] != TARGET_TYPE or not enable_filter:
            out.append(s)
            continue
        a, b = s[0], s[1]
        raw = norm[a:b]
        compact = re.sub(r"[\s\-]+", "", raw).upper()
        cc = compact[:2]
        exp_len = ISO_IBAN_LENGTHS.get(cc)
        len_ok = exp_len is not None and len(compact) == exp_len
        chk_ok = _mod97_ok(compact)
        left64 = norm[max(0, a - 64):a]
        has_lbl = bool(_IBAN_LABEL.search(left64))
        if not chk_ok and not len_ok and not has_lbl:
            continue
        out.append(s)

    added: list[tuple[int, int, str]] = []

    # 2. Добор пропущенных IBAN, прошедших строгую проверку контрольной суммы ISO 13616 (mod-97 == 1):
    # - с пробелом между кодом страны и контрольными цифрами ("DE 89 ...") при точной национальной длине;
    # - с известным кодом страны ISO 13616 и mod-97 == 1 в банковском контексте (при отклонении длины на 1 знак).
    if enable_mod97_recall:
        for m in _IBAN_CAND.finditer(norm):
            a, b = m.span()
            if _has_iban_overlap(a, b, out) or _has_iban_overlap(a, b, added):
                continue
            raw = norm[a:b]
            compact = re.sub(r"[\s\-]+", "", raw)
            cc = compact[:2]
            exp_len = ISO_IBAN_LENGTHS.get(cc)
            if exp_len is None:
                continue
            if sum(c.isdigit() for c in compact[4:]) < 4:
                continue
            if not _mod97_ok(compact):
                continue
            if len(compact) == exp_len:
                added.append((a, b, TARGET_TYPE))
            elif abs(len(compact) - exp_len) <= 1 and re.fullmatch(r"[A-Z]{2}\d{2}(?: [A-Z0-9]{4})+(?: [A-Z0-9]{1,4})?", raw):
                win = norm[max(0, a - 160):min(len(norm), b + 120)]
                if _BANK_CONTEXT.search(win):
                    added.append((a, b, TARGET_TYPE))

    # 3. Опциональный добор печатного 4-символьного IBAN на отдельной строке с точной длиной ISO 13616
    if enable_standalone_grp4:
        pos = 0
        for ln in norm.splitlines(keepends=True):
            m = _STANDALONE_GRP4_LINE.match(ln.rstrip("\r\n"))
            if m:
                a = pos + m.start(1)
                b = pos + m.end(1)
                if not _has_iban_overlap(a, b, out) and not _has_iban_overlap(a, b, added):
                    compact = m.group(1).replace(" ", "")
                    cc = compact[:2]
                    exp_len = ISO_IBAN_LENGTHS.get(cc)
                    if exp_len is not None and len(compact) == exp_len and sum(c.isdigit() for c in compact[4:]) >= 12:
                        added.append((a, b, TARGET_TYPE))
            pos += len(ln)

    if not added:
        return out
    return out + added

# --- Параметры правила для реестра группы g4 ---
RULE_ID: str = 'iban'
GROUP: str = "g4"
STAGE: str = 'B19'
STAGE_STEP: int = 1
ORDER_IDX: int = 35
ENV_FLAG: str = 'PII_B19_IBAN'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '1bfff2c603aaecfbf8233fce507a664a771c94b1d29ece63865dbf3a06ab0d60'
AFFECTED_TYPES: tuple[str, ...] = ('IBAN',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b19:iban'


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
            result.append(span_cls(a, b, typ, DEFAULT_CONFIDENCE, DEFAULT_SOURCE))
    return result

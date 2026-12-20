"""Правило для поля СЧЕТ (20-значный счет физического лица или вклад).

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
"""Добор пропусков (FN) для типа СЧЕТ по форме номера.

Правило последнего шага `apply(text, spans) -> spans`:
- не удаляет и не изменяет существующие ответы, не трогает другие типы (включая КОРР_СЧЕТ, РАСЧЕТНЫЙ_СЧЕТ, БИК);
- находит 20-значные лицевые/депозитные счета физлиц ЦБ РФ с разделителями внутри первых 5 цифр
  (например, формат 4-4-4-4-4 `4081 7810 1000 0000 0001` или `4230 1810 1000 0000 0001`),
  которые пропускает базовый шаблон `pii/rules/finance.py` (требующий 5 слитных цифр в начале);
- проверяет официальный 5-значный префикс плана счетов ЦБ РФ (строго непересекающийся с РАСЧЕТНЫЙ_СЧЕТ и КОРР_СЧЕТ)
  и 3-значный код валюты (позиции 6-8: 810, 643, 840, 978, 156, 826, 756, 392, 933, 398).
"""
import re

TARGET = 'СЧЕТ'

_YO = '\u0451\u0401'
_WORD = r'0-9A-Za-zА-Яа-я' + _YO
_SEP = r'[ \u00a0.\-\u2013]'

# 20 цифр с допустимыми разделителями между любыми группами цифр (включая первые 5 цифр),
# начинающиеся на 40... или 42...
_CANDIDATE_20 = re.compile(
    rf'(?<![{_WORD}])(?<!\d{_SEP})'
    rf'4{_SEP}?[02](?:{_SEP}?\d){{18}}'
    rf'(?!{_SEP}?\d)(?![{_WORD}])'
)

# Официальные 5-значные балансовые счета ЦБ РФ для СЧЕТ (идентично pii/rules/finance.py):
# 40817, 40820, 40823, 40824, 40826 (физлица/эскроу/спецсчета), 42301-42307, 42601-42607 (депозиты/вклады).
_SCHET_PREFIX_RE = re.compile(r'^(?:408(?:17|20|23|24|26)|42[36]0[1-7])$')

# Коды валют ОКВ / ЦБ РФ на позициях 6-8 (индексы 5:8) 20-значного банковского счета
_CBR_CURRENCIES = frozenset({'810', '643', '840', '978', '156', '826', '756', '392', '933', '398'})

# Допустимые схемы группировки цифр
_VALID_GROUPS = frozenset({
    (20,),
    (4, 4, 4, 4, 4),
    (5, 3, 1, 4, 7),
    (5, 3, 1, 11),
    (5, 5, 5, 5),
    (3, 2, 3, 1, 4, 7),
    (5, 3, 1, 4, 3, 4),
    (4, 4, 4, 4, 2, 2),
})

_NON_OVERLAP_OTHER_ALLOW = frozenset({'КАРТА_PAN'})


def _is_valid_schet_match(raw: str) -> bool:
    groups = tuple(len(g) for g in re.findall(r'\d+', raw))
    if sum(groups) != 20:
        return False
    if groups not in _VALID_GROUPS:
        return False
    seps = {ch for ch in raw if not ch.isdigit()}
    if len(seps) > 1:
        if not seps.issubset({' ', '\u00a0'}):
            return False
    digits = ''.join(ch for ch in raw if ch.isdigit())
    if not _SCHET_PREFIX_RE.match(digits[:5]):
        return False
    if digits[5:8] not in _CBR_CURRENCIES:
        return False
    if len(set(digits[8:])) <= 1:
        return False
    return True


def _blocked_by_existing(a: int, b: int, spans: list[tuple[int, int, str]]) -> bool:
    for s, e, tp in spans:
        if a < e and s < b:
            # Разрешаем добавить полный 20-значный счет, только если пересечение
            # исключительно со строго более коротким ложным КАРТА_PAN (16 цифр префикса)
            if tp in _NON_OVERLAP_OTHER_ALLOW and s >= a and e < b:
                continue
            return True
    return False


def apply(text: str, spans: list) -> list:
    """Добавляет пропущенные 20-значные СЧЕТ на свободные интервалы."""
    out = list(spans)
    occupied: list[tuple[int, int, str]] = [(int(s[0]), int(s[1]), str(s[2])) for s in out]
    for m in _CANDIDATE_20.finditer(text):
        a, b = m.start(), m.end()
        if _blocked_by_existing(a, b, occupied):
            continue
        if not _is_valid_schet_match(m.group(0)):
            continue
        sp = (int(a), int(b), TARGET)
        out.append(sp)
        occupied.append(sp)
    return out

# --- Параметры правила для реестра группы g5 ---
RULE_ID: str = 'account'
GROUP: str = "g5"
STAGE: str = 'B21'
STAGE_STEP: int = 2
ORDER_IDX: int = 45
ENV_FLAG: str = 'PII_B20_ACCOUNT'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '3def792841ac95c246bcf567de141f6110b9926e28d3296e3b26f88fa9886e16'
AFFECTED_TYPES: tuple[str, ...] = ('СЧЕТ',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b21:account'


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

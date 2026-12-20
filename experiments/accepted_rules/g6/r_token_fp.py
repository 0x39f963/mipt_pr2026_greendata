"""Правило снятия лишних ответов для поля ТОКЕН.

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети. Ниже встроен код правила и обертка apply_spans,
через которую правило вызывается из реестра группы.
"""
from __future__ import annotations

from collections import defaultdict as _defaultdict, deque as _deque
from dataclasses import dataclass as _dataclass
from typing import Iterable, Sequence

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
"""ТОКЕН-FP: снятие лишних ответов ТОКЕН по форме и соседству (последний шаг).

Контракт: apply(text, spans) -> spans. Только удаляет ответы типа ТОКЕН; другие типы не трогает,
новых ответов не добавляет. Без моделей и сети. Действует поверх других правил ТОКЕН
(фильтры K3, K4 и добор пропусков) и их не дублирует: K3/K4 снимают другие формы,
добор ничего не удаляет и сам добавляет только значения от 12-16 знаков после подписи.

F1 «короткий без подписи». Секрет короче 16 знаков сам по себе в тексте не встречается:
   у таких строк мала энтропия, и токеном их делает только подпись поля (key=..., token: ...).
   Если ответ ТОКЕН короче 16 знаков и непосредственно слева нет знака присваивания
   ('=' или ':', между ними допускаются пробелы и открывающая кавычка), это слово журнала,
   обрывок имени, числа или идентификатора, а не секрет. Ответ снимается.
   Исключения:
   - форма «префикс_тело» (как у промышленных ключей с префиксом) остается;
   - ответ сразу после '!', '#', '$', '%' остается: эти знаки бывают внутри секретов,
     значит это хвост более длинного значения, и решать его судьбу здесь нельзя.
   Порог 16 задан заранее: это та же граница «коротких» значений, что в правиле добора ТОКЕН.
"""

import re

TARGET_TYPE = 'ТОКЕН'
SHORT_LEN = 16

_PREFIX_SHAPE = re.compile(r'^[A-Za-z]{1,8}_[A-Za-z0-9_-]{4,}$')
_ASSIGN_LEFT = re.compile(r'[=:][ \t]*["\'`«]?$')
_SECRET_SPECIAL = frozenset('!#$%')


def _bounds(s):
    if isinstance(s, (tuple, list)):
        return int(s[0]), int(s[1]), s[2]
    return int(s.start), int(s.end), s.type


def drop_f1(text: str, a: int, b: int) -> bool:
    val = text[a:b]
    if len(val) >= SHORT_LEN:
        return False
    if _PREFIX_SHAPE.match(val):
        return False
    if a > 0 and text[a - 1] in _SECRET_SPECIAL:
        return False
    return not _ASSIGN_LEFT.search(text[max(0, a - 4):a])


RULES = {'F1': drop_f1}
DEFAULT_RULES = ('F1',)


def apply(text: str, spans: list, *, enabled: Iterable[str] | None = None) -> list:
    active = [RULES[k] for k in (DEFAULT_RULES if enabled is None else enabled)]
    out = []
    for s in spans:
        a, b, t = _bounds(s)
        if t == TARGET_TYPE and 0 <= a < b <= len(text) and any(f(text, a, b) for f in active):
            continue
        out.append(s)
    return out


# --- Параметры правила для реестра группы g6 ---
RULE_ID: str = "token_fp"
GROUP: str = "g6"
STAGE: str = "B24"
STAGE_STEP: int = 1
ORDER_IDX: int = 49
ENV_FLAG: str = "PII_B23_TOKEN_FP"
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = "e42fe22d6a23913f359fad926f67ae8898528b590e9343a3c38be4f377a498f6"
AFFECTED_TYPES: tuple[str, ...] = ("ТОКЕН",)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = "b24:token_fp"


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

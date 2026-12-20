"""Правило снятия лишних ответов для поля ПАРОЛЬ.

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
"""ПАРОЛЬ-FP. Снятие лишних ответов ПАРОЛЬ, последний шаг (после других фильтров и добора пропусков ПАРОЛЬ).

Правила трогают только ответы типа ПАРОЛЬ, только снимают их, границы и остальные ответы не меняются.
Каждое правило - функция rule(text, start, end) -> bool: True значит «ответ лишний, снять».

P6 (кусок слова слева). Значение пароля всегда начинается после разделителя: пробела, начала строки,
   знака = или :, кавычки, звездочки, скобки. Если вплотную слева от ответа стоит буква, цифра или точка,
   ответ начинается посреди более длинного слова (метка времени, версия, путь, идентификатор в журнале).
   Похожий фильтр есть у ТОКЕН, но здесь только по левому краю: по правому краю у верных паролей часто стоит точка или буква.
P7 (подпись вместо значения). Ответ - одно слово из букв с двоеточием на конце («Доступ:», «Login:»):
   это подпись поля перед значением, а не сам пароль.
"""
import re

TYPE = 'ПАРОЛЬ'


def P6(text, a, b):
    """Вплотную слева буква, цифра или точка: ответ начинается внутри слова."""
    return a > 0 and (text[a - 1].isalnum() or text[a - 1] == '.')


def P6_strict(text, a, b):
    """Вариант для сравнения: слева цифра или точка; слева буква - только если ответ начинается с буквы/цифры."""
    if a == 0:
        return False
    c = text[a - 1]
    return c.isdigit() or c == '.' or (c.isalpha() and (text[a].isalnum() or text[a] == '_'))


_LABEL = re.compile(r'[^\W\d_]+:')
_LABEL_RU = re.compile(r'[а-яё]+:', re.I)


def P7(text, a, b):
    """Ответ целиком - одно слово из букв (любой азбуки) и двоеточие на конце: подпись поля."""
    return _LABEL.fullmatch(text[a:b]) is not None


def P7_ru(text, a, b):
    """Вариант для сравнения: только русские буквы и двоеточие."""
    return _LABEL_RU.fullmatch(text[a:b]) is not None


def P7_cyr(text, a, b):
    """Вариант для сравнения (разбор): есть русские буквы, нет латиницы и цифр."""
    v = text[a:b]
    return re.search(r'[а-яё]', v, re.I) is not None and re.search(r'[A-Za-z0-9]', v) is None


RULES = {'P6': P6, 'P6_strict': P6_strict, 'P7': P7, 'P7_ru': P7_ru, 'P7_cyr': P7_cyr}
KEPT = ('P6', 'P7')


def _get(s):
    if hasattr(s, 'start'):
        return s.start, s.end, s.type
    return int(s[0]), int(s[1]), str(s[2])


def apply(text, spans, names=None):
    """Снимает ответы ПАРОЛЬ, на которых срабатывает хоть одно правило из names (по умолчанию KEPT).
    spans: объекты с полями start, end, type или кортежи (start, end, type, ...). Порядок сохраняется."""
    fs = [RULES[n] for n in (KEPT if names is None else names)]
    out = []
    for s in spans:
        a, b, t = _get(s)
        if t == TYPE and any(f(text, a, b) for f in fs):
            continue
        out.append(s)
    return out

# --- Параметры правила для реестра группы g5 ---
RULE_ID: str = 'password_fp'
GROUP: str = "g5"
STAGE: str = 'B22'
STAGE_STEP: int = 1
ORDER_IDX: int = 46
ENV_FLAG: str = 'PII_B20_PASSWORD_FP'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '747b6b121ca0896a7240b503724636c23bfd57a9eea99ac65b6ebb864f7d9568'
AFFECTED_TYPES: tuple[str, ...] = ('ПАРОЛЬ',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b22:password_fp'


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

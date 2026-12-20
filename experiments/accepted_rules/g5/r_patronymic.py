"""Правило для поля ОТЧЕСТВО.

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
"""Правило последнего шага для ОТЧЕСТВО.

Исправляет границы, снимает явные ложные срабатывания и восстанавливает
пропущенные отчества по общим правилам русской антропонимики:
1. Расширение правой границы отчества, если оно начинается на границе слова,
   но обрезано до падежного окончания (например, "Иванович" в слове "Ивановича").
2. Удаление ложного ОТЧЕСТВО, если спан не является инициалом с точкой (К.),
   не заканчивается на суффикс отчества (при отсутствии явной подписи "Отчество:"),
   либо стоит непосредственно после подписи "Фамилия:".
3. Восстановление пропущенного отчества (полного с суффиксом или второго
   инициала в записи "Фамилия И. О.") внутри 3-словного ФИО, помеченного
   как ОРГАНИЗАЦИЯ (без юридических маркеров и слова "имени").
4. Восстановление второго инициала К. сразу после пары ФАМИЛИЯ + ИМЯ (К.).

Не изменяет и не удаляет спаны других типов.
"""

import re

# Суффиксы русских (включая падежи), тюркских и транслитерированных отчеств.
_PATR_SUF_RX = re.compile(
    r"(?i)(?:"
    r"ович|евич|ич|овна|евна|ична|инична|"
    r"ович[ауе]|овичем|евич[ауе]|евичем|ич[ауе]|ичем|"
    r"овн[ыеу]|овной|овною|евн[ыеу]|евной|евною|"
    r"ичн[ыеу]|ичной|ично[юй]|иничн[ыеу]|иничной|"
    r"оглы|оглу|углы|улы|кызы|гызы|кизи|"
    r"ovich|evich|ovna|evna|ichna|ovicha|evicha|ovny|evny"
    r")$"
)

# Полное кириллическое отчество (для извлечения внутри 3-словного ФИО в ОРГАНИЗАЦИЯ).
_PATR_WORD_RX = re.compile(
    r"(?<![а-я\u0451А-Я\u0401])"
    r"([А-Я\u0401а-я\u0451]{3,}(?:ович|евич|овна|евна|ична|инична|"
    r"овича|овичу|овичем|овиче|евича|евичу|евичем|евиче|"
    r"овны|овне|овну|овной|евны|евне|евну|евной))"
    r"(?![а-я\u0451А-Я\u0401])",
    re.I,
)

_INIT_DOT_RX = re.compile(r"[А-Я\u0401A-Z]\.")
_CYR_INIT_DOT_RX = re.compile(r"[А-Я\u0401]\.")
_NEXT_CYR_INIT_RX = re.compile(r"[ \t]?([А-Я\u0401]\.)")
_WORD_TAIL_RX = re.compile(r"[а-я\u0451А-Я\u0401a-zA-Z]+")

_FAM_LAB_RX = re.compile(
    r"(?i)(?:фамили[яиюей]|фам\.|surname|last[ _]?name)[ \t]*[:=|\-\u2014\u2013]?[ \t]*$"
)
_OTCH_LAB_RX = re.compile(
    r"(?i)(?:отчеств\w*|отч\.|middle[ _]?name|patronymic)[ \t]*[:=|\-\u2014\u2013]?[ \t]*$"
)

# Защита от названий организаций и объектов "имени ...".
_ORG_LEGAL_RX = re.compile(
    r"(?i)(?:(?<![а-я\u0451])(?:ооо|зао|оао|пао|ао|фгуп|муп|нпо|нии|гбу|фгбу|фгаоу|гбоу|"
    r"им\.|имени|банк\w*|завод\w*|театр\w*|институт\w*|университет\w*|школ\w*|"
    r"больниц\w*|клуб\w*|фонд\w*|центр\w*|музе\w*|библиотек\w*)(?![а-я\u0451]))"
)

# Запись "Фамилия И. О." внутри 3-словного спана ОРГАНИЗАЦИЯ.
_ORG_SURNAME_INITS_RX = re.compile(
    r"^[ \t]*[А-Я\u0401][а-я\u0451А-Я\u0401-]{2,}[ \t]+[А-Я\u0401]\.[ \t]*([А-Я\u0401]\.)[ \t]*$"
)
# Запись "И. О. Фамилия" внутри 3-словного спана ОРГАНИЗАЦИЯ.
_ORG_INITS_SURNAME_RX = re.compile(
    r"^[ \t]*[А-Я\u0401]\.[ \t]*([А-Я\u0401]\.)[ \t]+[А-Я\u0401][а-я\u0451А-Я\u0401-]{2,}[ \t]*$"
)


def _normalize_spans(spans):
    out = []
    for s in spans:
        if isinstance(s, tuple) or isinstance(s, list):
            out.append((int(s[0]), int(s[1]), s[2]))
        else:
            out.append((int(s.start), int(s.end), s.type))
    return out


def _overlaps(a, b, spans, *, exclude_types=()):
    for sa, sb, st in spans:
        if st in exclude_types:
            continue
        if max(a, sa) < min(b, sb):
            return True
    return False


def apply(text, spans):
    """Возвращает обновленный список спанов (start, end, type) с исправленными ОТЧЕСТВО."""
    raw = _normalize_spans(spans)
    other_spans = [s for s in raw if s[2] != "ОТЧЕСТВО"]
    otch_spans = [s for s in raw if s[2] == "ОТЧЕСТВО"]

    # Шаг 1 и 2: корректировка границ и фильтрация существующих ОТЧЕСТВО.
    kept_otch = []
    n_text = len(text)
    for a, b, t in otch_spans:
        # Шаг 1: если слово начинается на границе, но оборвано перед падежным окончанием.
        left_alpha = a > 0 and text[a - 1].isalpha()
        right_alpha = b < n_text and text[b].isalpha()
        if not left_alpha and right_alpha:
            m_tail = _WORD_TAIL_RX.match(text, b)
            if m_tail:
                cand_b = m_tail.end()
                cand_val = text[a:cand_b]
                if _PATR_SUF_RX.search(cand_val) and not _overlaps(a, cand_b, other_spans):
                    b = cand_b

        val = text[a:b]
        left40 = text[max(0, a - 40):a]

        # Шаг 2a: явная подпись "Фамилия:" непосредственно перед спаном.
        if _FAM_LAB_RX.search(left40):
            continue

        # Шаг 2b: без суффикса отчества и не инициал с точкой (при отсутствии подписи "Отчество:").
        is_init = bool(_INIT_DOT_RX.fullmatch(val))
        has_suf = bool(_PATR_SUF_RX.search(val.rstrip(".,;:")))
        if not is_init and not has_suf:
            if not _OTCH_LAB_RX.search(left40):
                continue

        kept_otch.append((a, b, t))

    added = []
    cur_otch = kept_otch

    # Шаг 3: восстановление ОТЧЕСТВО внутри 3-словного ФИО, помеченного как ОРГАНИЗАЦИЯ.
    for oa, ob, kind in other_spans:
        if kind != "ОРГАНИЗАЦИЯ":
            continue
        org_txt = text[oa:ob]
        if _ORG_LEGAL_RX.search(org_txt):
            continue
        # 3a: полное отчество с суффиксом внутри ровно 3-словного ФИО.
        toks = re.findall(r"[а-я\u0451А-Я\u0401]+", org_txt)
        if len(toks) == 3:
            found_full = False
            for m in _PATR_WORD_RX.finditer(org_txt):
                pa = oa + m.start(1)
                pb = oa + m.end(1)
                if not _overlaps(pa, pb, cur_otch + added):
                    added.append((pa, pb, "ОТЧЕСТВО"))
                    found_full = True
                    break
            if found_full:
                continue
        # 3b: инициалы "Фамилия И. О." или "И. О. Фамилия" внутри ОРГАНИЗАЦИЯ.
        for rx in (_ORG_SURNAME_INITS_RX, _ORG_INITS_SURNAME_RX):
            m_init = rx.match(org_txt)
            if m_init:
                pa = oa + m_init.start(1)
                pb = oa + m_init.end(1)
                if not _overlaps(pa, pb, cur_otch + added):
                    added.append((pa, pb, "ОТЧЕСТВО"))
                break

    # Шаг 4: восстановление второго инициала К. сразу после пары ФАМИЛИЯ + ИМЯ (К.).
    fam_spans = [s for s in other_spans if s[2] == "ФАМИЛИЯ"]
    for ia, ib, kind in other_spans:
        if kind != "ИМЯ":
            continue
        if not _CYR_INIT_DOT_RX.fullmatch(text[ia:ib]):
            continue
        if not any(0 <= ia - fa_b <= 3 for _, fa_b, _ in fam_spans):
            continue
        m_next = _NEXT_CYR_INIT_RX.match(text, ib)
        if not m_next:
            continue
        pa, pb = m_next.span(1)
        if not _overlaps(pa, pb, other_spans + cur_otch + added):
            added.append((pa, pb, "ОТЧЕСТВО"))

    # Сохраняем порядок: все чужие спаны нетронутыми + отфильтрованные и добавленные ОТЧЕСТВО.
    return other_spans + kept_otch + added

# --- Параметры правила для реестра группы g5 ---
RULE_ID: str = 'patronymic'
GROUP: str = "g5"
STAGE: str = 'B20'
STAGE_STEP: int = 5
ORDER_IDX: int = 41
ENV_FLAG: str = 'PII_B20_PATRONYMIC'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '96d813d687f35273177e3dd87b7a6de821553e344f85f76a7e17a8af461417ca'
AFFECTED_TYPES: tuple[str, ...] = ('ОТЧЕСТВО',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b20:patronymic'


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

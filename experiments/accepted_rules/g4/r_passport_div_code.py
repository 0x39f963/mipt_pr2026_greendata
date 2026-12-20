"""Правило для поля ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ (код подразделения, выдавшего паспорт).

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
"""ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ: правила последнего шага.

Работает поверх выходов базового пайплайна (с предыдущими правилами постобработки или без них),
без моделей, сети и внешних библиотек.
Сигнатура: apply(text, spans) -> spans.
Поддерживает элементы вида (start, end, type), [start, end, type, ...] и объекты с полями start/end/type.
Остальные 50 типов сущностей не изменяются.

Правила (выводятся из общей формы кода подразделения паспорта РФ RRK-NNN и контекста):
1. Фильтр заглушек (drop_placeholder): убирает заведомо недействительные/шаблонные коды
   (все 6 одинаковых цифр 000-000..999-999, несуществующий регион 000-xxx, несуществующий
   номер подразделения xxx-000, шаблонные последовательности 123-456, 123-123, 654-321, 012-345).
2. Подпись «код» перед формой ddd-ddd (kod_immed): «код[:=–—№#- ] ddd-ddd» при отсутствии
   анти-контекста (СМС-код, промокод, почтовый индекс, телефон, ИНН, СНИЛС, БИК, ВУ, ПТС, заказ и т. п.).
3. Расширенная явная подпись подразделения (explicit_ext): «код подразделения / код подр. / к/п /
   подразделение / division code» справа до 40 знаков или слева до 100 знаков при паспортном контексте,
   если между подписью и кандидатом и в окне 120 знаков нет валидного кода подразделения.
4. Паспортный контекст рядом с формой ddd-ddd (passport_ctx): ddd-ddd рядом (<= 40 знаков) с уже
   найденным ПАСПОРТ_КЕМ_ВЫДАН / ПАСПОРТ_СЕРИЯ / ПАСПОРТ_НОМЕР либо в окне 60 знаков слева / 40 справа
   от слов «паспорт», «выдан», «УФМС/УМВД/МВД/ОВД/ФМС», если в окне 120 знаков нет валидного кода.
5. Слитная 6-значная форма dddddd (six_digit): ровно 6 цифр после явной подписи кода подразделения
   либо после «код[:=–—№#- ]» при одновременном наличии слов «паспорт» и органа выдачи (УФМС/МВД/ОВД)
   в окне [-160, +100] знаков (исключая «номер», «серия», «индекс»).
"""

import re

TARGET = "ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ"
PASP_ANCHOR_TYPES = frozenset({"ПАСПОРТ_СЕРИЯ", "ПАСПОРТ_НОМЕР", "ПАСПОРТ_КЕМ_ВЫДАН"})

# Быстрый отсев документов без цифр и ключевых слов
_FAST_TRIGGER = re.compile(
    r"\d{3}\s?[-–—]\s?\d{3}|(?:код\s+подразд|к\.?\s*/\s*п|division[ _-]code|department[ _-]code|"
    r"subdivision[ _-]code|(?:код(?:ом|а|у|е)?|code)[ \t]*[:=–—№#-]?[ \t]*\d{6})",
    re.I,
)

# Формы значения: ddd-ddd (с дефисом/тире и необязательным пробелом) и слитные 6 цифр
_DDD_HYPHEN_RX = re.compile(r"(?<![\d\w-])(\d{3})\s?[-–—]\s?(\d{3})(?![\d\w-])")
_DDD_6_RX = re.compile(r"(?<![\d\w-])\d{6}(?![\d\w-])")

# Явные подписи кода подразделения
_RE_EXPLICIT_DIV = re.compile(
    r"(?<![\w])(?:код\s+подразд\w*|к\.?\s*/\s*п\.?|к\.?\s*п\.?|код\s+подр\.?|"
    r"division[ _-]code|department[ _-]code|subdivision[ _-]code)(?![\w])",
    re.I,
)
_RE_PODRAZD_ONLY = re.compile(r"(?<![\w])подразделени\w*(?![\w])", re.I)

# Непосредственная подпись «код» перед значением
_RE_KOD_IMMED = re.compile(
    r"(?<![\w])(?:код(?:ом|а|у|е)?|code)(?:[ \t]*[:=–—№#-][ \t]*|[ \t]+)\Z",
    re.I,
)
_RE_KOD_NEAR = re.compile(r"(?<![\w])(?:код(?:ом|а|у|е)?|code)(?![\w])", re.I)

# Паспортный контекст (исключая паспорт ТС / техпаспорт / паспорт объекта)
_RE_PASSPORT = re.compile(
    r"(?<![\w])(?:(?:загран)?паспорт(?:а|у|ом|е|ов|н\w*)?|пасп\.?|passport)"
    r"(?!\s+(?:тс\b|транспортн\w*|объекта\b|изделия\b|оборудования\b|сделки\b|проекта\b|здоровья\b|качества\b|безопасности\b))(?![\w])",
    re.I,
)
_RE_VYDAN = re.compile(r"(?<![\w])(?:выдан\w*|выдач\w*|issued)(?![\w])", re.I)
_RE_MVD = re.compile(
    r"(?<![\w])(?:уфмс|оуфмс|фмс|умвд|оумвд|гу\s+мвд|мвд|овд|увд|гувд|"
    r"отделом\s+уфмс|отделением\s+уфмс|тп\s+уфмс|миграци\w*|удостоверяющ\w*\s+личн\w*)(?![\w])",
    re.I,
)

# Анти-контекст: непаспортные коды, телефоны, индексы, документы ТС, реквизиты
_RE_NON_PASP_KOD = re.compile(
    r"(?<![\w])(?:почтов\w*\s+код|почтов\w*\s+индекс|индекс|zip|postal|postcode|"
    r"код\s+(?:подтвержден\w*|смс|sms|безопасност\w*|доступа|активац\w*|проверк\w*|товар\w*|"
    r"услуг\w*|операц\w*|ошибк\w*|регион\w*|город\w*|стран\w*|валют\w*|банк\w*|клиент\w*|"
    r"договор\w*|заказ\w*|объект\w*|тариф\w*|классифик\w*|оквэд|окпо|октмо|окато|кбк|тн\s*вэд|"
    r"цветов|приглашен\w*|купон\w*|скидк\w*|промо|бронирован\w*|билет\w*|рейс\w*|терминал\w*|"
    r"домофон\w*|сейф\w*|замк\w*|cvv|cvc|pin|пин|bic|бик|swift|свифт|инн|кпп|снилс|огрн)|"
    r"промо-?код|штрих-?код|qr-?код|пин-?код|pin-?код|смс-?код|sms-?код|код\s+из\s+смс|"
    r"артикул|заказ|трек|договор|накладн|счет-факт|снилс|инн|огрн|кпп|бик|телефон|тел\.|"
    r"паспорт\w*\s+(?:тс|транспортн\w*|объекта|изделия|оборудования|сделки|проекта|здоровья|качества|безопасности)|"
    r"в/у|водительск\w*|птс|стс|осаго|vin|вин)(?![\w])",
    re.I,
)
_RE_PHONE_LEFT = re.compile(r"(?:\+7|(?<!\d)[78])[\s(-]{0,4}\d{3,4}[\s)-]{0,4}$")
_RE_PHONE_RIGHT = re.compile(r"^[\s-]\d{2}(?:[\s-]\d{2})?(?!\d)")
_RE_SIX_DIGIT_BLOCK = re.compile(
    r"(?<![\w])(?:номер\w*|ном\.?|№|сери[яию]|сер\.|индекс)(?![\w])",
    re.I,
)

_DUMMY_SEQ = frozenset({"123456", "123123", "654321", "012345"})


def is_placeholder_code(val: str) -> bool:
    """Возвращает True для заведомо недействительных/шаблонных 6-значных кодов подразделения."""
    d = re.sub(r"\D", "", val)
    if len(d) != 6:
        return False
    if len(set(d)) == 1:  # 000-000, 111-111, ..., 999-999
        return True
    if d in _DUMMY_SEQ:
        return True
    if d[:3] == "000" or d[3:] == "000":
        return True
    return False


def _get_span(sp):
    if hasattr(sp, "start"):
        return int(sp.start), int(sp.end), str(sp.type)
    return int(sp[0]), int(sp[1]), str(sp[2])


def _make_span(template, s: int, e: int, source: str):
    if template is None:
        return (s, e, TARGET)
    if hasattr(template, "start"):
        cls = type(template)
        try:
            return cls(s, e, TARGET)
        except TypeError:
            return (s, e, TARGET)
    if isinstance(template, list):
        if len(template) >= 5:
            return [s, e, TARGET, 0.9, source]
        if len(template) == 4:
            return [s, e, TARGET, 0.9]
        return [s, e, TARGET]
    if isinstance(template, tuple):
        if len(template) >= 5:
            return (s, e, TARGET, 0.9, source)
        if len(template) == 4:
            return (s, e, TARGET, 0.9)
        return (s, e, TARGET)
    return (s, e, TARGET)


def _overlaps(s: int, e: int, occupied: list[tuple[int, int]]) -> bool:
    for a, b in occupied:
        if a < e and s < b:
            return True
    return False


def apply(
    text: str,
    spans: list,
    *,
    drop_placeholder: bool = True,
    use_kod_bare: bool = True,
    use_explicit_ext: bool = True,
    use_passport_ctx: bool = True,
    use_six_digit: bool = True,
    near_target_window: int = 120,
) -> list:
    """Применяет правила последнего шага для ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ.

    Не изменяет ни один из остальных 50 типов сущностей.
    """
    if not text:
        return list(spans)

    template = spans[0] if spans else None
    text_len = len(text)

    # Шаг 1. Фильтрация шаблонных/недействительных кодов среди существующих ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ.
    kept = []
    removed_any = False
    for sp in spans:
        s, e, t = _get_span(sp)
        if drop_placeholder and t == TARGET and 0 <= s < e <= text_len:
            if is_placeholder_code(text[s:e]):
                removed_any = True
                continue
        kept.append(sp)

    # Быстрый выход, если нет потенциальных кандидатов в тексте.
    if not _FAST_TRIGGER.search(text):
        return kept if removed_any else list(spans)

    occupied: list[tuple[int, int]] = []
    pasp_anchors: list[tuple[int, int]] = []
    target_spans: list[tuple[int, int]] = []
    for sp in kept:
        s, e, t = _get_span(sp)
        occupied.append((s, e))
        if t in PASP_ANCHOR_TYPES:
            pasp_anchors.append((s, e))
        elif t == TARGET:
            target_spans.append((s, e))

    added = []

    def try_add(s: int, e: int, src: str) -> bool:
        if not (0 <= s < e <= text_len):
            return False
        if _overlaps(s, e, occupied):
            return False
        occupied.append((s, e))
        target_spans.append((s, e))
        added.append(_make_span(template, s, e, src))
        return True

    def has_target_near(s: int, e: int) -> bool:
        if near_target_window <= 0:
            return False
        for ts, te in target_spans:
            if min(abs(s - te), abs(ts - e)) <= near_target_window:
                return True
        return False

    doc_has_pasp_word = bool(_RE_PASSPORT.search(text)) or bool(_RE_MVD.search(text)) or bool(pasp_anchors)

    # Шаг 2. Кандидаты вида ddd-ddd (с дефисом или тире).
    for m in _DDD_HYPHEN_RX.finditer(text):
        s, e = m.start(), m.end()
        if _overlaps(s, e, occupied):
            continue
        if drop_placeholder and is_placeholder_code(text[s:e]):
            continue

        left30 = text[max(0, s - 30):s]
        left60 = text[max(0, s - 60):s]
        left100 = text[max(0, s - 100):s]
        right40 = text[e:min(text_len, e + 40)]
        ctx160 = text[max(0, s - 160):min(text_len, e + 100)]

        if _RE_PHONE_LEFT.search(left30) or _RE_PHONE_RIGHT.search(right40):
            continue
        if _RE_NON_PASP_KOD.search(left60):
            continue

        has_pasp_ctx160 = (
            bool(_RE_PASSPORT.search(ctx160))
            or bool(_RE_MVD.search(ctx160))
            or bool(_RE_VYDAN.search(ctx160))
        )
        has_pasp_doc = has_pasp_ctx160 or doc_has_pasp_word

        # 2a. Непосредственная подпись «код[:=–—№#- ] ddd-ddd»
        mk = _RE_KOD_IMMED.search(left30)
        if mk:
            if has_pasp_doc:
                try_add(s, e, "tc_div:kod_immed_pasp")
                continue
            if use_kod_bare and "код" in mk.group(0).lower():
                try_add(s, e, "tc_div:kod_immed_cyr")
                continue

        # 2b. Расширенная явная подпись (справа до 40 знаков или слева до 100 знаков)
        if use_explicit_ext and has_pasp_doc and not has_target_near(s, e):
            if _RE_EXPLICIT_DIV.search(right40) or _RE_PODRAZD_ONLY.search(right40):
                try_add(s, e, "tc_div:explicit_right")
                continue
            ms = list(_RE_EXPLICIT_DIV.finditer(left100)) + list(_RE_PODRAZD_ONLY.finditer(left100))
            if ms:
                lbl_end = max(0, s - 100) + max(x.end() for x in ms)
                if not any(lbl_end <= ts and te <= s for ts, te in target_spans):
                    try_add(s, e, "tc_div:explicit_left100")
                    continue

        # 2c. Паспортный контекст рядом (якорный спан <= 40 знаков или паспорт/МВД/выдан в окне)
        if use_passport_ctx and not has_target_near(s, e):
            near_anchor = any(min(abs(s - ae), abs(as_ - e)) <= 40 for as_, ae in pasp_anchors)
            if near_anchor:
                try_add(s, e, "tc_div:near_pasp_span")
                continue
            if (
                (_RE_KOD_NEAR.search(left30) and has_pasp_ctx160)
                or _RE_PASSPORT.search(left60)
                or _RE_MVD.search(left60)
                or _RE_VYDAN.search(left60)
                or _RE_PASSPORT.search(right40)
                or _RE_MVD.search(right40)
                or _RE_VYDAN.search(right40)
            ):
                try_add(s, e, "tc_div:pasp_ctx")
                continue

    # Шаг 3. Слитная 6-значная форма dddddd при явной подписи или «код» + паспорт + МВД/УФМС.
    if use_six_digit:
        for m in _DDD_6_RX.finditer(text):
            s, e = m.start(), m.end()
            if _overlaps(s, e, occupied):
                continue
            if drop_placeholder and is_placeholder_code(text[s:e]):
                continue
            left30 = text[max(0, s - 30):s]
            left60 = text[max(0, s - 60):s]
            ctx160 = text[max(0, s - 160):min(text_len, e + 100)]
            if _RE_NON_PASP_KOD.search(left60):
                continue
            if _RE_SIX_DIGIT_BLOCK.search(left30):
                continue
            if _RE_EXPLICIT_DIV.search(left30):
                try_add(s, e, "tc_div:six_digit_explicit")
            elif (
                _RE_KOD_IMMED.search(left30)
                and _RE_PASSPORT.search(ctx160)
                and _RE_MVD.search(ctx160)
            ):
                try_add(s, e, "tc_div:six_digit_kod_pasp_mvd")

    if not added and not removed_any:
        return list(spans)

    res = kept + added
    res.sort(key=lambda sp: (_get_span(sp)[0], _get_span(sp)[1], _get_span(sp)[2]))
    return res

# --- Параметры правила для реестра группы g4 ---
RULE_ID: str = 'passport_div_code'
GROUP: str = "g4"
STAGE: str = 'B18'
STAGE_STEP: int = 1
ORDER_IDX: int = 34
ENV_FLAG: str = 'PII_B19_PASSPORT_DIV_CODE'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '5c93a5e83cc2c12275344320e0b203f46a2f07c4a078c378e92b5c54b7d40040'
AFFECTED_TYPES: tuple[str, ...] = ('ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b19:passport_div_code'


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

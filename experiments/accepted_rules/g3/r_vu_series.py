"""Правило постобработки для поля ВУ_СЕРИЯ.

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
"""Постобработка для ВУ_СЕРИЯ (водительское удостоверение).

Восстанавливает пропущенные серии ВУ РФ по общим форматам записи:
1. Полная раздельная пара (DD DD / DDDD / старый формат DD КК + 6 цифр или 3+3 цифры)
   в контексте ВУ (в том числе если старый формат был перехвачен типом ПТС).
2. Слитная 10-значная запись ВУ (4 цифры серии + 6 цифр номера) в контексте ВУ.
3. Восстановление серии непосредственно перед уже найденным ВУ_НОМЕР.
4. Явная табличная или анкетная подпись отдельной серии ВУ.

Не изменяет и не удаляет спаны других типов.
"""

import re

_SER_LETTERS = r"[А-Яа-я\u0401\u0451ABEKMHOPCTYXabekmhopctyx]"
_SERIES_BODY = rf"(?!0000)(?:\d{{2}}[ -]?\d{{2}}|\d{{2}}[ -]?{_SER_LETTERS}{{2}})"
_NUM_BODY = r"(?!000000)(?:\d{6}|\d{3} \d{3})"

_PAIR_SEP_RX = re.compile(
    rf"(?<![\w])(?P<series>{_SERIES_BODY})"
    rf"(?:[ \t]*[,:;№#/-][ \t]*|[ \t]+)"
    rf"(?:(?:номер|no\.?|n)[ \t]*[:№#.-]?[ \t]*)?"
    rf"(?P<number>{_NUM_BODY})(?![\w])",
    re.I,
)

_PAIR_GLUED_RX = re.compile(
    r"(?<![\dA-Za-zА-Яа-я\u0401\u0451+-])"
    r"(?P<series>(?!0000)\d{4})(?P<number>(?!000000)\d{6})"
    r"(?![\dA-Za-zА-Яа-я\u0401\u0451])"
)

_SINGLE_SERIES_RX = re.compile(rf"(?<![\w])(?P<series>{_SERIES_BODY})(?![\w])", re.I)

# Юридические и иные неавтомобильные значения слова "права".
_NON_DL_PRAVA_RX = re.compile(
    r"(?i)(?:прав(?:а|ам|ами|ах)?\s+(?:собственности|доступа|человека|требования|голоса|"
    r"пользовател\w*|администратор\w*|потребител\w*|работник\w*|граждан\w*|ребенк\w*|реб\u0451нк\w*|"
    r"на\s+(?:имуществ|наслед|жиль|земел|недвиж|собств|участ|долю|труд|отдых|образован|медицин|информац)|"
    r"и\s+обязанност)|"
    r"(?:авторск\w*|имущественн\w*|гражданск\w*|жилищн\w*|трудов\w*|избирательн\w*|"
    r"исключительн\w*|смежн\w*|конституционн\w*|законн\w*|родительск\w*|полн\w*|равн\w*)\s+"
    r"прав(?:а|ам|ами|ах)?|"
    r"(?:имеет|имеют|имею|имеете)\s+прав(?:а|о)?\b)"
)

_VU_STRONG_RX = re.compile(
    r"(?i)(?:"
    r"(?<![а-я\u0451a-z])в[./]у\.?(?![а-я\u0451a-z])|"
    r"(?<![а-я\u0451a-z])ву(?![а-я\u0451a-z])|"
    r"водительск\w*(?:\s+(?:удостоверен\w*|прав\w*))?|"
    r"удостоверен\w*(?:\s+\w+){0,2}\s+водител\w*|"
    r"водител\w*(?:\s+\w+){0,2}\s+удостоверен\w*|"
    r"(?<![а-я\u0451])вод\.?\s*(?:уд\.?|прав\w*)|"
    r"(?<![а-я\u0451])прав(?:а|ам|ами|ах)?(?![а-я\u0451])|"
    r"driv(?:er|ing)['\u2019]?s?\s+licen[cs]e"
    r")"
)

_UDOST_RX = re.compile(
    r"(?i)(?<!пенсионного )(?<!пенсионное )(?<!военного )(?<!военное )"
    r"(?<!служебного )(?<!служебное )(?<!ветеранского )(?<!ветеранское )"
    r"удостоверен\w*\b(?!\s+(?:личност|ветерана|инвалида|пенсионера|многодетн|участника))"
)

_AUTO_CTX_RX = re.compile(
    r"(?i)(?:водител\w*|гибдд|гаи|мрэо|категор\w*|кат\.\s*[abcdeм]|автомоб\w*|машин\w*|"
    r"(?<![а-я\u0451])авто(?![а-я\u0451])|управлен\w*\s+(?:тс|транспорт\w*|автомоб\w*)|"
    r"транспортн\w*\s+средств\w*|дтп|каршеринг|такси|стаж\w*)"
)

_STOP_GAP_RX = re.compile(
    r"(?i)(?:"
    r"паспорт\w*|пасп\.|passport|"
    r"(?<![а-я\u0451])э?птс(?![а-я\u0451])|(?<![а-я\u0451])стс(?![а-я\u0451])|"
    r"свидетельств\w*\s+о\s+регистрац|осаго|полис\w*|\bvin\b|госномер\w*|"
    r"снилс|(?<![а-я\u0451])инн(?![а-я\u0451])|кпп|огрн|бик|р/с|к/с|сч[е\u0451]т\w*|"
    r"телефон\w*|(?<![а-я\u0451])тел\.?|моб\.?|договор\w*|заказ\w*|артикул\w*|"
    r"индекс\w*|подразделен\w*|карт[аыуе]|дата\s+рожд|место\s+рожд"
    r")"
)

_IMMED_OTHER_RX = re.compile(
    r"(?i)(?:паспорт\w*|пасп\.|э?птс|стс|осаго|полис\w*|снилс|инн|бик|огрн|"
    r"тел\.?|телефон\w*|сч[е\u0451]т\w*|карт\w*|код\s+подразделен\w*|индекс\w*)\s*[:№#-]*\s*$"
)

_PTS_LABEL_RX = re.compile(r"(?i)(?<![а-я\u0451])э?птс(?![а-я\u0451])|паспорт\w*\s+тс")

_SENT_END_RX = re.compile(
    r"(?<!\bуд)(?<!\bвод)(?<!\bкат)(?<!\bсер)(?<!\bно)(?<!\bno)(?<!\bв)(?<!\bу)(?<!\bг)"
    r"\.[ \t]+[А-Я\u0401A-Z][а-я\u0451a-z]"
)

_EXPLICIT_SERIES_LABEL_RX = re.compile(
    r"(?i)(?:"
    r"(?:сери[яию]|сер\.)\s+(?:водительск\w*\s+(?:удостоверен\w*|прав\w*)|прав|в/?у)|"
    r"(?:водительск\w*\s+(?:удостоверен\w*|прав\w*)|удостоверен\w*\s+водител\w*|в/?у|"
    r"прав(?:а|ам|ами)?)\s*[,(]?\s*(?:сери[яию]|сер\.)\s*\)?"
    r")[ \t]*[:=|\u2014\u2013-][ \t]*"
)

_BARE_PRAVA_RX = re.compile(r"(?i)прав(?:а|ам|ами|ах)?")
_SERIES_NUM_GAP_RX = re.compile(
    r"[ \t]*[,:;№#/-]?[ \t]*(?:(?:номер|no\.?|n)[ \t]*[:№#.-]?[ \t]*)?",
    re.I,
)
_BARE_EN_LIC_RX = re.compile(r"(?i)\blicen[cs]e\b")
_DRIV_OR_RU_RX = re.compile(r"(?i)driv(?:er|ing)|в/?у|водител|прав|удостовер")
_FAST_TRIGGER_RX = re.compile(
    r"(?i)в[./]?у|водител|вод\.|прав|удостоверен|driv(?:er|ing)"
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


def _is_valid_vu_match(text, abs_start, abs_end, word):
    if _BARE_PRAVA_RX.fullmatch(word):
        snippet = text[max(0, abs_start - 25):min(len(text), abs_end + 30)]
        if _NON_DL_PRAVA_RX.search(snippet):
            return False
    return True


def _has_vu_context(text, start, end, *, glued=False):
    max_left = 75 if glued else 95
    left_off = max(0, start - max_left)
    left = text[left_off:start]
    if _IMMED_OTHER_RX.search(left):
        return False

    # 1. Сильный маркер ВУ слева.
    last_vu = None
    for m in _VU_STRONG_RX.finditer(left):
        if _is_valid_vu_match(text, left_off + m.start(), left_off + m.end(), m.group(0)):
            last_vu = m
    if last_vu is not None:
        gap = left[last_vu.end():]
        if gap.count("\n") <= 1 and "\n\n" not in gap and not _STOP_GAP_RX.search(gap):
            if not re.search(r"\d{4,}", gap):
                if not (glued and _SENT_END_RX.search(gap)):
                    return True

    # 2. Слово "удостоверение" слева (кроме личности, пенсионного, военного, служебного).
    last_ud = None
    for m in _UDOST_RX.finditer(left):
        last_ud = m
    if last_ud is not None:
        gap = left[last_ud.end():]
        if (gap.count("\n") <= 1 and "\n\n" not in gap
                and not _STOP_GAP_RX.search(gap) and not re.search(r"\d{4,}", gap)):
            if not _PTS_LABEL_RX.search(text[max(0, start - 60):start]):
                if not glued and len(gap) <= 15 and "\n" not in gap:
                    return True
                win = text[max(0, start - 180):min(len(text), end + 150)]
                if _AUTO_CTX_RX.search(win):
                    return True
                doc_before = text[max(0, start - 600):start]
                for m in _VU_STRONG_RX.finditer(doc_before):
                    if not _BARE_PRAVA_RX.fullmatch(m.group(0)):
                        return True

    # 3. Сильный маркер ВУ справа на той же строке (без границ предложений/полей).
    right = text[end:min(len(text), end + 30)]
    if "\n" in right:
        right = right.split("\n", 1)[0]
    m_right = _VU_STRONG_RX.search(right)
    if m_right is not None:
        gap_r = right[:m_right.start()]
        if (not re.search(r"[.;:]", gap_r)
                and not _STOP_GAP_RX.search(gap_r)
                and not re.search(r"\d{4,}", gap_r)):
            if _is_valid_vu_match(text, end + m_right.start(), end + m_right.end(), m_right.group(0)):
                return True

    return False


def _is_pts_overlapping_vu(text, sa, sb, pa, pb):
    if not (sa <= pa and pb <= sb):
        return False
    return not bool(_PTS_LABEL_RX.search(text[max(0, sa - 40):sa]))


def _find_vu_pairs(text, spans):
    found = []
    for rx, glued in ((_PAIR_SEP_RX, False), (_PAIR_GLUED_RX, True)):
        for m in rx.finditer(text):
            sa, sb = m.span("series")
            na, nb = m.span("number")
            pa, pb = sa, nb
            if glued:
                if _overlaps(pa, pb, spans):
                    continue
                if text[max(0, pa - 3):pa].strip() in ("+7", "8", "+"):
                    continue
            else:
                blocking = [
                    s for s in spans
                    if max(pa, s[0]) < min(pb, s[1]) and s[2] not in ("ВУ_СЕРИЯ", "ВУ_НОМЕР", "ПТС")
                ]
                if blocking:
                    continue
                pts_ov = [s for s in spans if s[2] == "ПТС" and max(pa, s[0]) < min(pb, s[1])]
                if pts_ov and not all(_is_pts_overlapping_vu(text, s[0], s[1], pa, pb) for s in pts_ov):
                    continue
            if not _has_vu_context(text, pa, pb, glued=glued):
                continue
            if any(max(pa, f[0][0]) < min(pb, f[1][1]) for f in found):
                continue
            found.append(((sa, sb), (na, nb)))
    return found


def apply(text, spans):
    """Возвращает обновленный список спанов (start, end, type) с восстановленными ВУ_СЕРИЯ."""
    out = _normalize_spans(spans)
    has_vu_num = any(s[2] == "ВУ_НОМЕР" for s in out)
    if not has_vu_num and not _FAST_TRIGGER_RX.search(text):
        return out

    added = []

    # 1. Серия из полной пары ВУ (раздельной, перехваченной ПТС или слитной 10-значной).
    for (sa, sb), _ in _find_vu_pairs(text, out):
        if not any(s[2] == "ВУ_СЕРИЯ" and max(sa, s[0]) < min(sb, s[1]) for s in out + added):
            if not _overlaps(sa, sb, out, exclude_types=("ПТС",)):
                added.append((sa, sb, "ВУ_СЕРИЯ"))

    # 2. Восстановление серии непосредственно слева от уже найденного ВУ_НОМЕР.
    for na, nb, t in list(out + added):
        if t != "ВУ_НОМЕР":
            continue
        if any(s[2] == "ВУ_СЕРИЯ" and 0 <= na - s[1] <= 60 for s in out + added):
            continue
        # Не привязываемся к шумовому ВУ_НОМЕР на голое английское license без driver/driving.
        w80 = text[max(0, na - 80):na]
        if _BARE_EN_LIC_RX.search(w80) and not _DRIV_OR_RU_RX.search(w80):
            continue
        left_off = max(0, na - 25)
        left = text[left_off:na]
        m_last = None
        for m in _SINGLE_SERIES_RX.finditer(left):
            if _SERIES_NUM_GAP_RX.fullmatch(left[m.end():]):
                m_last = m
        if m_last is not None:
            sa = left_off + m_last.start("series")
            sb = left_off + m_last.end("series")
            if not _overlaps(sa, sb, out + added, exclude_types=("ПТС",)):
                added.append((sa, sb, "ВУ_СЕРИЯ"))

    # 3. Явная табличная или анкетная подпись отдельной серии ВУ.
    for m in _EXPLICIT_SERIES_LABEL_RX.finditer(text):
        tail = text[m.end():min(len(text), m.end() + 12)]
        ms = _SINGLE_SERIES_RX.match(tail)
        if ms:
            sa = m.end() + ms.start("series")
            sb = m.end() + ms.end("series")
            if not _overlaps(sa, sb, out + added):
                added.append((sa, sb, "ВУ_СЕРИЯ"))

    return out + added

# --- Подключение к общему контракту Span ---
RULE_ID: str = 'vu_series'
GROUP: str = "g3"
STAGE: str = 'B15'
STAGE_STEP: int = 4
ORDER_IDX: int = 25
ENV_FLAG: str = 'PII_B19_VU_SERIES'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '1f64201b6c7e874d11e8db93aef9ac1f642d1d1c100bbedf42e33f3ce1c6b1da'
AFFECTED_TYPES: tuple[str, ...] = ('ВУ_СЕРИЯ',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b19:vu_series'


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

"""Правило постобработки для поля ВУ_НОМЕР.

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
"""Постобработка для ВУ_НОМЕР (водительское удостоверение).

Восстанавливает пропущенные номера ВУ РФ и снимает ложное срабатывание на голое
английское license:
1. Удаление одиночного ВУ_НОМЕР при голом английском license/licence без driver/driving
   и без русских маркеров ВУ.
2. Полная раздельная пара (DD DD / DDDD / старый формат DD КК + 6 цифр или 3+3 цифры)
   в контексте ВУ (в том числе если старый формат был перехвачен типом ПТС).
3. Слитная 10-значная запись ВУ (4 цифры серии + 6 цифр номера) в контексте ВУ.
4. Восстановление номера после уже найденной ВУ_СЕРИЯ (6 цифр, 3+3 цифры или
   русские числительные прописью ровно на 6 цифр после слова номер/№).
5. Явная табличная или анкетная подпись отдельного номера ВУ.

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

_SINGLE_NUM_RX = re.compile(rf"(?<![\w])(?P<number>{_NUM_BODY})(?![\w])")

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

_EXPLICIT_NUM_LABEL_RX = re.compile(
    r"(?i)(?:"
    r"(?:номер|№)\s+(?:водительск\w*\s+(?:удостоверен\w*|прав\w*)|прав|в/?у)|"
    r"(?:водительск\w*\s+(?:удостоверен\w*|прав\w*)|удостоверен\w*\s+водител\w*|в/?у|"
    r"прав(?:а|ам|ами)?)\s*[,(]?\s*(?:номер|№)\s*\)?"
    r")[ \t]*[:=|\u2014\u2013-][ \t]*"
)

_UNITS_MAP = {
    "ноль": 0, "нуль": 0,
    "один": 1, "одна": 1, "два": 2, "две": 2, "три": 3, "четыре": 4,
    "пять": 5, "шесть": 6, "семь": 7, "восемь": 8, "девять": 9,
}
_TEENS_MAP = {
    "десять": 10, "одиннадцать": 11, "двенадцать": 12, "тринадцать": 13,
    "четырнадцать": 14, "пятнадцать": 15, "шестнадцать": 16,
    "семнадцать": 17, "восемнадцать": 18, "девятнадцать": 19,
}
_TENS_MAP = {
    "двадцать": 20, "тридцать": 30, "сорок": 40, "пятьдесят": 50,
    "шестьдесят": 60, "семьдесят": 70, "восемьдесят": 80, "девяносто": 90,
}
_ALL_NUM_WORDS = set(_UNITS_MAP) | set(_TEENS_MAP) | set(_TENS_MAP)
_NUM_WORD_ALT = "|".join(sorted(_ALL_NUM_WORDS, key=len, reverse=True))
_NUM_WORD_SEQ_RX = re.compile(
    rf"(?<![а-я\u0451А-Я\u0401])(?:{_NUM_WORD_ALT})"
    rf"(?:[ \t]+(?:{_NUM_WORD_ALT})){{2,7}}(?![а-я\u0451А-Я\u0401])",
    re.I,
)

_BARE_PRAVA_RX = re.compile(r"(?i)прав(?:а|ам|ами|ах)?")
_BARE_EN_LIC_RX = re.compile(r"(?i)\blicen[cs]e\b")
_DRIV_OR_RU_RX = re.compile(r"(?i)driv(?:er|ing)|в/?у|водител|прав|удостовер")
_FAST_TRIGGER_RX = re.compile(
    r"(?i)в[./]?у|водител|вод\.|прав|удостоверен|driv(?:er|ing)|licen[cs]e"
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


def _decode_six_digits_words(phrase):
    """Проверяет, что русские слова-числительные кодируют ровно 6 цифр (не 000000)."""
    toks = [t.lower() for t in re.findall(r"[а-я\u0451]+", phrase, re.I)]
    if not toks or not all(t in _ALL_NUM_WORDS for t in toks):
        return False
    digits = []
    i = 0
    while i < len(toks):
        w = toks[i]
        if w in _TENS_MAP:
            if i + 1 < len(toks) and toks[i + 1] in _UNITS_MAP and _UNITS_MAP[toks[i + 1]] > 0:
                digits.append(f"{_TENS_MAP[w] + _UNITS_MAP[toks[i + 1]]:02d}")
                i += 2
            else:
                digits.append(f"{_TENS_MAP[w]:02d}")
                i += 1
        elif w in _TEENS_MAP:
            digits.append(f"{_TEENS_MAP[w]:02d}")
            i += 1
        else:
            digits.append(str(_UNITS_MAP[w]))
            i += 1
    s = "".join(digits)
    return len(s) == 6 and s != "000000"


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
    """Возвращает обновленный список спанов (start, end, type) с исправленными ВУ_НОМЕР."""
    out = _normalize_spans(spans)
    has_vu_any = any(s[2] in ("ВУ_СЕРИЯ", "ВУ_НОМЕР") for s in out)
    if not has_vu_any and not _FAST_TRIGGER_RX.search(text):
        return out

    # 1. Снимаем ложный одиночный ВУ_НОМЕР при голом английском license/licence.
    cleaned = []
    for s in out:
        if s[2] == "ВУ_НОМЕР":
            a, b, _ = s
            has_ser_near = any(x[2] == "ВУ_СЕРИЯ" and abs(x[0] - a) <= 80 for x in out)
            if not has_ser_near:
                w80 = text[max(0, a - 80):a]
                if _BARE_EN_LIC_RX.search(w80) and not _DRIV_OR_RU_RX.search(w80):
                    continue
        cleaned.append(s)
    out = cleaned

    added = []

    # 2. Номер из полной пары ВУ (раздельной, перехваченной ПТС, слитной 10-значной, 3+3).
    for _, (na, nb) in _find_vu_pairs(text, out):
        if not any(s[2] == "ВУ_НОМЕР" and max(na, s[0]) < min(nb, s[1]) for s in out + added):
            if not _overlaps(na, nb, out, exclude_types=("ПТС",)):
                added.append((na, nb, "ВУ_НОМЕР"))

    # 3. Восстановление номера справа от уже найденной ВУ_СЕРИЯ (цифры или пропись 6 цифр).
    for sa, sb, t in list(out + added):
        if t != "ВУ_СЕРИЯ":
            continue
        if any(s[2] == "ВУ_НОМЕР" and 0 <= s[0] - sb <= 100 for s in out + added):
            continue
        right = text[sb:min(len(text), sb + 150)]
        found_num = False
        for m in _SINGLE_NUM_RX.finditer(right[:45]):
            gap = right[:m.start("number")]
            if gap.count("\n") <= 2 and not _STOP_GAP_RX.search(gap):
                if (re.fullmatch(r"[ \t]*[,:;№#/-]?[ \t]*", gap)
                        or re.search(r"(?i)(?:номер|№|\bno\.?)", gap)):
                    na = sb + m.start("number")
                    nb = sb + m.end("number")
                    if not _overlaps(na, nb, out + added, exclude_types=("ПТС",)):
                        added.append((na, nb, "ВУ_НОМЕР"))
                        found_num = True
                        break
        if found_num:
            continue
        for m in _NUM_WORD_SEQ_RX.finditer(right):
            gap = right[:m.start()]
            if len(gap) <= 75 and gap.count("\n") <= 2 and not _STOP_GAP_RX.search(gap):
                if re.search(r"(?i)(?:номер|№)", gap):
                    if _decode_six_digits_words(m.group(0)):
                        na = sb + m.start()
                        nb = sb + m.end()
                        if not _overlaps(na, nb, out + added):
                            added.append((na, nb, "ВУ_НОМЕР"))
                            break

    # 4. Явная табличная или анкетная подпись отдельного номера ВУ.
    for m in _EXPLICIT_NUM_LABEL_RX.finditer(text):
        tail = text[m.end():min(len(text), m.end() + 12)]
        mn = _SINGLE_NUM_RX.match(tail)
        if mn:
            na = m.end() + mn.start("number")
            nb = m.end() + mn.end("number")
            if not _overlaps(na, nb, out + added):
                added.append((na, nb, "ВУ_НОМЕР"))

    return out + added

# --- Подключение к общему контракту Span ---
RULE_ID: str = 'vu_number'
GROUP: str = "g3"
STAGE: str = 'B15'
STAGE_STEP: int = 3
ORDER_IDX: int = 24
ENV_FLAG: str = 'PII_B19_VU_NUMBER'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = 'b558e66426bfcfd8f8c282fc464c73b4df2e6a674e6da4f060c7ccdecd6b25e6'
AFFECTED_TYPES: tuple[str, ...] = ('ВУ_НОМЕР',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b19:vu_number'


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

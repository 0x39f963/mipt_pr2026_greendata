"""Правило добора пропущенных ответов для полей ВУ_СЕРИЯ и ВУ_НОМЕР (водительское удостоверение).

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети. Ниже встроен код правила и обертка apply_spans,
через которую правило вызывается из реестра группы.
"""
from __future__ import annotations

from collections import defaultdict as _defaultdict, deque as _deque
from dataclasses import dataclass as _dataclass
from typing import Sequence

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
"""ВУ-FN. Добор пропущенных серии и номера ВУ с проверкой границ перед добавлением."""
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

# Юридические и неавтомобильные значения слова "права".
_NON_DL_PRAVA_RX = re.compile(
    r"(?i)(?:прав(?:а|ам|ами|ах)?\s+(?:собственности|доступа|человека|требования|голоса|"
    r"пользовател\w*|администратор\w*|потребител\w*|работник\w*|граждан\w*|ребенк\w*|реб\u0451нк\w*|"
    r"сторон\w*|участник\w*|третьих|субъект\w*|покупател\w*|арендатор\w*|поставщик\w*|кредитор\w*|должник\w*|"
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
    r"(?i)"
    r"(?<!пенсионного )(?<!пенсионное )(?<!военного )(?<!военное )"
    r"(?<!служебного )(?<!служебное )(?<!ветеранского )(?<!ветеранское )"
    r"(?<!студенческого )(?<!студенческое )(?<!школьного )(?<!школьное )"
    r"(?<!членского )(?<!членское )(?<!командировочного )(?<!командировочное )"
    r"(?<!почетного )(?<!почетное )(?<!поч\u0451тного )(?<!поч\u0451тное )"
    r"удостоверен\w*\b(?!\s+(?:личност|ветерана|инвалида|пенсионера|многодетн|участника|"
    r"адвоката|депутата|журналиста|судьи|прокурора|работника|сотрудника|охранника|охотника|рыболова))"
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
    r"тел\.?|телефон\w*|сч[е\u0451]т\w*|карт\w*|код\s+подразделен\w*|индекс\w*|"
    r"\b(?:id|uid|user_id|order_id|account_id|session|token|phone|tel|inn)\b)\s*[:=№#-]*\s*$"
)

_SENT_END_RX = re.compile(
    r"(?<!\bуд)(?<!\bвод)(?<!\bкат)(?<!\bсер)(?<!\bно)(?<!\bno)(?<!\bв)(?<!\bу)(?<!\bг)"
    r"\.[ \t]+[А-Я\u0401A-Z][а-я\u0451a-z]"
)

_PTS_LABEL_RX = re.compile(r"(?i)(?<![а-я\u0451])э?птс(?![а-я\u0451])|паспорт\w*\s+тс")
_INDEX_LABEL_RX = re.compile(r"(?i)(?:почтов\w*\s+)?индекс\w*")
_PASS_LABEL_RX = re.compile(r"(?i)паспорт\w*|пасп\.|passport")
_BARE_PRAVA_RX = re.compile(r"(?i)прав(?:а|ам|ами|ах)?")
_TECH_PREFIX_RX = re.compile(r"(?i)(?:https?://|[a-z_]+=[ \t]*)$")
_DIGITS4_RX = re.compile(r"\d{4,}")
_RIGHT_PUNCT_RX = re.compile(r"[.;:]")
_FAST_TRIGGER_RX = re.compile(
    r"(?i)в[./]?у|водител|вод\.|прав|удостоверен|driv(?:er|ing)"
)


def _normalize_spans(spans):
    out = []
    for s in spans:
        if isinstance(s, (tuple, list)):
            out.append((int(s[0]), int(s[1]), s[2]))
        else:
            out.append((int(s.start), int(s.end), s.type))
    return out


def _is_valid_vu_match(text, abs_start, abs_end, word):
    if _BARE_PRAVA_RX.fullmatch(word):
        snippet = text[max(0, abs_start - 25):min(len(text), abs_end + 30)]
        if _NON_DL_PRAVA_RX.search(snippet):
            return False
    return True


def _has_left_strong_vu(text, start, max_left, *, forbid_sent_end=False):
    left_off = max(0, start - max_left)
    left = text[left_off:start]
    if _IMMED_OTHER_RX.search(left):
        return False
    last_vu = None
    for m in _VU_STRONG_RX.finditer(left):
        if _is_valid_vu_match(text, left_off + m.start(), left_off + m.end(), m.group(0)):
            last_vu = m
    if last_vu is None:
        return False
    gap = left[last_vu.end():]
    if gap.count("\n") > 1 or "\n\n" in gap:
        return False
    if _STOP_GAP_RX.search(gap) or _DIGITS4_RX.search(gap):
        return False
    if forbid_sent_end and _SENT_END_RX.search(gap):
        return False
    return True


def _has_left_udost(text, start, end, *, glued):
    left_off = max(0, start - 95)
    left = text[left_off:start]
    if _IMMED_OTHER_RX.search(left):
        return False
    if _PTS_LABEL_RX.search(text[max(0, start - 60):start]):
        return False
    last_ud = None
    for m in _UDOST_RX.finditer(left):
        last_ud = m
    if last_ud is None:
        return False
    gap = left[last_ud.end():]
    if gap.count("\n") > 1 or "\n\n" in gap:
        return False
    if _STOP_GAP_RX.search(gap) or _DIGITS4_RX.search(gap):
        return False
    if len(gap) <= 15 and "\n" not in gap:
        return True
    if not glued:
        win = text[max(0, start - 180):min(len(text), end + 150)]
        if _AUTO_CTX_RX.search(win):
            return True
        doc_before = text[max(0, start - 600):start]
        for m in _VU_STRONG_RX.finditer(doc_before):
            if not _BARE_PRAVA_RX.fullmatch(m.group(0)):
                return True
    return False


def _has_right_vu_wide(text, start, end):
    # Отсев, если в текущем предложении/строке слева упомянут другой документ.
    left_line = text[max(0, start - 120):start]
    if "\n" in left_line:
        left_line = left_line.rsplit("\n", 1)[-1]
    if _STOP_GAP_RX.search(left_line) or _IMMED_OTHER_RX.search(text[max(0, start - 60):start]):
        return False
    right = text[end:min(len(text), end + 60)]
    if "\n" in right:
        right = right.split("\n", 1)[0]
    m_right = _VU_STRONG_RX.search(right)
    if m_right is None:
        return False
    gap_r = right[:m_right.start()]
    if _RIGHT_PUNCT_RX.search(gap_r) or _STOP_GAP_RX.search(gap_r) or _DIGITS4_RX.search(gap_r):
        return False
    return _is_valid_vu_match(text, end + m_right.start(), end + m_right.end(), m_right.group(0))


def _candidates(text: str, spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """Возвращает обновленный список спанов (start, end, type) с восстановленными ВУ_СЕРИЯ и ВУ_НОМЕР."""
    out = _normalize_spans(spans)
    if not _FAST_TRIGGER_RX.search(text):
        return out

    added = []
    seen_pairs = []

    def emit_pair(sa, sb, na, nb):
        if any(max(sa, pa) < min(nb, pb) for pa, pb in seen_pairs):
            return
        seen_pairs.append((sa, nb))
        if not any(s[2] == "ВУ_СЕРИЯ" and max(sa, s[0]) < min(sb, s[1]) for s in out + added):
            added.append((sa, sb, "ВУ_СЕРИЯ"))
        if not any(s[2] == "ВУ_НОМЕР" and max(na, s[0]) < min(nb, s[1]) for s in out + added):
            added.append((na, nb, "ВУ_НОМЕР"))

    # 1. Раздельные пары (DD DD / DDDD / DD КК + DDDDDD / DDD DDD).
    for m in _PAIR_SEP_RX.finditer(text):
        sa, sb = m.span("series")
        na, nb = m.span("number")
        pa, pb = sa, nb
        has_s = any(s[2] == "ВУ_СЕРИЯ" and max(sa, s[0]) < min(sb, s[1]) for s in out)
        has_n = any(s[2] == "ВУ_НОМЕР" and max(na, s[0]) < min(nb, s[1]) for s in out)
        if has_s and has_n:
            continue

        ov_all = [s for s in out if max(pa, s[0]) < min(pb, s[1])]
        ov_other = [s for s in ov_all if s[2] not in ("ВУ_СЕРИЯ", "ВУ_НОМЕР")]

        if ov_other and all(
            s[2] == "ИНДЕКС"
            and max(na, s[0]) < min(nb, s[1])
            and not (max(sa, s[0]) < min(sb, s[1]))
            for s in ov_other
        ):
            # 6-значный номер пары ВУ перехвачен типом ИНДЕКС без подписи индекса.
            if not _INDEX_LABEL_RX.search(text[max(0, pa - 60):pa]):
                if _has_left_strong_vu(text, pa, 95) or _has_left_udost(text, pa, pb, glued=False):
                    emit_pair(sa, sb, na, nb)
        elif ov_other and all(s[2] in ("ПАСПОРТ_СЕРИЯ", "ПАСПОРТ_НОМЕР") for s in ov_other):
            # Раздельная пара ВУ перехвачена ПАСПОРТ_* при прямом маркере ВУ слева.
            if not _PASS_LABEL_RX.search(text[max(0, pa - 80):pa]):
                if _has_left_strong_vu(text, pa, 75):
                    emit_pair(sa, sb, na, nb)
        elif not ov_all:
            # Свободная раздельная пара с сильным маркером ВУ справа (до 60 символов).
            if _has_right_vu_wide(text, pa, pb):
                emit_pair(sa, sb, na, nb)

    # 2. Слитные 10-значные пары (DDDD + DDDDDD).
    for m in _PAIR_GLUED_RX.finditer(text):
        sa, sb = m.span("series")
        na, nb = m.span("number")
        pa, pb = sa, nb
        has_s = any(s[2] == "ВУ_СЕРИЯ" and max(sa, s[0]) < min(sb, s[1]) for s in out)
        has_n = any(s[2] == "ВУ_НОМЕР" and max(na, s[0]) < min(nb, s[1]) for s in out)
        if has_s and has_n:
            continue
        if text[max(0, pa - 3):pa].strip() in ("+7", "8", "+"):
            continue
        if _TECH_PREFIX_RX.search(text[max(0, pa - 25):pa]):
            continue

        ov_all = [s for s in out if max(pa, s[0]) < min(pb, s[1])]
        if not ov_all:
            # Сильный маркер ВУ слева до 100 символов (вкл. точку в инициалах/предложении).
            # Или слово "удостоверение" вплотную слева (до 15 символов на той же строке).
            # Или сильный маркер ВУ справа на той же строке до 60 символов.
            if (
                _has_left_strong_vu(text, pa, 100)
                or _has_left_udost(text, pa, pb, glued=True)
                or _has_right_vu_wide(text, pa, pb)
            ):
                emit_pair(sa, sb, na, nb)
        elif all(s[2] in ("ПАСПОРТ_СЕРИЯ", "ПАСПОРТ_НОМЕР") for s in ov_all):
            # Слитная пара ВУ перехвачена ПАСПОРТ_* при прямом маркере ВУ слева.
            if not _PASS_LABEL_RX.search(text[max(0, pa - 80):pa]):
                if _has_left_strong_vu(text, pa, 75, forbid_sent_end=True):
                    emit_pair(sa, sb, na, nb)

    return out + added

REPLACE = False

def apply(text, spans):
    out = _normalize_spans(spans)
    for a, b, kind in _candidates(text, spans)[len(out):]:
        hits = [(x,y,t) for x,y,t in out if x < b and a < y]
        if hits:
            if not REPLACE or any(t not in ('ИНДЕКС','ПАСПОРТ_НОМЕР','ПАСПОРТ_СЕРИЯ') or x < a or y > b for x,y,t in hits):
                continue
            out = [s for s in out if s not in hits]
        out.append((a,b,kind))
    return out

# --- Параметры правила для реестра группы g6 ---
RULE_ID: str = 'vu_fn'
GROUP: str = "g6"
STAGE: str = 'B28'
STAGE_STEP: int = 1
ORDER_IDX: int = 53
ENV_FLAG: str = 'PII_B23_VU_FN'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '0029522cfa35b8ae95e1fa3b73c257ad58da7184784abd587b7f4a29e8ee7015'
AFFECTED_TYPES: tuple[str, ...] = ('ВУ_НОМЕР', 'ВУ_СЕРИЯ')
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b28:vu_fn'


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

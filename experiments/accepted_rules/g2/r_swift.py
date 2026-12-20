"""Правило постобработки для поля SWIFT.

Автономная копия исходного правила без внешних зависимостей и сетевых вызовов, чтобы его можно
было подключить в образе без сети.
Сохраняет confidence и source на нетронутых Span и гарантирует 0 <= start < end <= len(text).
"""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Sequence

from pii.contracts import Span

RULE_ID: str = 'b11_swift'
GROUP: str = 'g2'
STAGE: str = 'B11'
ORDER_IDX: int = 2
ENV_FLAG: str = 'PII_B19_SWIFT'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '4981987f3695b244a189ec91b973f16ce0b08c5d9345cdc9c49e34742bdaaac5'
AFFECTED_TYPES: tuple[str, ...] = ('SWIFT', 'БАНК', 'ОРГАНИЗАЦИЯ', 'ГОРОД', 'УЛИЦА', 'МЕСТОПОЛОЖЕНИЕ')
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = f'tc:{RULE_ID}'

# --- Код исходного правила ---

import re

# Полный стандартный перечень двухбуквенных кодов стран ISO 3166-1 alpha-2 + XK (Косово в SWIFT).
ISO_ALPHA2: frozenset[str] = frozenset((
    "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ "
    "BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ "
    "CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ "
    "DE DJ DK DM DO DZ "
    "EC EE EG EH ER ES ET "
    "FI FJ FK FM FO FR "
    "GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY "
    "HK HM HN HR HT HU "
    "ID IE IL IM IN IO IQ IR IS IT "
    "JE JM JO JP "
    "KE KG KH KI KM KN KP KR KW KY KZ "
    "LA LB LC LI LK LR LS LT LU LV LY "
    "MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ "
    "NA NC NE NF NG NI NL NO NP NR NU NZ "
    "OM "
    "PA PE PF PG PH PK PL PM PN PR PS PT PW PY "
    "QA "
    "RE RO RS RU RW "
    "SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ "
    "TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ "
    "UA UG UM US UY UZ "
    "VA VC VE VG VI VN VU "
    "WF WS "
    "XK "
    "YE YT "
    "ZA ZM ZW"
).split())

# ISO 9362: 4 буквы (банк) + 2 буквы (страна) + 2 символа (локация) + опц. 3 символа (филиал).
# Границы исключают склейку с буквами/цифрами/подчеркиванием/@/дефисом (snake_case, kebab-case, email).
_LEFT_BOUND = r"(?<![A-Za-zА-Яа-яЁё0-9_@-])"
_RIGHT_BOUND = r"(?![A-Za-zА-Яа-яЁё0-9_@-])"

# 1) Слитный верхний регистр (8 или 11 символов).
_RE_UPPER = re.compile(
    _LEFT_BOUND + r"[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?" + _RIGHT_BOUND
)
# 2) Разреженный формат ISO 9362 (4 2 2 или 4 2 2 3 в верхнем регистре).
_RE_SPACED = re.compile(
    _LEFT_BOUND + r"[A-Z]{4} [A-Z]{2} [A-Z0-9]{2}(?: [A-Z0-9]{3})?" + _RIGHT_BOUND
)
# 3) Слитный нижний регистр (8 или 11 символов).
_RE_LOWER = re.compile(
    _LEFT_BOUND + r"[a-z]{4}[a-z]{2}[a-z0-9]{2}(?:[a-z0-9]{3})?" + _RIGHT_BOUND
)

# Явные подписи SWIFT / BIC / СВИФТ.
_RE_EXPLICIT_SWIFT = re.compile(
    r"(?i)(?<![A-Za-zА-Яа-яЁё0-9_])(?:swift(?:[ /_-]?bic)?|bic[ /_-]?swift|свифт)(?![A-Za-zА-Яа-яЁё0-9_])"
)
_RE_EXPLICIT_BIC = re.compile(
    r"(?i)(?<![A-Za-zА-Яа-яЁё0-9_])(?:bic(?:[ /_-]?code)?|бик)(?![A-Za-zА-Яа-яЁё0-9_])"
)
_RE_BANK_CODE_LBL = re.compile(
    r"(?i)(?<![A-Za-zА-Яа-яЁё0-9_])"
    r"(?:bank[ _-]?(?:identifier|id|code|routing)|код[ _-]?банка|"
    r"международн\w*\s+код\w*(?:\s+банка)?|корр\.?\s*банк\w*|"
    r"intermediary[ _-]?bank|correspondent[ _-]?bank|beneficiary[ _-]?bank)"
    r"(?![A-Za-zА-Яа-яЁё0-9_])"
)

# Сильный международный платежный контекст.
_RE_IBAN_WORD = re.compile(r"(?i)\b(?:iban|ибан)\b")
_RE_BANK_WORD = re.compile(r"(?i)\b(?:bank(?:ing|s)?|банк\w*)\b")
_RE_STRONG_FIN_DOC = re.compile(
    r"(?i)\b(?:swift|свифт|bic|бик|iban|ибан|bank(?:ing)?|банк\w*|wire\s+transfer|remittance|"
    r"beneficiary|correspondent\s+bank|intermediary\s+bank|sepa|mt103|"
    r"перевод\w*|плат[её]ж\w*|реквизит\w*|корреспондент\w*|получател\w*|валютн\w*)\b"
)
_RE_PAY_CONTEXT = re.compile(
    r"(?i)\b(?:перевод\w*|плат[её]ж\w*|реквизит\w*|корреспондент\w*|валют\w*|получател\w*|плательщик\w*|"
    r"сч[её]т\w*|филиал\w*|отделени\w*|wire|transfer|payment|remittance|beneficiary|correspondent|"
    r"intermediary|settlement|clearing|routing|sepa|mt103|account|invoice|инвойс|"
    r"usd|eur|gbp|chf|rub|cny)\b"
)

# Признаки исходного кода / техлогов (запрещают широкий документо-уровневый откат).
_RE_CODE_OR_LOG = re.compile(
    r"(?:^\s*(?:import |from \S+ import |def |class |public class |private |protected |func |package |#include\b)|"
    r"\b(?:Traceback \(most recent|NullPointerException|StackOverflowError|HTTP/1\.[01]|@timestamp)\b|"
    r"\b(?:INFO|WARN|ERROR|DEBUG|TRACE)\s*[\[\|])",
    re.MULTILINE,
)

# Исключающие подписи небанковских кодов (артикулы, заказы, пароли, токены, техлоги).
_RE_NON_SWIFT_LEFT = re.compile(
    r"(?i)\b(?:sku|product|item|order|tracking|serial|password|passwd|pwd|token|secret|apikey|api_key|"
    r"username|login|session|cookie|uuid|guid|hash|sha256|md5|commit|branch|version|build|release|"
    r"артикул\w*|товар\w*|заказ\w*|серийн\w*|парол\w*|токен\w*|логин\w*|верси\w*|сборк\w*)\b"
)

# Признаки URL / пути / расширения файла рядом со значением.
_RE_URL_BEFORE = re.compile(r"(?:https?://|www\.|[A-Za-z0-9_]/[A-Za-z0-9_.-]*|[A-Za-z0-9_]\.)$")
_RE_DOT_EXT_AFTER = re.compile(r"^\.[A-Za-z]{2,5}\b")

# Слова-разделители, допускаемые между явной подписью SWIFT/BIC и значением на одной строке.
_RE_HARD_BREAK = re.compile(r"[;!?|\n\r]|\.\s")

# Типы, которые NER нередко ошибочно вешает прямо на код SWIFT.
_RETYPEABLE_TYPES: frozenset[str] = frozenset({
    "БАНК", "ОРГАНИЗАЦИЯ", "ГОРОД", "УЛИЦА", "МЕСТОПОЛОЖЕНИЕ",
})

# Типы существующих спанов, подтверждающие банковский/платежный контекст документа.
_FIN_SPAN_TYPES: frozenset[str] = frozenset({
    "IBAN", "SWIFT", "БАНК", "БИК", "СЧЕТ", "РАСЧЕТНЫЙ_СЧЕТ", "КОРР_СЧЕТ",
})

# Типичные суффиксы обычных английских слов (для защиты от срабатывания на слова вроде DOCUMENT, PLATFORM, BENEFICIARY).
_EN_WORD_SUFFIXES: tuple[str, ...] = (
    "TION", "SION", "MENT", "NESS", "ABLE", "IBLE", "SHIP", "ALLY", "LESS", "IOUS", "EOUS",
    "ANCE", "ENCE", "ICAL", "ULAR", "INAL", "ONAL", "ERAL", "URAL", "WARD", "WARE", "WORK",
    "ING", "TED", "SED", "DED", "NED", "RED", "LED", "GED", "CED", "VED", "TER", "SER", "DER",
    "NER", "LER", "GER", "CER", "VER", "TOR", "SOR", "DOR", "NOR", "ARY", "ORY", "ERY", "URY",
    "ITY", "OUS", "IVE", "ATE", "IZE", "ISE", "IFY", "ENT", "ANT", "EST", "IST", "ISM", "AGE",
    "URE", "ERS", "ORS", "IES", "SES", "TES", "DES", "NES", "RES", "LES", "CES", "VES",
    "WORD", "BASE", "FORM", "NAME", "CODE", "DATA", "FILE", "LINE", "LIST", "USER", "HOST",
    "PORT", "PATH", "TYPE", "MODE", "CARD", "BANK", "RATE", "DATE", "CITY", "AREA", "ZONE",
    "ITEM", "UNIT", "PART", "PLAN", "ROLE", "RULE", "INFO", "NOTE", "TEXT", "PAGE", "BOOK",
    "MAIL", "TIME", "VIEW", "LOAD", "SAVE", "OPEN", "STOP", "DONE", "NULL", "NONE", "VOID",
    "TRUE", "TEST", "PROD", "FLOW", "SHOT", "BACK", "DOWN", "OVER", "OUT",
)

# Редкие в обычных словах пары букв, частотные для банковских кодов локации.
_DOUBLE_CONSONANT_TAIL = frozenset({
    "FF", "MM", "PP", "WW", "ZZ", "BB", "GG", "KK", "HH", "JJ", "VV", "XX", "QQ", "CC", "DD", "TT",
})

_RE_CYR = re.compile(r"[А-Яа-яЁё]")
_RE_LAT = re.compile(r"[A-Za-z]")


def _vowel_ratio(s: str) -> float:
    letters = [c for c in s.lower() if "a" <= c <= "z"]
    if not letters:
        return 0.0
    return sum(c in "aeiouy" for c in letters) / len(letters)


def _max_consonant_run(s: str) -> int:
    best = cur = 0
    for c in s.lower():
        if "a" <= c <= "z" and c not in "aeiouy":
            cur += 1
            if cur > best:
                best = cur
        else:
            cur = 0
    return best


def _is_pronounceable_word_like(norm_upper: str) -> bool:
    """Возвращает True, если полностью буквенный код похож на обычное английское слово."""
    if any(c.isdigit() for c in norm_upper):
        return False
    if len(norm_upper) == 11 and norm_upper.endswith("XXX"):
        return False
    vr = _vowel_ratio(norm_upper)
    mc = _max_consonant_run(norm_upper)
    # Явно непроизносимый набор согласных или слишком мало гласных — скорее код, чем слово.
    if mc >= 4 or vr < 0.20:
        return False
    # Окончание на типичный английский суффикс при нормальной структуре слогов.
    if norm_upper.endswith(_EN_WORD_SUFFIXES):
        return True
    # Простая слоговая структура (max_cons <= 2, гласных 30-65%) без двойной согласной локации.
    if mc <= 2 and 0.30 <= vr <= 0.65 and norm_upper[-2:] not in _DOUBLE_CONSONANT_TAIL:
        return True
    return False


def _is_ru_dominant(text: str) -> bool:
    cyr = len(_RE_CYR.findall(text))
    lat = len(_RE_LAT.findall(text))
    return cyr > lat * 1.5 and cyr >= 15


def _has_explicit_label_nearby(text: str, start: int, end: int) -> tuple[bool, bool, bool]:
    """Проверяет явную подпись SWIFT/BIC слева (на той же или пред. строке) или сразу справа.

    Возвращает (has_swift_label, has_bic_only_label, is_immediate_kv).
    """
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end == -1:
        line_end = len(text)

    same_left = text[max(line_start, start - 90):start]
    seg_left = _RE_HARD_BREAK.split(same_left)[-1]

    # Явная подпись слева на той же строке (до 6 слов между подписью и кодом).
    for rx, is_swift in ((_RE_EXPLICIT_SWIFT, True), (_RE_EXPLICIT_BIC, False)):
        matches = list(rx.finditer(seg_left))
        if matches:
            last = matches[-1]
            gap = seg_left[last.end():]
            gap_words = re.findall(r"[^\W\d_]+", gap)
            if len(gap_words) <= 6 and not _RE_NON_SWIFT_LEFT.search(gap):
                is_kv = len(gap_words) == 0 and bool(re.search(r"[:=—-]", gap))
                return (is_swift, not is_swift, is_kv)

    # Подпись на предыдущей строке, если текущая строка начинается с кода.
    if not text[line_start:start].strip() and line_start > 1:
        prev_end = line_start - 1
        prev_start = text.rfind("\n", 0, prev_end) + 1
        prev_line = text[prev_start:prev_end].strip()
        if len(prev_line) <= 60:
            if _RE_EXPLICIT_SWIFT.search(prev_line):
                return (True, False, True)
            if _RE_EXPLICIT_BIC.search(prev_line):
                return (False, True, True)

    # Явная подпись сразу справа на той же строке (например, "(SWIFT)" или ", SWIFT-код").
    same_right = text[end:min(line_end, end + 30)]
    seg_right = _RE_HARD_BREAK.split(same_right)[0]
    m_sw_r = _RE_EXPLICIT_SWIFT.search(seg_right)
    if m_sw_r:
        gap = seg_right[:m_sw_r.start()]
        if len(re.findall(r"[^\W\d_]+", gap)) <= 2:
            return (True, False, False)
    m_bic_r = _RE_EXPLICIT_BIC.search(seg_right)
    if m_bic_r:
        gap = seg_right[:m_bic_r.start()]
        if len(re.findall(r"[^\W\d_]+", gap)) <= 2:
            return (False, True, False)

    return (False, False, False)


def _min_dist_to_types(start: int, end: int, spans: list[tuple[int, int, str]], types: frozenset[str]) -> int | None:
    best: int | None = None
    for s, e, t in spans:
        if t not in types:
            continue
        if s < end and start < e:
            d = 0
        elif e <= start:
            d = start - e
        else:
            d = s - end
        if best is None or d < best:
            best = d
    return best


def _extract_iban_countries(text: str, spans: list[tuple[int, int, str]]) -> set[str]:
    countries: set[str] = set()
    for s, e, t in spans:
        if t == "IBAN" and 0 <= s < e <= len(text):
            val = re.sub(r"[\s-]", "", text[s:e]).upper()
            if len(val) >= 2 and val[:2].isalpha():
                countries.add(val[:2])
    return countries


def _has_any_fin_context(text: str, spans: list[tuple[int, int, str]]) -> bool:
    if any(t in _FIN_SPAN_TYPES for _, _, t in spans if t != "SWIFT"):
        return True
    return bool(
        _RE_EXPLICIT_SWIFT.search(text)
        or _RE_EXPLICIT_BIC.search(text)
        or _RE_IBAN_WORD.search(text)
        or _RE_BANK_WORD.search(text)
        or _RE_PAY_CONTEXT.search(text)
    )


def apply(text: str, spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """Применяет постобработку SWIFT поверх спанов базовой системы.

    1) Отсеивает очевидные ложные 8-буквенные слова без цифр и без банковского контекста.
    2) Добавляет пропущенные коды SWIFT (слитные, разреженные 4-2-2[-3], строчные в рус. текстах)
       и перетипизирует ошибочно размеченные как БАНК/ОРГАНИЗАЦИЯ/ГОРОД/УЛИЦА/МЕСТОПОЛОЖЕНИЕ.
    """
    n = len(text)
    if n == 0:
        return list(spans)

    base_spans: list[tuple[int, int, str]] = [
        (int(s), int(e), str(t)) for s, e, t in spans
    ]

    doc_has_fin = _has_any_fin_context(text, base_spans)
    doc_has_strong_fin = bool(_RE_STRONG_FIN_DOC.search(text))
    doc_is_code_log = bool(_RE_CODE_OR_LOG.search(text))
    ru_dom = _is_ru_dominant(text)
    iban_countries = _extract_iban_countries(text, base_spans)
    has_iban_span = bool(iban_countries)
    has_iban_word = bool(_RE_IBAN_WORD.search(text))

    # Шаг 1: чистка ложных существующих SWIFT (8-буквенные обычные слова без цифр и контекста).
    kept: list[tuple[int, int, str]] = []
    for s, e, t in base_spans:
        if t == "SWIFT" and 0 <= s < e <= n:
            val = text[s:e]
            norm = val.replace(" ", "").upper()
            has_dig = any(c.isdigit() for c in norm)
            cc_ok = len(norm) >= 6 and norm[4:6] in ISO_ALPHA2
            sw_lbl, bic_lbl, _ = _has_explicit_label_nearby(text, s, e)
            if not (sw_lbl or bic_lbl) and not has_dig and len(norm) == 8:
                if (not doc_has_fin and _is_pronounceable_word_like(norm)) or (
                    not cc_ok and _is_pronounceable_word_like(norm)
                ):
                    continue
        kept.append((s, e, t))

    has_fin_span_doc = any(t in _FIN_SPAN_TYPES for _, _, t in kept)
    has_swift_in_doc = any(t == "SWIFT" for _, _, t in kept)

    # Шаг 2: собираем кандидатов SWIFT (приоритет у более длинного разреженного формата 4-2-2[-3]).
    raw_candidates: list[tuple[int, int, str]] = []
    for kind, rx in (("spaced", _RE_SPACED), ("upper", _RE_UPPER), ("lower", _RE_LOWER)):
        for m in rx.finditer(text):
            raw_candidates.append((m.start(), m.end(), kind))

    raw_candidates.sort(key=lambda x: (x[0], -(x[1] - x[0])))

    additions: list[tuple[int, int, str]] = []
    to_remove: set[int] = set()
    occupied_new: list[tuple[int, int]] = []

    for start, end, fmt in raw_candidates:
        if not (0 <= start < end <= n):
            continue
        if any(a < end and start < b for a, b in occupied_new):
            continue

        # Отсекаем URL, пути, расширения файлов.
        prefix_chk = text[max(0, start - 16):start]
        suffix_chk = text[end:min(n, end + 10)]
        if _RE_URL_BEFORE.search(prefix_chk) or _RE_DOT_EXT_AFTER.match(suffix_chk):
            continue

        val = text[start:end]
        norm = val.replace(" ", "").upper()
        if len(norm) not in (8, 11):
            continue

        # Проверяем пересечения с существующими спанами.
        overlapping_idxs: list[int] = []
        blocked_by_existing = False
        for idx, (es, ee, et) in enumerate(kept):
            if idx in to_remove:
                continue
            if es < end and start < ee:
                if et == "SWIFT":
                    blocked_by_existing = True
                    break
                if et in _RETYPEABLE_TYPES and start <= es and ee <= end:
                    overlapping_idxs.append(idx)
                else:
                    blocked_by_existing = True
                    break
        if blocked_by_existing:
            continue

        cc = norm[4:6]
        cc_ok = cc in ISO_ALPHA2
        has_dig = any(c.isdigit() for c in norm)
        ends_xxx = len(norm) == 11 and norm.endswith("XXX")
        word_like = _is_pronounceable_word_like(norm)
        mc = _max_consonant_run(norm)
        is_pure_hex = all(c in "ABCDEF0123456789" for c in norm)

        line_start = text.rfind("\n", 0, start) + 1
        same_left_40 = text[max(line_start, start - 40):start]
        if _RE_NON_SWIFT_LEFT.search(same_left_40):
            continue

        sw_lbl, bic_lbl, is_kv = _has_explicit_label_nearby(text, start, end)
        has_lbl = sw_lbl or bic_lbl

        accepted = False

        # Уровень 1: Явная подпись SWIFT / BIC рядом.
        if has_lbl:
            if cc_ok:
                if fmt in ("upper", "spaced"):
                    if sw_lbl or not word_like or len(norm) == 11:
                        accepted = True
                elif fmt == "lower":
                    # Нижний регистр: никогда не берем английские слова из прозы;
                    # требуем либо цифры/XXX, либо русскоязычный текст и несловоподобную форму.
                    if has_dig or ends_xxx:
                        accepted = True
                    elif ru_dom and not word_like:
                        accepted = True
                    elif is_kv and not word_like and mc >= 4:
                        accepted = True
            elif sw_lbl and fmt == "upper" and (has_dig or ends_xxx or not word_like):
                accepted = True

        # Уровень 2: Соседство с IBAN (стандартная пара ISO 13616 + ISO 9362).
        if not accepted and cc_ok and (has_iban_span or has_iban_word):
            d_iban = _min_dist_to_types(start, end, kept, frozenset({"IBAN"}))
            near_iban = (d_iban is not None and d_iban <= 300) or bool(
                _RE_IBAN_WORD.search(text[max(0, start - 250):min(n, end + 250)])
            )
            cc_matches_iban = cc in iban_countries

            if fmt == "spaced":
                if near_iban or has_iban_span:
                    accepted = True
            elif fmt == "upper":
                if not word_like:
                    if near_iban or cc_matches_iban or has_iban_span:
                        accepted = True
                elif cc_matches_iban and d_iban is not None and d_iban <= 60:
                    accepted = True
            elif fmt == "lower":
                if ru_dom and not word_like and (near_iban or has_iban_span):
                    accepted = True

        # Уровень 3: Банковский/платежный контекст без IBAN и без слова SWIFT/BIC рядом.
        if not accepted and cc_ok:
            win_left = text[max(0, start - 180):start]
            win_right = text[end:min(n, end + 180)]
            win_ctx = win_left + " " + win_right

            has_bcode_lbl = bool(_RE_BANK_CODE_LBL.search(text[max(line_start, start - 80):start]))
            has_bank_near = bool(_RE_BANK_WORD.search(win_ctx))
            has_pay_near = bool(_RE_PAY_CONTEXT.search(win_ctx))
            d_fin = _min_dist_to_types(start, end, kept, _FIN_SPAN_TYPES)
            has_fin_span_near = d_fin is not None and d_fin <= 250

            if fmt == "spaced":
                if has_bcode_lbl or has_bank_near or has_pay_near or has_fin_span_near:
                    accepted = True
            elif fmt == "upper":
                if has_bcode_lbl and not word_like:
                    accepted = True
                elif (has_dig or ends_xxx) and not is_pure_hex:
                    if has_bank_near or has_pay_near or has_fin_span_near or has_swift_in_doc:
                        accepted = True
                    elif not doc_is_code_log and (doc_has_strong_fin or has_fin_span_doc):
                        accepted = True
                elif not word_like and not doc_is_code_log:
                    if (has_bank_near and has_pay_near) and (ru_dom or mc >= 4):
                        accepted = True
                    elif mc >= 4 and (doc_has_strong_fin or has_fin_span_doc):
                        accepted = True
            elif fmt == "lower":
                if ru_dom and not word_like and (has_dig or ends_xxx or mc >= 4):
                    if has_bcode_lbl or (has_bank_near and has_pay_near) or has_fin_span_near:
                        accepted = True

        if accepted:
            for idx in overlapping_idxs:
                to_remove.add(idx)
            additions.append((start, end, "SWIFT"))
            occupied_new.append((start, end))

    result = [sp for idx, sp in enumerate(kept) if idx not in to_remove]
    result.extend(additions)
    result.sort(key=lambda x: (x[0], x[1], x[2]))
    return result

# --- Единый адаптер контракта Span ---


def apply_spans(text: str, spans: Sequence[Span]) -> list[Span]:
    """Применяет правило к списку Span с сохранением confidence/source нетронутых спанов."""
    text_len = len(text)
    if text_len == 0:
        return []

    orig_by_key: dict[tuple[int, int, str], deque[Span]] = defaultdict(deque)
    raw_in: list[tuple[int, int, str]] = []
    for sp in spans:
        a, b, typ = int(sp.start), int(sp.end), str(sp.type)
        if not (0 <= a < b <= text_len):
            continue
        key = (a, b, typ)
        orig_by_key[key].append(sp)
        raw_in.append(key)

    raw_out = apply(text, raw_in)

    result: list[Span] = []
    for item in raw_out:
        a, b, typ = int(item[0]), int(item[1]), str(item[2])
        if not (0 <= a < b <= text_len):
            continue
        key = (a, b, typ)
        bucket = orig_by_key.get(key)
        if bucket:
            result.append(bucket.popleft())
        else:
            result.append(Span(a, b, typ, DEFAULT_CONFIDENCE, DEFAULT_SOURCE))
    return result

"""Правило для поля КАРТА_PAN (номер банковской карты).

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
"""Правило последнего шага для КАРТА_PAN. Без моделей и сети.

Правило работает поверх ответов программы (включая предыдущие правила постобработки) и затрагивает только тип КАРТА_PAN;
интервалы других 50 типов не удаляются, не сдвигаются и не перезаписываются.

Компоненты правила:
1. FP_GRP (разбиение цифр на группы):
   - снимает ответы КАРТА_PAN с невозможным для банковской карты разбиением на группы:
     4 и более групп, не совпадающих с шаблоном 4-4-4-X / 4-4-4-4-X (строки логов вида
     13-1-1-1, 5-4-6-3, 2-2-2-2-2-2-2-2), а также 3-10 (телефон/ЭСП) и 9-9 (два БИК/кода).
2. FP_ACCT (20-значный банковский счет и пересечение со счетом):
   - снимает 16-значный КАРТА_PAN, сразу за которым идет пробел/дефис и еще 4 цифры
     (первые 16 цифр 20-значного банковского счета РФ), а также ответы, пересекающие уже
     найденный СЧЕТ / РАСЧЕТНЫЙ_СЧЕТ / КОРР_СЧЕТ / ЭСП / БИК.
3. FP_MII (стандарт ISO/IEC 7812 MII/IIN и Unix-метки времени):
   - снимает ответы, начинающиеся с цифр 0, 1, 7, 9 (вне диапазонов банковских карт MII 2-6/8),
     если рядом нет подписи карты;
   - снимает слитные 16-значные номера на 0/1/7/9 и слитные 19-значные метки времени на 1
     в технических строках/окнах.
4. FP_TECH (технические окна без признаков карты):
   - в техническом окне журнала/кода без подписи карты и без соседних полей карты
     (КАРТА_CVV / КАРТА_СРОК / КАРТА_PIN) снимает нетипичные ответы (оставляя стандартные
     сгруппированные Visa/Mastercard 4-4-4-4 с корректной суммой Луна).
5. FN_CTX (сгруппированные номера карт с контекстом карты):
   - находит стандартные форматы карт (4-4-4-4, 4-6-5, 4-6-4, 4-4-4-3, 4-4-4-1 через пробел
     или дефис) с валидным префиксом платежной системы (Visa, Mastercard, Мир, Amex, Diners,
     JCB, UnionPay, Discover, Maestro) при наличии подписи карты/платежной системы или соседнего
     поля КАРТА_CVV/КАРТА_СРОК/КАРТА_PIN, включая записи после жирной подписи Markdown (**...**).
6. FN_LUHN (сгруппированные номера с корректной суммой Луна):
   - находит стандартные сгруппированные номера карт с валидным IIN и пройденным алгоритмом Луна
     вне технических окон и без подписи чужого документа.
7. FN_CONTIG (слитные 15-16 цифр с Луном и контекстом):
   - находит слитные 15-16-значные номера с валидным IIN, корректной суммой Луна и подписью карты
     или соседним полем карты вне технических окон.
8. FN_BARE_GRP (строгие 4-4-4-4 Visa/MC/Мир и 4-6-5 Amex через пробел):
   - вне технических окон и без подписи чужого поля находит строгий пробельный формат
     4-4-4-4 (Visa 4, Mastercard 51-55, Мир 2200-2204) или 4-6-5 (Amex 34/37).
"""
import re

TARGET = 'КАРТА_PAN'
CARD_SIBLINGS = frozenset({'КАРТА_CVV', 'КАРТА_СРОК', 'КАРТА_PIN'})
ACCT_TYPES = frozenset({'СЧЕТ', 'РАСЧЕТНЫЙ_СЧЕТ', 'КОРР_СЧЕТ', 'ЭСП', 'БИК'})

_CYR = 'А-Яа-я\u0401\u0451'
_E_YO = '[е\u0451]'

# Признак технической строки (лог, метки времени); своя копия, только стандартная библиотека.
_WIN_LINES = 3
_TS_LINE = re.compile(
    r'^\W{0,3}(\d{2,4}[-./]\d{1,2}[-./]\d{1,4}|\d{1,2}:\d{2}:\d{2}|\d{9,13}\b|[A-Z][a-z]{2} +\d{1,2} )'
)
_LEVEL = re.compile(r'\b(INFO|WARN|WARNING|ERROR|DEBUG|TRACE|FATAL|CRITICAL)\b')
_KV = re.compile(r'\w[\w.-]*[=:][^\s=:]')
_JSONK = re.compile(r'"[\w.-]+"\s*:')
_CODE = re.compile(r'[{}\[\]();=<>/\\|`$_]')
_RU_WORD = re.compile(rf'[а-я\u0451]{{3}}', re.I)


def _tech_line(ln: str) -> bool:
    st = ln.lstrip()
    if _TS_LINE.search(ln) or _LEVEL.search(ln) or len(_KV.findall(ln)) >= 2:
        return True
    if st[:1] in ('{', '[', '"', '<') or _JSONK.search(ln):
        return True
    return len(_CODE.findall(ln)) >= 3 and not _RU_WORD.search(ln)


def _looks_technical(text: str, a: int, b: int) -> bool:
    lo = text.rfind('\n', 0, a) + 1
    hi = text.find('\n', b)
    hi = len(text) if hi < 0 else hi
    lines = [text[lo:hi]]
    p = lo - 1
    up = 0
    while p > 0 and up < _WIN_LINES:
        q = text.rfind('\n', 0, p) + 1
        ln = text[q:p]
        if ln.strip():
            lines.append(ln)
            up += 1
        p = q - 1
    p = hi + 1
    dn = 0
    while p < len(text) and dn < _WIN_LINES:
        q = text.find('\n', p)
        q = len(text) if q < 0 else q
        ln = text[p:q]
        if ln.strip():
            lines.append(ln)
            dn += 1
        p = q + 1
    lines = [x for x in lines if x.strip()]
    if len(lines) < 2:
        return False
    return 2 * sum(_tech_line(x) for x in lines) >= len(lines)


CARD_CTX_RE = re.compile(
    rf'(?i)(?:карт[аыеуо]|картой|карточк\w*|номер\s+карт|дебетов\w*|кредитн\w*|'
    r'\bpan\b|\bcard\b|credit\s+card|debit\s+card|payment\s+card|bank\s+card|'
    r'\bvisa\b|\bmastercard\b|\bмастеркард\b|\bмир\b|\bmir\b|\bmaestro\b|\bamex\b|'
    r'\bamerican\s+express\b|\bjcb\b|\bunionpay\b|\bdiners\b|\bdiscover\b|'
    r'\bcvv2?\b|\bcvc2?\b|\bexpir|\bvalid\s+thru|\bсрок\s+действ)'
)

NON_CARD_LEFT_RE = re.compile(
    rf'(?i)(?:'
    rf'корр(?:\.|еспондентск\w*)?\s*сч{_E_YO}т|к/с|к\.с\.|'
    rf'расч{_E_YO}тн\w*\s*сч{_E_YO}т|р/с|р\.с\.|лицев\w*\s*сч{_E_YO}т|л/с|'
    rf'бик\b|инн\b|кпп\b|огрн\b|снилс\b|эсп\b|кошел{_E_YO}к|кошельк|юmoney|yoomoney|qiwi|webmoney|'
    r'телефон|тел\.|факс|полис|осаго|птс\b|стс\b|кадастр|договор|контракт|заказ|накладн|артикул|трек|штрих|серийн|'
    r'уин\b|кбк\b|октмо\b|окато\b|imei\b|imsi\b|iccid\b|isbn\b|ean\b|gtin\b|'
    r'"[^"]*(?:time|stamp|epoch|created|updated|start|end|nanos|millis|trace|span|req|corr|session|tx|pid|port|size|bytes|len|count|offset|seq)[^"]*"\s*:\s*"?$|'
    r'\b(?:time|ts|timestamp|epoch|nanos|millis|trace_?id|span_?id|req_?id|request_?id|session_?id|tx_?id|blk|block|inode|pid|tid|offset|seq|serial|imei|imsi|iccid)\s*[:=]\s*["\']?$'
    r')'
)

GROUPED_PAN_RE = re.compile(
    rf'(?<![\dA-Za-z{_CYR}])(?:'
    r'\d{4}(?P<s1>[ -])\d{4}(?P=s1)\d{4}(?P=s1)\d{4}|'
    r'\d{4}(?P<s2>[ -])\d{6}(?P=s2)\d{5}|'
    r'\d{4}(?P<s3>[ -])\d{6}(?P=s3)\d{4}|'
    r'\d{4}(?P<s4>[ -])\d{4}(?P=s4)\d{4}(?P=s4)\d{3}|'
    r'\d{4}(?P<s5>[ -])\d{4}(?P=s5)\d{4}(?P=s5)\d'
    rf')(?![\dA-Za-z{_CYR}])'
)

CONTIG_PAN_RE = re.compile(rf'(?<![\dA-Za-z{_CYR}])\d{{15,16}}(?![\dA-Za-z{_CYR}])')
MASK_LEFT_RE = re.compile(r'(?:\*{3,}|[xх\u2022]{2,})[ -]$', re.I)
MASK_RIGHT_RE = re.compile(r'^[ -](?:\*{3,}|[xх\u2022]{2,})', re.I)
EXTRA_DIGIT_RIGHT_RE = re.compile(r'^[ .-]\d')
EXTRA_DIGIT_LEFT_RE = re.compile(r'\d[ .-]$')
ACCT_TAIL_RE = re.compile(r'^[ -]\d{4}(?!\d)')
STD_VISA_MC_RE = re.compile(r'^[45]\d{3}([ -])\d{4}\1\d{4}\1\d{4}$')


def _luhn_ok(digits: list[int]) -> bool:
    if not digits or len(set(digits)) <= 1:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _valid_iin(dstr: str, nd: int) -> bool:
    """Проверяет префикс IIN/BIN платежной карты по ISO/IEC 7812."""
    if nd == 16:
        if dstr.startswith('4'):
            return True
        p2 = int(dstr[:2])
        if 50 <= p2 <= 59:
            return True
        p4 = int(dstr[:4])
        if 2200 <= p4 <= 2204 or 2221 <= p4 <= 2720:
            return True
        if dstr.startswith(('6011', '62', '65', '67')) or 644 <= int(dstr[:3]) <= 649:
            return True
        if dstr.startswith(('30', '35', '36', '38', '39')):
            return True
        return False
    if nd == 15:
        return dstr.startswith(('34', '37', '30', '36', '38', '39'))
    if nd == 14:
        return dstr.startswith(('30', '36', '38', '39'))
    if nd == 13:
        return dstr.startswith('4')
    return False


def _is_bad_group(val: str) -> bool:
    groups = [len(g) for g in re.findall(r'\d+', val)]
    if len(groups) >= 4:
        if not (groups[:3] == [4, 4, 4] and len(groups) in (4, 5) and all(1 <= g <= 4 for g in groups[3:])):
            return True
    if groups in ([3, 10], [9, 9]):
        return True
    return False


def _overlaps_any(s: int, e: int, spans: list[tuple[int, int, str]]) -> bool:
    for ps, pe, _ in spans:
        if ps < e and s < pe:
            return True
    return False


def apply(
    text: str,
    spans: list,
    *,
    use_fp_grp: bool = True,
    use_fp_acct: bool = True,
    use_fp_mii: bool = True,
    use_fp_tech: bool = True,
    use_fn_ctx: bool = True,
    use_fn_luhn: bool = True,
    use_fn_contig: bool = True,
    use_fn_bare_grp: bool = True,
) -> list[tuple[int, int, str]]:
    """Применяет правило последнего шага для КАРТА_PAN."""
    n = len(text)
    out: list[tuple[int, int, str]] = [
        (int(sp[0]), int(sp[1]), str(sp[2]))
        for sp in spans
        if 0 <= int(sp[0]) < int(sp[1]) <= n
    ]

    acct_spans = [(s, e) for s, e, t in out if t in ACCT_TYPES]
    sib_spans = [(s, e) for s, e, t in out if t in CARD_SIBLINGS]

    # 1. Снятие ложных ответов: удаляются только КАРТА_PAN, другие типы не трогаются.
    if use_fp_grp or use_fp_acct or use_fp_mii or use_fp_tech:
        kept: list[tuple[int, int, str]] = []
        for s, e, t in out:
            if t != TARGET:
                kept.append((s, e, t))
                continue
            val = text[s:e]
            digs = [int(c) for c in val if c.isdigit()]
            nd = len(digs)
            dstr = ''.join(map(str, digs))
            left80 = text[max(0, s - 80):s]
            right60 = text[e:min(n, e + 60)]
            has_card_ctx = bool(CARD_CTX_RE.search(left80) or CARD_CTX_RE.search(right60))
            tech_w = _looks_technical(text, s, e)
            lo = text.rfind('\n', 0, s) + 1
            hi = text.find('\n', e)
            hi = n if hi < 0 else hi
            tech_l = _tech_line(text[lo:hi])

            drop = False
            if use_fp_grp and _is_bad_group(val):
                drop = True
            if not drop and use_fp_acct:
                if nd == 16 and ACCT_TAIL_RE.match(right60):
                    drop = True
                elif any(as_ < e and s < ae for as_, ae in acct_spans):
                    drop = True
            if not drop and use_fp_mii and dstr and dstr[0] in '0179':
                if not has_card_ctx:
                    drop = True
                elif val.isdigit() and nd == 16:
                    drop = True
                elif val.isdigit() and nd == 19 and dstr.startswith('1') and (tech_w or tech_l):
                    drop = True
            if not drop and use_fp_tech:
                if tech_w and not has_card_ctx and not sib_spans:
                    if not (STD_VISA_MC_RE.match(val) and _luhn_ok(digs)):
                        drop = True
            if not drop:
                kept.append((s, e, t))
        out = kept

    # 2. Добор пропусков: номера карт, записанные группами цифр.
    if use_fn_ctx or use_fn_luhn or use_fn_bare_grp:
        for m in GROUPED_PAN_RE.finditer(text):
            s, e = m.start(), m.end()
            if _overlaps_any(s, e, out):
                continue
            val = m.group(0)
            if EXTRA_DIGIT_RIGHT_RE.match(text[e:e + 3]):
                continue
            if s >= 2 and EXTRA_DIGIT_LEFT_RE.search(text[s - 2:s]):
                continue
            # Отбрасываем настоящую маску номера («**** 1234»), но пропускаем жирную подпись Markdown «**Card:** ».
            if MASK_LEFT_RE.search(text[max(0, s - 6):s]) or MASK_RIGHT_RE.match(text[e:min(n, e + 6)]):
                continue
            digs = [int(c) for c in val if c.isdigit()]
            nd = len(digs)
            dstr = ''.join(map(str, digs))
            if not _valid_iin(dstr, nd):
                continue
            is_luhn = _luhn_ok(digs)
            left120 = text[max(0, s - 120):s]
            right80 = text[e:min(n, e + 80)]
            if NON_CARD_LEFT_RE.search(left120[-45:]) and not CARD_CTX_RE.search(left120[-45:]):
                continue

            has_card_ctx = bool(CARD_CTX_RE.search(left120) or CARD_CTX_RE.search(right80))
            has_near_sib = any(abs(ss - e) <= 200 or abs(s - se) <= 200 for ss, se in sib_spans)

            add = False
            if use_fn_ctx and (has_card_ctx or has_near_sib):
                if nd != 13 or is_luhn:
                    add = True
            if not add and use_fn_luhn and is_luhn:
                if not _looks_technical(text, s, e):
                    add = True
            if not add and use_fn_bare_grp and nd in (15, 16) and ' ' in val:
                if not _looks_technical(text, s, e):
                    if (
                        nd == 16
                        and (dstr.startswith('4') or 51 <= int(dstr[:2]) <= 55 or 2200 <= int(dstr[:4]) <= 2204)
                    ) or (nd == 15 and dstr.startswith(('34', '37'))):
                        add = True
            if add:
                out.append((s, e, TARGET))

    # 3. Добор пропусков: 15-16 цифр слитно, проходят проверку Луна и стоят в карточном контексте.
    if use_fn_contig:
        for m in CONTIG_PAN_RE.finditer(text):
            s, e = m.start(), m.end()
            if _overlaps_any(s, e, out):
                continue
            val = m.group(0)
            digs = [int(c) for c in val]
            nd = len(digs)
            if not _valid_iin(val, nd):
                continue
            if not _luhn_ok(digs):
                continue
            left60 = text[max(0, s - 60):s]
            right50 = text[e:min(n, e + 50)]
            if NON_CARD_LEFT_RE.search(left60[-40:]) and not CARD_CTX_RE.search(left60[-40:]):
                continue
            has_card_ctx = bool(CARD_CTX_RE.search(left60) or CARD_CTX_RE.search(right50))
            has_near_sib = any(abs(ss - e) <= 120 or abs(s - se) <= 120 for ss, se in sib_spans)
            if (has_card_ctx or has_near_sib) and not _looks_technical(text, s, e):
                out.append((s, e, TARGET))

    out.sort(key=lambda x: (x[0], x[1], x[2]))
    return out

# --- Параметры правила для реестра группы g5 ---
RULE_ID: str = 'card_pan'
GROUP: str = "g5"
STAGE: str = 'B20'
STAGE_STEP: int = 1
ORDER_IDX: int = 37
ENV_FLAG: str = 'PII_B20_CARD_PAN'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '0632301397049bf2cc88fcc33ed0631bb4f51ed63086d903ef9906cf9a788df1'
AFFECTED_TYPES: tuple[str, ...] = ('КАРТА_PAN',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b20:card_pan'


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

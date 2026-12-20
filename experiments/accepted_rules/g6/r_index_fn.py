"""Правило добора пропущенных ответов для поля ИНДЕКС (почтовый индекс).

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
"""ИНДЕКС-FN: инкрементальное правило последнего шага для добора пропусков ИНДЕКС.

Работает поверх основного правила ИНДЕКС и адресных правил
(ДОМ_КВАРТИРА, УЛИЦА, МЕСТОПОЛОЖЕНИЕ, ГОРОД). Чистая стандартная библиотека (re),
без моделей и сети, строго детерминировано и идемпотентно.

Существующие спаны всех 51 типов не изменяются, не удаляются и не пересекаются.
Пять общих механизмов добора 6-значных почтовых индексов:
  1) Уточненное соседство с адресными спанами (A_adj_refined):
     - добирает индексы рядом с адресными спанами (ГОРОД, УЛИЦА, ДОМ_КВАРТИРА,
       МЕСТОПОЛОЖЕНИЕ, СТРАНА), появившимися после основного правила ИНДЕКС (в частности ГОРОД);
     - уточняет отсев конкурирующих слов слева: сбрасывает блокировку после
       границы фразы ('. ', ';', '|', tab), при появлении явного адресного маркера
       (включая 'г.') или если конкурирующий идентификатор (ИНН, паспорт, код
       подразделения, счет и т. п.) уже закрыт размеченным спаном между словом и числом.
  2) Явная подпись индекса через точку в диалоге / анкете (B1_period):
     - на той же строке после слова 'индекс'/'инд.'/'zip'/'postal code'/'postcode'
       допускается до одной точки перед заглавной буквой ('Укажите индекс. Ответ: 101000'),
       окно до 60 знаков и до 8 слов без цифр и без '!'.
  3) Парный индекс непосредственно перед уже найденным ИНДЕКС на адресной строке (C_before_idx):
     - конструкция вида '101000, 102000, Россия' или '101000 / 102000, г. Москва'
       (разделитель - только пунктуация/союзы 'и'/'или'/'либо'/'на', <= 12 знаков,
       <= 1 слова, без цифр, при наличии адресного спана на той же строке).
  4) Индекс между двумя адресными спанами в одной строке (D_sandwich):
     - 6-значное число зажато между адресным спаном слева и адресным спаном справа
       (каждый <= 24 знаков, без цифр и без разрыва предложения в промежутке).
  5) Индекс сразу после адресного спана с явным маркером 'почт*' (E_addr_pocht):
     - конструкция вида 'г. Москва, почтовое отделение 101000' или
       'г. Москва (почтовый 101000)' (<= 30 знаков, <= 3 слов, без цифр и разрыва фразы).
"""

import re

TARGET = 'ИНДЕКС'
ADDR_TYPES = frozenset({'ГОРОД', 'УЛИЦА', 'ДОМ_КВАРТИРА', 'МЕСТОПОЛОЖЕНИЕ', 'СТРАНА'})

SATISFIED_COMP_TYPES = frozenset({
    'ИНН_ФЛ', 'ИНН_ЮЛ', 'СНИЛС', 'БИК', 'ОГРН', 'КПП',
    'ПАСПОРТ_НОМЕР', 'ПАСПОРТ_СЕРИЯ', 'ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ',
    'ВУ_НОМЕР', 'ВУ_СЕРИЯ', 'РАСЧЕТНЫЙ_СЧЕТ', 'КОРР_СЧЕТ', 'СЧЕТ',
    'ТЕЛЕФОН', 'КАРТА_PAN', 'ОСАГО', 'ПТС', 'VIN',
})
DOC_FILLED_TYPES = frozenset({'ПАСПОРТ_НОМЕР', 'ВУ_НОМЕР', 'ОСАГО', 'ПТС'})

NUM6 = re.compile(
    r'(?<![0-9A-Za-zА-Яа-яЁё_./-])(?!000000)(\d{6})(?![0-9A-Za-zА-Яа-яЁё_/-]|\.\d)'
)

_ADDR_MARKER = (
    r'(?:г|гор|город|п|пос|поселок|посёлок|пгт|с|село|д|дер|деревня|'
    r'ст|ст-ца|станица|рп|р\.п|х|хутор|аул|нп|н\.п|к|сл|мкр|снт|тер|'
    r'ул|улица|пр|пр-т|просп|проспект|пер|переулок|б-р|бул|бульвар|ш|шоссе|наб|пл|проезд|туп|аллея|'
    r'дом|кв|квартира|корп|корпус|стр|строение|оф|офис|обл|область|край|респ|республика|р-н|район|округ|'
    r'россия|рф|р\.ф)\.?'
)
RE_DIRECT_SEP = re.compile(
    rf'^(?:[\s,;/()\[\]"\'«»–—:-]|(?<![а-яёa-z]){_ADDR_MARKER}(?=[\s,.;:/()\[\]"\'«»–—-]|$))*$',
    re.I,
)
RE_NL_SEP = re.compile(
    rf'^[ \t,;.]*\r?\n[ \t]*(?:(?<![а-яёa-z]){_ADDR_MARKER}[ \t.]*){{0,2}}$',
    re.I,
)

RE_ZIP_WORD = re.compile(
    r'(?i)(?<![а-яёa-z])(?:'
    r'(?:почтов\w*\s+)?индекс(?:а|у|ом|е|ы)?|'
    r'инд\.|'
    r'zip(?:[\s_-]*code)?|postal(?:[\s_-]*code)?|postcode|post[\s_-]*code'
    r')(?![а-яёa-z])'
)
RE_NON_POSTAL = re.compile(
    r'(?i)(?<![а-яёa-z])(?:'
    r'(?:биржев\w*|фондов\w*|ценов\w*|числов\w*|товарн\w*|потребительск\w*|промышленн\w*|'
    r'климатическ\w*|ультрафиолетов\w*|массовы\w*|экологическ\w*)\s+индекс\w*|'
    r'индекс\w*\s+(?:цен|массы|инфляц\w*|доу|мосбирж\w*|ртс|развития|цитирован\w*|'
    r'качества|здоровья|хирша|деловой|активности|производства|надежности|доходности|роста|стоимости)'
    r')(?![а-яёa-z])'
)
RE_COMPETING_LEFT = re.compile(
    r'(?i)(?<![а-яёa-z])(?:'
    r'паспорт\w*|пасп\.|сери[яию]|сер\.|в/у|\bву\b|водительск\w*\s+(?:удостоверени\w*|прав\w*)|'
    r'подразделени\w*|к/п|телефон\w*|тел\.|моб\.|факс\w*|инн|снилс|бик|огрн|кпп|окато|октмо|окпо|'
    r'р/с|к/с|сч[её]т(?:а|у|ом|е)?|карт[аыеу]|pin|пин|cvv|cvc|'
    r'заказ(?:а|у|ом|е|ов)?|договор(?:а|у|ом|е)?|артикул\w*|арт\.|гост\b|код\s+подтвержден\w*|'
    r'смс|sms|otp|одноразов\w*|парол\w*|логин\w*|токен\w*|'
    r'id|uid|pid|gid|port|порт|sku|ref|order|invoice|ticket|'
    r'сумм[аыуе]|зарплат\w*|оклад\w*|доход\w*|стоимост\w*|цен[аыуе]|баланс\w*|полис\w*|осаго|птс|vin|'
    r'табел\w*|лицев\w*|абонент\w*|транзакц\w*|накладн\w*|приказ\w*|протокол\w*|дело\s*№|исх\.|вх\.|'
    r'рейс\w*|вагон\w*|билет\w*|заявк\w*|обращени\w*'
    r')(?![а-яёa-z])'
)
RE_DOC_SIX = re.compile(
    r'(?i)(?<![а-яёa-z])(?:паспорт\w*|пасп\.|в/у|\bву\b|сери[яию]|сер\.|полис\w*|птс)(?![а-яёa-z])'
)
RE_COMPETING_RIGHT = re.compile(
    r'(?i)^\s*(?:руб\.?|₽|usd|eur|\$|€|тыс\.?|млн|шт\.?|кг|м2|кв\.?\s*м|км|ч\.|мин|сек|%|г\.?\s*р\.|года\b|р\.(?!\s*п\.))'
)
RE_ADDR_CUE_EXT = re.compile(
    r'(?i)(?<![а-яёa-z])(?:адрес\w*|прожив\w*|регистр\w*|пропис\w*|жительств\w*|доставк\w*|почт\w*|'
    r'ул\.|улиц\w*|пр-т|просп\w*|пер\.|переул\w*|бул\.|шоссе|наб\.|пл\.|дом\b|кв\.|корп\.|стр\.|'
    r'обл\.|област\w*|кра[йяю]|респ\.|район\w*|р-н|город\w*|г\.|пос\.|дер\.|сел[оае]|станиц\w*|росси\w*|рф)(?![а-яёa-z])'
)
RE_LOG_LINE = re.compile(
    r'^\s*(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}|\[?\w+\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|(?:INFO|WARN|ERROR|DEBUG|TRACE)\b)'
)
RE_CLAUSE_SEP = re.compile(r'(?:[;|]|\t|\.\s+)')
RE_SENT_BREAK_STRICT = re.compile(r'[!?]|\.\s+[А-ЯЁA-Z]')
RE_SENT_DOT = re.compile(r'\.\s+[А-ЯЁA-Z]')
RE_IDX_PAIR_TIGHT = re.compile(
    r'(?i)^(?:[\s,;/–—-]|->|→|(?<![а-яёa-z])(?:и|или|либо|на)(?![а-яёa-z]))*$'
)
RE_POCHT_CUE = re.compile(r'(?i)(?<![а-яёa-z])почт\w*')
RE_WORD = re.compile(r'[^\W\d_]+')


def _overlaps_any(s: int, e: int, spans: list) -> bool:
    for sp in spans:
        if min(e, sp[1]) > max(s, sp[0]):
            return True
    return False


def _is_blocked_refined(text: str, s: int, e: int, ls: int, le: int, orig_list: list) -> bool:
    l_line = text[ls:s]
    r_line = text[e:le]
    if RE_LOG_LINE.match(l_line):
        return True
    if RE_COMPETING_RIGHT.match(r_line):
        return True
    if RE_NON_POSTAL.search(l_line[-80:]) or RE_NON_POSTAL.search(r_line[:40]):
        return True

    tail = l_line[-35:]
    tail_start = s - len(tail)
    m_zip = list(RE_ZIP_WORD.finditer(tail))
    if m_zip:
        tail_start += m_zip[-1].end()
        tail = tail[m_zip[-1].end():]
    elif ',' in tail:
        idx = tail.rfind(',')
        tail_start += idx + 1
        tail = tail[idx + 1:]

    m_clsep = list(RE_CLAUSE_SEP.finditer(tail))
    if m_clsep:
        tail_start += m_clsep[-1].end()
        tail = tail[m_clsep[-1].end():]

    m_comp = list(RE_COMPETING_LEFT.finditer(tail))
    if m_comp:
        comp_end = tail_start + m_comp[-1].end()
        after_comp = text[comp_end:s]
        has_addr = bool(RE_ADDR_CUE_EXT.search(after_comp))
        has_filled = any(
            sp[2] in SATISFIED_COMP_TYPES and sp[0] >= comp_end and sp[1] <= s
            for sp in orig_list
        )
        if not (has_addr or has_filled):
            return True

    l45 = l_line[-45:]
    l45_start = s - len(l45)
    m_doc = list(RE_DOC_SIX.finditer(l45))
    if m_doc:
        doc_end = l45_start + m_doc[-1].end()
        after_doc = text[doc_end:s]
        has_zip_or_addr = bool(RE_ZIP_WORD.search(after_doc) or RE_ADDR_CUE_EXT.search(after_doc))
        has_doc_filled = any(
            sp[2] in DOC_FILLED_TYPES and sp[0] >= doc_end and sp[1] <= s
            for sp in orig_list
        )
        if not (has_zip_or_addr or has_doc_filled):
            return True
    return False


def apply(text: str, spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """Инкрементально добавляет пропущенные 6-значные спаны ИНДЕКС без изменения других спанов."""
    if not text:
        return list(spans)

    orig_list = list(spans)
    use_tuple = (not orig_list) or isinstance(orig_list[0], tuple)

    candidates = [(m.start(1), m.end(1)) for m in NUM6.finditer(text)]
    if not candidates:
        return orig_list

    addr_spans = [(sp[0], sp[1]) for sp in orig_list if sp[2] in ADDR_TYPES]
    idx_spans = [(sp[0], sp[1]) for sp in orig_list if sp[2] == TARGET]
    added: list[tuple[int, int, str]] = []

    for s, e in candidates:
        if _overlaps_any(s, e, orig_list) or _overlaps_any(s, e, added):
            continue

        ls = text.rfind('\n', 0, s) + 1
        le = text.find('\n', e)
        if le == -1:
            le = len(text)
        l_line = text[ls:s]

        hit = False

        # 1) A_adj_refined: соседство с текущими адресными спанами при уточненном отсеве.
        if addr_spans:
            for ps, pe in addr_spans:
                ok = False
                if pe <= s and s - pe <= 24 and '\n' not in text[pe:s] and RE_DIRECT_SEP.fullmatch(text[pe:s]):
                    ok = True
                elif ps >= e and ps - e <= 24 and '\n' not in text[e:ps] and RE_DIRECT_SEP.fullmatch(text[e:ps]):
                    ok = True
                elif ps >= e and ps - e <= 24 and '\n' in text[e:ps] and RE_NL_SEP.fullmatch(text[e:ps]):
                    ok = True
                elif pe <= s and s - pe <= 24 and '\n' in text[pe:s] and RE_NL_SEP.fullmatch(text[pe:s]):
                    ok = True
                if ok and not _is_blocked_refined(text, s, e, ls, le, orig_list):
                    hit = True
                    break

        # 2) B1_period: явная подпись индекса на той же строке (до 1 точки перед заглавной, <=60 знаков, <=8 слов).
        if not hit:
            zms = list(RE_ZIP_WORD.finditer(l_line))
            if zms:
                gap = l_line[zms[-1].end():]
                if (
                    len(gap) <= 60
                    and not any(c.isdigit() for c in gap)
                    and '!' not in gap
                    and len(RE_WORD.findall(gap)) <= 8
                    and len(RE_SENT_DOT.findall(gap)) <= 1
                    and not _is_blocked_refined(text, s, e, ls, le, orig_list)
                ):
                    hit = True

        # 3) D_sandwich: число зажато между двумя адресными спанами на той же строке.
        if not hit and addr_spans:
            has_l = any(
                pe <= s and s - pe <= 24 and '\n' not in text[pe:s]
                and not any(c.isdigit() for c in text[pe:s])
                and not RE_SENT_BREAK_STRICT.search(text[pe:s])
                for ps, pe in addr_spans
            )
            has_r = any(
                ps >= e and ps - e <= 24 and '\n' not in text[e:ps]
                and not any(c.isdigit() for c in text[e:ps])
                and not RE_SENT_BREAK_STRICT.search(text[e:ps])
                for ps, pe in addr_spans
            )
            if has_l and has_r and not _is_blocked_refined(text, s, e, ls, le, orig_list):
                hit = True

        # 4) E_addr_pocht: сразу после адресного спана с явным маркером 'почт*'.
        if not hit and addr_spans:
            for ps, pe in addr_spans:
                if pe <= s and s - pe <= 30 and '\n' not in text[pe:s]:
                    bet = text[pe:s]
                    if (
                        not any(c.isdigit() for c in bet)
                        and not RE_SENT_BREAK_STRICT.search(bet)
                        and RE_POCHT_CUE.search(bet)
                        and len(RE_WORD.findall(bet)) <= 3
                        and not _is_blocked_refined(text, s, e, ls, le, orig_list)
                    ):
                        hit = True
                        break

        if hit:
            added.append((s, e, TARGET))

    # 5) C_before_idx: парный 6-значный индекс непосредственно перед ИНДЕКС на адресной строке
    # (проход справа налево гарантирует идемпотентность цепочки '101000, 102000, 103000, Россия').
    if addr_spans:
        all_idx = list(idx_spans) + [(a, b) for a, b, _ in added]
        if all_idx:
            for s, e in reversed(candidates):
                if _overlaps_any(s, e, orig_list) or _overlaps_any(s, e, added):
                    continue
                ls = text.rfind('\n', 0, s) + 1
                le = text.find('\n', e)
                if le == -1:
                    le = len(text)
                if not any(pa >= ls and pb <= le for pa, pb in addr_spans):
                    continue
                for ps, pe in all_idx:
                    if ps >= e and ps - e <= 12 and '\n' not in text[e:ps]:
                        bet = text[e:ps]
                        if (
                            not any(c.isdigit() for c in bet)
                            and RE_IDX_PAIR_TIGHT.fullmatch(bet)
                            and len(RE_WORD.findall(bet)) <= 1
                            and not _is_blocked_refined(text, s, e, ls, le, orig_list)
                        ):
                            added.append((s, e, TARGET))
                            all_idx.append((s, e))
                            break

    if not added:
        return orig_list

    out = list(orig_list)
    for s, e, t in added:
        out.append((s, e, t) if use_tuple else [s, e, t])
    out.sort(key=lambda x: (x[0], x[1]))
    return out

# --- Параметры правила для реестра группы g6 ---
RULE_ID: str = 'index_fn'
GROUP: str = "g6"
STAGE: str = 'B30'
STAGE_STEP: int = 1
ORDER_IDX: int = 55
ENV_FLAG: str = 'PII_B23_INDEX_FN'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = 'c513c7fa4fa2dba0e8095d1ffdfe61e51b3c73ccae17e44e034e5c9cc237eb9b'
AFFECTED_TYPES: tuple[str, ...] = ('ИНДЕКС',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b30:index_fn'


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

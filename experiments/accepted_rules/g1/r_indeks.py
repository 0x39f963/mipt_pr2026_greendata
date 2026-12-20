"""Правило для поля ИНДЕКС (почтовый индекс из шести цифр).

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети.
"""
from __future__ import annotations

import re
from typing import Sequence

from pii.contracts import Span

RULE_ID = "ИНДЕКС"
GROUP = "g1"
ORDER_IDX = 5
ENV_FLAG = "PII_B19_INDEKS"
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256 = "285dfd293cc8cc6780f9cf7a01918d323ae5fb0109823570a29261cc68450b79"
AFFECTED_TYPES: tuple[str, ...] = ("ИНДЕКС",)

TARGET = 'ИНДЕКС'
ADDR_TYPES = frozenset({'ГОРОД', 'УЛИЦА', 'ДОМ_КВАРТИРА', 'МЕСТОПОЛОЖЕНИЕ', 'СТРАНА'})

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
RE_ADDR_CUE = re.compile(
    r'(?i)(?<![а-яёa-z])(?:адрес\w*|прожив\w*|регистр\w*|пропис\w*|жительств\w*|доставк\w*|почт\w*|'
    r'ул\.|улиц\w*|пр-т|просп\w*|пер\.|переул\w*|бул\.|шоссе|наб\.|пл\.|дом\b|кв\.|корп\.|стр\.|'
    r'обл\.|област\w*|кра[йяю]|респ\.|район\w*|р-н|город\w*|пос\.|дер\.|сел[оае]|станиц\w*|росси\w*|рф)(?![а-яёa-z])'
)
RE_LOG_LINE = re.compile(
    r'^\s*(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}|\[?\w+\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|(?:INFO|WARN|ERROR|DEBUG|TRACE)\b)'
)
RE_SENT_BREAK_STRICT = re.compile(r'[!?]|\.\s+[А-ЯЁA-Z]')
RE_SENT_BREAK_ALLOW_Q = re.compile(r'!|\.\s+[А-ЯЁA-Z]')
RE_WORD = re.compile(r'[^\W\d_]+')


def _overlaps_any(s: int, e: int, spans) -> bool:
    for sp in spans:
        if min(e, sp[1]) > max(s, sp[0]):
            return True
    return False


def _is_blocked(text: str, s: int, e: int, ls: int, le: int) -> bool:
    l_line = text[ls:s]
    r_line = text[e:le]
    if RE_LOG_LINE.match(l_line):
        return True
    if RE_COMPETING_RIGHT.match(r_line):
        return True
    if RE_NON_POSTAL.search(l_line[-80:]) or RE_NON_POSTAL.search(r_line[:40]):
        return True

    tail = l_line[-35:]
    m_zip = list(RE_ZIP_WORD.finditer(tail))
    if m_zip:
        tail = tail[m_zip[-1].end():]
    elif ',' in tail:
        tail = tail.rsplit(',', 1)[-1]
    if RE_COMPETING_LEFT.search(tail):
        return True

    l45 = l_line[-45:]
    m_doc = list(RE_DOC_SIX.finditer(l45))
    if m_doc:
        after_doc = l45[m_doc[-1].end():]
        if not (RE_ZIP_WORD.search(after_doc) or RE_ADDR_CUE.search(after_doc)):
            return True
    return False


def apply(
    text: str,
    spans: list,
    *,
    use_adj: bool = True,
    use_nl_adj: bool = True,
    use_label_left: bool = True,
    use_label_right: bool = True,
    max_label_gap: int = 40,
    max_label_words: int = 4,
    allow_question: bool = True,
) -> list:
    if not text:
        return list(spans)

    orig_list = list(spans)
    use_tuple = (not orig_list) or isinstance(orig_list[0], tuple)
    addr_spans = [(sp[0], sp[1]) for sp in orig_list if sp[2] in ADDR_TYPES]
    added: list[tuple[int, int, str]] = []
    sent_re = RE_SENT_BREAK_ALLOW_Q if allow_question else RE_SENT_BREAK_STRICT

    for m in NUM6.finditer(text):
        s, e = m.start(1), m.end(1)
        if _overlaps_any(s, e, orig_list) or _overlaps_any(s, e, added):
            continue

        ls = text.rfind('\n', 0, s) + 1
        le = text.find('\n', e)
        if le == -1:
            le = len(text)
        l_line = text[ls:s]
        r_line = text[e:le]

        hit = False

        if use_label_left:
            zms = list(RE_ZIP_WORD.finditer(l_line))
            if zms:
                gap = l_line[zms[-1].end():]
                if (
                    len(gap) <= max_label_gap
                    and not sent_re.search(gap)
                    and not any(c.isdigit() for c in gap)
                    and len(RE_WORD.findall(gap)) <= max_label_words
                    and not _is_blocked(text, s, e, ls, le)
                ):
                    hit = True

        if not hit and use_label_right:
            zmr = RE_ZIP_WORD.search(r_line[:25])
            if zmr:
                gap = r_line[:zmr.start()]
                if (
                    len(gap) <= 12
                    and not any(c.isdigit() for c in gap)
                    and not RE_SENT_BREAK_STRICT.search(gap)
                    and not _is_blocked(text, s, e, ls, le)
                ):
                    hit = True

        if not hit and use_adj and addr_spans:
            for ps, pe in addr_spans:
                if pe <= s and s - pe <= 24:
                    between = text[pe:s]
                    if '\n' not in between and RE_DIRECT_SEP.fullmatch(between):
                        if not _is_blocked(text, s, e, ls, le):
                            hit = True
                            break
                elif ps >= e and ps - e <= 24:
                    between = text[e:ps]
                    if '\n' not in between and RE_DIRECT_SEP.fullmatch(between):
                        if not _is_blocked(text, s, e, ls, le):
                            hit = True
                            break

        if not hit and use_nl_adj and addr_spans:
            for ps, pe in addr_spans:
                if ps >= e and ps - e <= 24:
                    between = text[e:ps]
                    if '\n' in between and RE_NL_SEP.fullmatch(between):
                        if not _is_blocked(text, s, e, ls, le):
                            hit = True
                            break
                elif pe <= s and s - pe <= 24:
                    between = text[pe:s]
                    if '\n' in between and RE_NL_SEP.fullmatch(between):
                        if not _is_blocked(text, s, e, ls, le):
                            hit = True
                            break

        if hit:
            added.append((s, e, TARGET))

    if not added:
        return orig_list

    out = list(orig_list)
    for s, e, t in added:
        out.append((s, e, t) if use_tuple else [s, e, t])
    out.sort(key=lambda x: (x[0], x[1]))
    return out


def apply_spans(text: str, spans: Sequence[Span]) -> list[Span]:
    """Применяет правило ИНДЕКС к списку Span."""
    text_len = len(text)
    if text_len == 0:
        return []
    raw_in = [(s.start, s.end, s.type, s.confidence, s.source) for s in spans if 0 <= s.start < s.end <= text_len]
    raw_out = apply(text, raw_in)
    out: list[Span] = []
    for item in raw_out:
        a, b, typ = int(item[0]), int(item[1]), str(item[2])
        if not (0 <= a < b <= text_len):
            continue
        if len(item) >= 5:
            out.append(Span(a, b, typ, float(item[3]), str(item[4])))
        else:
            out.append(Span(a, b, typ, 0.9, "tc_indeks"))
    return out

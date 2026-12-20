"""Правило для поля ПАСПОРТ_КЕМ_ВЫДАН (орган, выдавший паспорт).

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети.
"""
from __future__ import annotations

import re
from typing import Sequence

from pii.contracts import Span

RULE_ID = "ПАСПОРТ_КЕМ_ВЫДАН"
GROUP = "g1"
ORDER_IDX = 7
ENV_FLAG = "PII_B19_PASPORT_KEM_VYDAN"
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256 = "85c8348f4727d5e3e9fe05a1aa5e50e4dff0120041b690f1d9736b2d65314499"
AFFECTED_TYPES: tuple[str, ...] = (
    "БАНК",
    "ГОРОД",
    "МЕСТОПОЛОЖЕНИЕ",
    "ОРГАНИЗАЦИЯ",
    "ПАСПОРТ_КЕМ_ВЫДАН",
    "СТРАНА",
    "УЛИЦА",
)

TARGET = 'ПАСПОРТ_КЕМ_ВЫДАН'

ABSORBABLE = frozenset({'ГОРОД', 'МЕСТОПОЛОЖЕНИЕ', 'СТРАНА', 'УЛИЦА', 'ОРГАНИЗАЦИЯ'})

PASSPORT_SPANS = frozenset({
    'ПАСПОРТ_СЕРИЯ',
    'ПАСПОРТ_НОМЕР',
    'ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ',
    'ПАСПОРТ_КЕМ_ВЫДАН',
})

_STOP_WORDS = (
    r'Код|Дата|Выдан[ао]?|Выдачи|Паспорт\w*|Сери[яию]|Номер\w*|Адрес\w*|Место|Прописан\w*|'
    r'Зарегистрирован\w*|Гражданств\w*|ИНН|СНИЛС|Телефон\w*|Тел|Подразделени\w*|Кем|Орган\w*|'
    r'Фамили\w*|Имя|Отчеств\w*|Почт\w*|Email|Пароль|Логин|Владелец|Клиент|Гражданин\w*|'
    r'Прожива\w*|Регистраци\w*|Документ\w*|Удостоверени\w*|Реквизит\w*|Данные|Сведени\w*'
)

_SETTL_DOT = r'(?i:(?:[гсдпкх]|гор|пос|дер|ст|пгт|рп|н\.п|р\.п)\.)'
_SETTL_WORD = r'(?i:(?:клх|пгт|рп|ст-ца|город[еу]?|сел[оеу]|пос[её]л(?:ок|ке|ку)|деревн[яеи]|станиц[аеы]|хутор[еу]?))'
_SETTL = rf'(?:{_SETTL_DOT}|{_SETTL_WORD}\b)'

_NAME_WORD = rf'(?!(?:{_STOP_WORDS})\b)[А-ЯЁ][А-ЯЁа-яё]+(?:-(?:на-|де-|в-|у-)?[А-ЯЁ][А-ЯЁа-яё]+)*'
_PAREN_QUAL = r'(?:[ \t]+\((?!(?:код|дата|выдан|серия|номер|\d))(?-i:[А-ЯЁа-яё]{2,16}\.?)\))'
_PROPER_NAME = (
    rf'{_NAME_WORD}'
    rf'(?:[ \t]+{_NAME_WORD}){{0,1}}'
    rf'(?:[ \t]+-[ \t]+{_NAME_WORD})?'
    rf'{_PAREN_QUAL}?'
)

_REGION_POST = (
    r'(?i:обл\.|област[ьи]|кра[йюя]|ао\b|автономн\w+[ \t]+округ[аеу]?|авт\.[ \t]+округ[аеу]?|'
    r'район[аеу]?|р-н[аеу]?|округ[аеу]?|муниципальн\w+[ \t]+район[аеу]?)'
)
_REGION_AFTER_PO = (
    rf'(?:(?i:респ\.|республик[еиа])[ \t]+{_PROPER_NAME}'
    rf'|(?i:район[уеа]?|р-н[уеа]?)[ \t]+(?:{_SETTL}[ \t]*){{0,2}}{_PROPER_NAME}'
    rf'|{_PROPER_NAME}[ \t]+{_REGION_POST}'
    rf'|(?:{_SETTL}[ \t]*){{1,2}}{_PROPER_NAME}'
    rf'|{_PROPER_NAME})'
)

_LOCALITY_TAIL = re.compile(
    rf'^[ \t]+(?i:в)[ \t]+(?:'
    rf'(?i:городе)[ \t]+(?:{_SETTL}[ \t]*){{1,2}}{_PROPER_NAME}'
    rf'|(?:{_SETTL}[ \t]*){{1,2}}{_PROPER_NAME}'
    rf'|(?i:районе|р-не)[ \t]+(?:{_SETTL}[ \t]*){{0,2}}{_PROPER_NAME}'
    rf'|{_NAME_WORD}[ \t]+(?i:районе|р-не|округе)'
    rf')',
)

_TRUNC_PREFIX_END = re.compile(
    r'(?:^|[ \t])(?P<abbr>респ|г|гор|с|д|п|пос|дер|к|ст|ст-ца|х|пгт|рп)\.?$',
    re.I,
)
_CONT_AFTER_PREFIX = re.compile(
    rf'^\.?[ \t]+{_PROPER_NAME}(?:[ \t]+(?i:в)[ \t]+(?:'
    rf'(?i:городе)[ \t]+(?:{_SETTL}[ \t]*){{1,2}}{_PROPER_NAME}'
    rf'|(?:{_SETTL}[ \t]*){{1,2}}{_PROPER_NAME}))?',
)

_DOT_ABBR_END = re.compile(r'(?:^|[ \t])(?:обл|респ|р-н)\Z', re.I)

_LEFT_SUBDIV_PREFIX = re.compile(
    r'(?<![А-ЯЁа-яёA-Za-z0-9_-])'
    r'(?:'
    r'(?:ТП|Территориальн(?:ым|ый|ое)?[ \t]+пункт(?:ом)?)[ \t]*№?[ \t]*\d{1,3}[ \t]+(?:отдел[аоме]?[ \t]+)?'
    r'|(?:Отдел(?:ом|ением|ение|а)?|Управлени(?:ем|е|я))[ \t]+№[ \t]*\d{1,3}[ \t]+'
    r'|(?:Отдел(?:ом|ением|ение)?|Управлени(?:ем|е)?)[ \t]+по[ \t]+вопросам[ \t]+миграции[ \t]+'
    r')$',
    re.I,
)

_MONTHS = (
    r'январ[яь]|феврал[яь]|март[а]?|апрел[яь]|ма[яй]|июн[яь]|'
    r'июл[яь]|август[а]?|сентябр[яь]|октябр[яь]|ноябр[яь]|декабр[яь]'
)
_TRIM_RULES = (
    re.compile(r'(?<=\.)\..*$'),
    re.compile(rf'[ \t,]+(?:от[ \t]+)?\d{{1,2}}[ \t]+(?:{_MONTHS})[ \t]+\d{{4}}(?:[ \t]*(?:г\.?|года?))?[ \t.,;]*$', re.I),
    re.compile(r'[ \t,]*(?:\([ \t]*)?(?:от[ \t]+)?(?:\d{4}[ \t]*[./-][ \t]*\d{1,2}[ \t]*[./-][ \t]*\d{1,2}|\d{1,2}[ \t]*[./-][ \t]*\d{1,2}[ \t]*[./-][ \t]*(?:19|20)?\d{2})[ \t]*\)?(?:[ \t]*(?:г\.?|года?))?[ \t.,;]*$', re.I),
    re.compile(r'[ \t]+\([ \t]*(?:код|к/п|дата|выдан|серия|номер)\b.*$', re.I),
    re.compile(r'[ \t.,;]+(?:код[ \t]+подразделени\w*|к/п|дата[ \t]+выдачи|инн[ \t]+\d+|снилс[ \t]+\d+|адрес\b.*|прописан\b.*|зарегистрирован\b.*)$', re.I),
    re.compile(r'[ \t]+[—–][ \t]+[а-яё].*$'),
    re.compile(r'(?<!\bресп)(?<!\bобл)(?<!\bг)(?<!\bс)(?<!\bд)(?<!\bп)(?<!\bк)(?<!\bст)\.[ \t]+[А-ЯЁ][а-яё]+\?$'),
    re.compile(r'[ \t]+(?:в|от|и[ \t]+[а-яё]+)$', re.I),
)

_PREFIX_OPT = (
    r'(?:'
    r'(?i:ТП|Территориальн(?:ым|ый|ое)?[ \t]+пункт(?:ом)?)[ \t]*№?[ \t]*\d{1,3}[ \t]+(?:(?i:отдел(?:а|ом|ением|ение)?)[ \t]+)?'
    r'|(?i:Отдел(?:ом|ением|ение)?|Управлени(?:ем|е)?)[ \t]+(?:№[ \t]*\d{1,3}[ \t]+)?(?:(?i:отдела|управления)[ \t]+)?'
    r'|(?i:Главн(?:ым|ое|ого)[ \t]+управлени(?:ем|е|я)|ГУ|МО|МРО|Межмуниципальн(?:ым|ый)[ \t]+отдел(?:ом)?)[ \t]+'
    r')?'
)
_CORE_WITH_PO = (
    rf'(?:'
    rf'(?:{_PREFIX_OPT}(?i:(?:ГУ[ \t]+)?(?:[ОУ]?МВД|О?У?ФМС|УВМ|ОВМ|ПВС|[РУГ]?ОВД|Г?УВД))'
    rf'|(?i:(?:Отдел(?:ом|ением|ение)?|Управлени(?:ем|е)?)[ \t]+по[ \t]+вопросам[ \t]+миграции(?:[ \t]+(?:(?:ГУ[ \t]+)?(?:[ОУ]?МВД|УВМ)))?))'
    rf'(?:[ \t]+(?i:России|РФ))?[ \t]+(?i:по)[ \t]+{_REGION_AFTER_PO}'
    rf'(?:[ \t]+(?i:в)[ \t]+(?:'
    rf'(?i:городе)[ \t]+(?:{_SETTL}[ \t]*){{1,2}}{_PROPER_NAME}'
    rf'|(?:{_SETTL}[ \t]*){{1,2}}{_PROPER_NAME}'
    rf'|(?i:районе|р-не)[ \t]+(?:{_SETTL}[ \t]*){{0,2}}{_PROPER_NAME}))?'
    rf')'
)
_CORE_OVD_LOCAL = (
    rf'(?:'
    rf'(?i:(?:Отдел(?:ом|ением|ение)?[ \t]+)?(?:[РУГ]?ОВД|Г?УВД|[ОУ]?МВД|О?У?ФМС))'
    rf'[ \t]+(?:{_SETTL}[ \t]*){{1,2}}{_PROPER_NAME}'
    rf')'
)
_AGENCY_FULL = re.compile(
    rf'(?<![А-ЯЁа-яёA-Za-z0-9_-])(?:{_CORE_WITH_PO}|{_CORE_OVD_LOCAL})(?![А-ЯЁа-яё0-9_-])'
)

_DOC_PASSPORT_KW = re.compile(
    r'\b(?:паспорт\w*|пасп\.|кем[ \t]+выдан|выдан[ао]?\b|выдавш\w*|орган\w*[ \t]+выдач\w*|'
    r'код[ \t]+подразделени\w*|подразделени[еяю][ \t]*[:№-]?[ \t]*\d{3}|к/п|'
    r'серия[ \t]+и[ \t]+номер|дата[ \t]+выдачи|удостоверяющ\w*[ \t]+личность|'
    r'issued[ \t_]+by|issuing[ \t_]+authority|passport)\b',
    re.I,
)
_NEAR_PASSPORT_CUE = re.compile(
    r'(?:\b(?:орган[ \t]*[—–:?]|выдачи\b|код[ \t]*[—–:-]?[ \t]*\d{3})|'
    r'(?<!\d)\d{3}-\d{3}(?!\d)|'
    r'(?<!\d)\d{2}[ -]?\d{2}[ №-]{1,3}\d{6}(?!\d)|'
    r'\bномер[ \t]+\d{10}\b)',
    re.I,
)
_INSTRUMENTAL_AGENCY = re.compile(
    r'^(?:отделом|отделением|управлением|тп[ \t]*№?[ \t]*\d{1,3}[ \t]+отдела)\b',
    re.I,
)
_NEWS_OR_VACANCY_BLOCK = re.compile(
    r'\b(?:ваканси\w*|обязанност\w*|требовани\w*|опыт[ \t]+работы|резюме|трудоустройств\w*|'
    r'задержан\w*|возбуди\w*|возбужден\w*|уголовн\w*|пресс-служб\w*|сообщил\w*|расследова\w*|'
    r'подозреваем\w*|преступлени\w*|полицейск\w*|следователь\w*|начальник\w*|сотрудник\w*|приказом)\b',
    re.I,
)
_NON_ISSUER_LEFT = re.compile(
    r'(?:\b(?:при|от|сотрудник\w*|начальник\w*|по[ \t]+данным|пресс-служб\w*|управлени\w*[ \t]+по[ \t]+борьбе|суд\w*)[ \t]+)$',
    re.I,
)
_GENERIC_STUB = re.compile(
    r'^(?:(?:отдел(?:ом|ением|ение)?|управлени(?:ем|е)?|гу)[ \t]+)?'
    r'(?:[оу]?мвд|о?у?фмс|[руг]?овд|г?увд)(?:[ \t]+(?:россии|рф))?'
    r'(?:[ \t]+(?:по[ \t]+)?(?:район[ауе]?|городу?|области|краю|республике|респ\.?))?$',
    re.I,
)


def _trim_right(text: str, start: int, end: int) -> int:
    sub = text[start:end]
    for _ in range(3):
        prev = sub
        for rx in _TRIM_RULES:
            m = rx.search(sub)
            if m and m.start() >= 4:
                sub = sub[:m.start()]
        sub = sub.rstrip(' \t,;:')
        if sub.endswith('.') and not sub.endswith('.)'):
            if not re.search(r'(?:^|[ \t])(?:обл|респ|р-н|г|гор|с|д|п|пос|дер|к|ст|х|пгт|рп)\.$', sub, re.I):
                sub = sub[:-1].rstrip(' \t,;:')
        if sub.endswith('»') and '«' not in sub:
            sub = sub[:-1].rstrip(' \t,;:')
        if sub == prev:
            break
    new_end = start + len(sub)
    return new_end if new_end > start else end


def _extend_existing(text: str, start: int, end: int) -> tuple[int, int]:
    na, nb = start, end

    line_start = text.rfind('\n', 0, na) + 1
    left_win = text[max(line_start, na - 48):na]
    lm = _LEFT_SUBDIV_PREFIX.search(left_win)
    if lm:
        na = na - (len(left_win) - lm.start())

    nb = _trim_right(text, na, nb)

    cur = text[na:nb]
    if _TRUNC_PREFIX_END.search(cur):
        cm = _CONT_AFTER_PREFIX.match(text[nb:min(len(text), nb + 120)])
        if cm:
            nb = nb + cm.end()
            cur = text[na:nb]

    if nb < len(text) and text[nb] == '.' and _DOT_ABBR_END.search(cur):
        nb += 1
        cur = text[na:nb]

    tm = _LOCALITY_TAIL.match(text[nb:min(len(text), nb + 100)])
    if tm:
        nb = nb + tm.end()

    nb = _trim_right(text, na, nb)
    return na, nb


def _can_absorb_span(text: str, sp: tuple[int, int, str], outer_a: int, outer_b: int, *, allow_bank: bool = False) -> bool:
    s, e, t = sp
    if not (outer_a <= s and e <= outer_b):
        return False
    if t in ABSORBABLE:
        return True
    if allow_bank and t == 'БАНК':
        piece = text[s:e].lower()
        return 'банк' not in piece and 'bank' not in piece
    return False


def _has_passport_context(text: str, a: int, b: int, spans: list[tuple[int, int, str]]) -> bool:
    left_near = text[max(0, a - 45):a]
    if _NON_ISSUER_LEFT.search(left_near):
        return False

    if any(t in PASSPORT_SPANS for _, _, t in spans):
        return True

    near_win = text[max(0, a - 160):min(len(text), b + 160)]
    if _DOC_PASSPORT_KW.search(near_win):
        return True

    has_news_or_hr = bool(_NEWS_OR_VACANCY_BLOCK.search(text))
    if _DOC_PASSPORT_KW.search(text) and not has_news_or_hr:
        return True

    if not has_news_or_hr and _NEAR_PASSPORT_CUE.search(near_win):
        return True

    if not has_news_or_hr and _INSTRUMENTAL_AGENCY.match(text[a:b]):
        return True

    return False


def apply(text: str, spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    n_text = len(text)
    if n_text == 0:
        return list(spans)

    work: list[tuple[int, int, str]] = [
        (int(s[0]), int(s[1]), str(s[2])) for s in spans if 0 <= int(s[0]) < int(s[1]) <= n_text
    ]

    removed_indices: set[int] = set()
    updated_targets: dict[int, tuple[int, int, str]] = {}

    for i, (a, b, t) in enumerate(work):
        if t != TARGET or i in removed_indices:
            continue
        na, nb = _extend_existing(text, a, b)
        if not (0 <= na < nb <= n_text):
            continue
        if _GENERIC_STUB.fullmatch(text[na:nb].strip()):
            removed_indices.add(i)
            continue
        if (na, nb) == (a, b):
            continue
        overlapping = [
            j for j, sp in enumerate(work)
            if j != i and j not in removed_indices and min(nb, sp[1]) > max(na, sp[0])
        ]
        if all(_can_absorb_span(text, work[j], na, nb, allow_bank=False) for j in overlapping):
            for j in overlapping:
                removed_indices.add(j)
            updated_targets[i] = (na, nb, TARGET)

    result: list[tuple[int, int, str]] = []
    for i, sp in enumerate(work):
        if i in removed_indices:
            continue
        result.append(updated_targets.get(i, sp))

    for m in _AGENCY_FULL.finditer(text):
        ca, cb = m.start(), m.end()
        cb = _trim_right(text, ca, cb)
        if not (0 <= ca < cb <= n_text):
            continue
        if _GENERIC_STUB.fullmatch(text[ca:cb].strip()):
            continue

        ov_idx = [j for j, sp in enumerate(result) if min(cb, sp[1]) > max(ca, sp[0])]
        if any(result[j][2] == TARGET for j in ov_idx):
            continue
        if not all(_can_absorb_span(text, result[j], ca, cb, allow_bank=True) for j in ov_idx):
            continue
        if not _has_passport_context(text, ca, cb, result):
            continue

        if ov_idx:
            ov_set = set(ov_idx)
            result = [sp for j, sp in enumerate(result) if j not in ov_set]
        result.append((ca, cb, TARGET))

    result.sort(key=lambda sp: (sp[0], sp[1], sp[2]))
    return result


def apply_spans(text: str, spans: Sequence[Span]) -> list[Span]:
    """Применяет правило ПАСПОРТ_КЕМ_ВЫДАН к списку Span."""
    text_len = len(text)
    if text_len == 0:
        return []
    valid = [s for s in spans if 0 <= s.start < s.end <= text_len]
    orig_by_key: dict[tuple[int, int, str], list[Span]] = {}
    for s in valid:
        orig_by_key.setdefault((s.start, s.end, s.type), []).append(s)
    raw_in = [(s.start, s.end, s.type) for s in valid]
    raw_out = apply(text, raw_in)
    out: list[Span] = []
    for a, b, typ in raw_out:
        if not (0 <= a < b <= text_len):
            continue
        bucket = orig_by_key.get((a, b, typ))
        if bucket:
            out.append(bucket.pop(0))
        else:
            out.append(Span(a, b, typ, 0.9, "tc_pasport_kem_vydan"))
    return out

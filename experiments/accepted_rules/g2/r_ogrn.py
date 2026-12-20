"""Правило постобработки для поля ОГРН.

Автономная копия исходного правила без внешних зависимостей и сетевых вызовов, чтобы его можно
было подключить в образе без сети.
Сохраняет confidence и source на нетронутых Span и гарантирует 0 <= start < end <= len(text).
"""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Sequence

from pii.contracts import Span

RULE_ID: str = 'b12_ogrn'
GROUP: str = 'g2'
STAGE: str = 'B12'
ORDER_IDX: int = 6
ENV_FLAG: str = 'PII_B19_OGRN'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '7805aeb0be1858833a432dfea0050882dc30c429fe8fce484c39661d88e6a4e3'
AFFECTED_TYPES: tuple[str, ...] = ('ОГРН', 'КАРТА_PAN')
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = f'tc:{RULE_ID}'

# --- Код исходного правила ---

import re

# Односимвольная нормализация пробелов и дефисов — сохраняет точные смещения символов.
_NORMALIZE = str.maketrans({
    **dict.fromkeys('\u00a0\u202f\u205f' + ''.join(map(chr, range(0x2002, 0x200b))), ' '),
    **dict.fromkeys('\u2011\u2013\u2212', '-'),
})

# Допустимые коды субъектов РФ в позициях 4–5 ОГРН (01..95, 97, 99; 00 не существует).
_VALID_REGIONS = frozenset(set(range(1, 96)) | {97, 99})
_MAX_OGRN_YEAR = 29

# Значение ОГРН: слитные 13 цифр или официальная печатная группировка 1-2-2-7-1 (пробел или дефис).
_OGRN_VALUE_BODY = r'[15](?:\d{12}| \d{2} \d{2} \d{7} \d|-\d{2}-\d{2}-\d{7}-\d)'
_OGRN_CAND_RE = re.compile(rf'(?<!\w)({_OGRN_VALUE_BODY})(?!\w)')
_OGRN_INNER_RE = re.compile(rf'(?<!\w)({_OGRN_VALUE_BODY})(?!\w)')

# Прямая подпись ОГРН непосредственно перед значением (для защиты синтетических ОГРН с битой КС).
_DIRECT_OGRN_LABEL_RE = re.compile(
    r'(?<!\w)(?:огрн|ogrn)'
    r'(?:\s+(?:организации|компании|банка|контрагента|юл|юр\.?\s*лица|юридического\s+лица|'
    r'фирмы|общества|предприятия|учреждения|поставщика|подрядчика|исполнителя|заказчика|'
    r'продавца|покупателя|получателя|плательщика|клиента|партн[её]ра|арендодателя|арендатора|'
    r'застройщика|эмитента))?'
    r"""[\s"'«»:|№#=.,–—\-\t]{1,14}\Z""",
    re.I,
)

# Поиск явной табличной / расширенной подписи ОГРН + значение (включая разделитель '|').
_EXPLICIT_OGRN_RE = re.compile(
    r'(?<!\w)(?:огрн|ogrn)'
    r'(?:\s+(?:организации|компании|банка|контрагента|юл|юр\.?\s*лица|юридического\s+лица|'
    r'фирмы|общества|предприятия|учреждения|поставщика|подрядчика|исполнителя|заказчика|'
    r'продавца|покупателя|получателя|плательщика|клиента|партн[её]ра|арендодателя|арендатора|'
    r'застройщика|эмитента))?'
    rf"""[\s"'«»:|№#=.,–—\-\t]{{1,14}}({_OGRN_VALUE_BODY})(?!\w)""",
    re.I,
)

# Составные реквизиты через «/»: ИНН / КПП / ОГРН | 7701234567 / 770101001 / 1027700123450
_SLASH_TRIPLE_RE = re.compile(
    r'(?<!\w)(?:инн|inn)\s*/\s*(?:кпп|kpp)\s*/\s*(?:огрн|ogrn)'
    rf"""[\s"'«»:|№#=.,–—\-\t]{{1,12}}\d{{10,12}}\s*/\s*\d{{9}}\s*/\s*({_OGRN_VALUE_BODY})(?!\w)""",
    re.I,
)
_SLASH_PAIR_RE = re.compile(
    r'(?<!\w)(?:инн|кпп|бик|inn|kpp|bik)\s*/\s*(?:огрн|ogrn)'
    rf"""[\s"'«»:|№#=.,–—\-\t]{{1,12}}\d{{9,12}}\s*/\s*({_OGRN_VALUE_BODY})(?!\w)""",
    re.I,
)

# Пост-подпись сразу после значения: «1027700123450 (ОГРН)» или «1027700123450 — ОГРН».
_POST_OGRN_RE = re.compile(r'^[ \t]*[\(\[—\-–,:]?[ \t]*(?:огрн|ogrn)(?!\w)', re.I)

# Положительное упоминание ОГРН / ЕГРЮЛ (перебивает более раннюю стоп-метку в окне 48 символов).
_POS_OGRN_CTX_RE = re.compile(
    r'(?<!\w)(?:огрн|ogrn|егрюл|egrul|(?:основн\w*\s+)?государственн\w*\s+регистрационн\w*\s+номер|'
    r'регистрационн\w*\s+номер)(?!\w)',
    re.I,
)

# Стоп-метки не-ОГРН в окне 48 символов (штрихкоды, артикулы, SKU, трек-номера, IMEI, timestamps).
_NEG_WIN48_RE = re.compile(
    r'(?<!\w)(?:'
    r'штрих-?код\w*|barcode|ean(?:-?13)?|gtin|isbn|upc|артикул\w*|sku|'
    r'трек(?:инг)?(?:-?номер)?|tracking(?:[ _-]?(?:number|no|id|code))?|'
    r'imei|iccid|imsi|серийн\w*\s+(?:номер|код)|инвентарн\w*\s+номер|'
    r'timestamp|epoch|millis|time_?ms|created_?at|updated_?at'
    r')(?!\w)',
    re.I,
)

# Стоп-метка другого типа непосредственно перед значением (у правого края контекста).
_DIRECT_OTHER_LABEL_RE = re.compile(
    r'(?<!\w)(?:'
    r'штрих-?код\w*|barcode|ean(?:-?13)?|gtin|isbn|upc|артикул\w*(?:\s+(?:детали|товара))?|sku|'
    r'трек(?:инг)?(?:-?номер)?|tracking(?:[ _-]?(?:number|no|id|code))?|'
    r'(?:номер\s+)?(?:заказа|отправления|посылки|накладной|договора|контракта|полиса|заявки|товара|паллеты|детали)|'
    r'imei|iccid|imsi|серийный\s+(?:номер|код)|инвентарный\s+номер|код\s+(?:товара|паллеты)|'
    r'огрнип|ogrnip|timestamp|epoch|millis|uuid|'
    r'тел(?:ефон|\.)?|phone|моб(?:ильный|\.)?|факс|fax|'
    r'(?:номер\s+)?карт[аыуе]|pan|card(?:[ _-]?(?:number|no))?|'
    r'р/с|к/с|сч[её]т|снилс|инн|кпп|бик|inn|kpp|bik|паспорт|стс|птс|осаго'
    r""")[\s"'«»:№#=.,*()–—\-]{0,12}\Z""",
    re.I,
)

# Прямая подпись банковской карты непосредственно перед 13-значным кандидатом (для защиты от перетипизации).
_DIRECT_BANK_CARD_RE = re.compile(
    r'(?<!\w)(?:(?:номер\s+)?(?:банковской\s+)?карт[аыуе]|картой|pan|'
    r'card(?:[ _-]?(?:number|no))?|visa|mastercard|maestro|мир)'
    r"""[\s"'«»:№#=.,–—\-]{0,10}\Z""",
    re.I,
)

# Признаки русскоязычного делового документа для добора валидных ОГРН без прямой подписи.
_CYR_RE = re.compile(r'[а-яА-ЯёЁ]')
_BIZ_TEXT_RE = re.compile(
    r'(?<!\w)(?:'
    r'ооо|оао|зао|пао|ао|нко|фгуп|гуп|муп|'
    r'инн|кпп|бик|егрюл|огрн|окпо|оквэд|октмо|окато|р/с|к/с|'
    r'реквизит\w*|расч[её]тн\w*\s+сч[её]т|корр\w*\s+сч[её]т|'
    r'организац\w*|компани\w*|обществ\w*|предприяти\w*|фирм\w*|учреждени\w*|'
    r'контрагент\w*|поставщик\w*|подрядчик\w*|исполнител\w*|заказчик\w*|'
    r'юридическ\w*|договор\w*|сч[её]т-фактур\w*|акт\w*|плат[её]ж\w*|регистрационн\w*\s+номер'
    r')(?!\w)',
    re.I,
)
_BIZ_SPAN_TYPES = frozenset({
    'ИНН_ЮЛ', 'ИНН_ФЛ', 'БИК', 'РАСЧЕТНЫЙ_СЧЕТ', 'КОРР_СЧЕТ', 'ОРГАНИЗАЦИЯ', 'БАНК', 'ОГРН',
})


def _extract_digits(val: str) -> list[int]:
    return [int(c) for c in val if c.isdecimal()]


def is_valid_ogrn_checksum(digits: list[int]) -> bool:
    """Контрольная сумма 13-значного ОГРН по ФЗ-129: (первые 12 цифр mod 11) % 10 == 13-я цифра."""
    if len(digits) != 13:
        return False
    rem = 0
    for d in digits[:-1]:
        rem = (10 * rem + d) % 11
    return rem % 10 == digits[-1]


def _ogrn_struct(val: str) -> tuple[bool, bool, bool, int, int]:
    """Возвращает (d15_len13, checksum_ok, year_and_region_ok, year, region)."""
    digits = _extract_digits(val)
    if len(digits) != 13 or not any(digits):
        return (False, False, False, -1, -1)
    d0_ok = digits[0] in (1, 5)
    yr = digits[1] * 10 + digits[2]
    reg = digits[3] * 10 + digits[4]
    yr_ok = 0 <= yr <= _MAX_OGRN_YEAR
    reg_ok = reg in _VALID_REGIONS
    cs_ok = is_valid_ogrn_checksum(digits)
    return (d0_ok, cs_ok, yr_ok and reg_ok, yr, reg)


def _has_active_neg_win48(left48: str) -> bool:
    """True, если в последних 48 символах слева есть стоп-метка не-ОГРН, не перекрытая меткой ОГРН."""
    matches = list(_NEG_WIN48_RE.finditer(left48))
    if not matches:
        return False
    tail = left48[matches[-1].end():]
    return not bool(_POS_OGRN_CTX_RE.search(tail))


def _trim_ogrn_span(norm: str, s: int, e: int) -> tuple[int, int]:
    """Если спан ОГРН захватил лишний префикс/суффикс вокруг валидного 13-значного ОГРН, подрезает его."""
    sub = norm[s:e]
    d0_ok, _, _, _, _ = _ogrn_struct(sub)
    if d0_ok and sub[0].isdecimal() and sub[-1].isdecimal():
        return (s, e)
    inner = list(_OGRN_INNER_RE.finditer(sub))
    if len(inner) == 1:
        m = inner[0]
        id0, ics, iyr, _, _ = _ogrn_struct(m.group(1))
        if id0 and (ics or iyr):
            return (s + m.start(1), s + m.end(1))
    return (s, e)


def _overlaps(a: int, b: int, spans: list[tuple[int, int, str]]) -> list[int]:
    return [i for i, (s, e, _) in enumerate(spans) if a < e and s < b]


def apply(text: str, spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """Применяет постобработку ОГРН к списку спанов (start, end, type)."""
    if not text:
        return list(spans)

    n = len(text)
    norm = text.translate(_NORMALIZE)

    # --- Шаг 1: фильтрация и подрезка границ существующих спанов ОГРН ---
    kept: list[tuple[int, int, str]] = []
    for s, e, t in spans:
        if t != 'ОГРН':
            kept.append((s, e, t))
            continue
        if not (0 <= s < e <= n):
            continue
        ns, ne = _trim_ogrn_span(norm, s, e)
        d0_ok, cs_ok, _, yr, _ = _ogrn_struct(norm[ns:ne])
        # 1a. Строго 13 цифр, начинающихся с 1 или 5 (ФЗ-129).
        if not d0_ok:
            continue
        left96 = norm[max(0, ns - 96):ns]
        direct_label = bool(_DIRECT_OGRN_LABEL_RE.search(left96))
        # 1b. Отсечение невозможного года регистрации / Unix-меток времени в мс без прямой подписи.
        if yr > _MAX_OGRN_YEAR and not direct_label:
            continue
        # 1c. Отсечение невалидной КС под стоп-меткой штрихкода / артикула / SKU без прямой подписи.
        if not cs_ok and not direct_label and _has_active_neg_win48(left96[-48:]):
            continue
        kept.append((ns, ne, t))

    # --- Шаг 2: добор пропусков по явным подписям (табличный '|', составные ИНН/КПП/ОГРН, пост-подпись) ---
    added: list[tuple[int, int, str]] = []

    def _try_add(ms: int, me: int, *, allow_pan_retype: bool = False) -> None:
        if not (0 <= ms < me <= n):
            return
        ov_added = _overlaps(ms, me, added)
        if ov_added:
            return
        ov_kept = _overlaps(ms, me, kept)
        if not ov_kept:
            added.append((ms, me, 'ОГРН'))
            return
        if allow_pan_retype and len(ov_kept) == 1:
            idx = ov_kept[0]
            ks, ke, kt = kept[idx]
            if kt == 'КАРТА_PAN' and ks == ms and ke == me:
                if not _DIRECT_BANK_CARD_RE.search(norm[max(0, ms - 48):ms]):
                    kept[idx] = (ms, me, 'ОГРН')

    # 2a. Явная подпись ОГРН (включая разделитель '|' и табуляцию) и составные ИНН/КПП/ОГРН.
    for rx in (_EXPLICIT_OGRN_RE, _SLASH_TRIPLE_RE, _SLASH_PAIR_RE):
        for m in rx.finditer(norm):
            ms, me = m.start(1), m.end(1)
            d0_ok, cs_ok, yr_reg_ok, yr, _ = _ogrn_struct(m.group(1))
            if not d0_ok:
                continue
            if not (cs_ok or yr_reg_ok):
                continue
            # Не срабатывать, если перед самой подписью стоит ОГРНИП
            if re.search(r'(?<!\w)(?:огрнип|ogrnip)\b', norm[max(0, m.start() - 12):m.start()], re.I):
                continue
            _try_add(ms, me, allow_pan_retype=cs_ok and yr_reg_ok)

    # --- Шаг 3: добор валидных российских ОГРН (КС + год + субъект РФ + русскоязычный деловой контекст) ---
    has_cyr = bool(_CYR_RE.search(norm))
    if has_cyr:
        has_biz_doc = any(t in _BIZ_SPAN_TYPES for _, _, t in kept) or bool(_BIZ_TEXT_RE.search(norm))
    else:
        has_biz_doc = False

    for m in _OGRN_CAND_RE.finditer(norm):
        ms, me = m.start(1), m.end(1)
        d0_ok, cs_ok, yr_reg_ok, _, _ = _ogrn_struct(m.group(1))
        if not (d0_ok and cs_ok and yr_reg_ok):
            continue
        left64 = norm[max(0, ms - 64):ms]
        right40 = norm[me:min(n, me + 40)]

        # 3a. Пост-подпись «<номер> (ОГРН)» — работает даже без общего делового контекста.
        if _POST_OGRN_RE.match(right40) and not _DIRECT_OTHER_LABEL_RE.search(left64):
            _try_add(ms, me, allow_pan_retype=True)
            continue

        # 3b. Без прямой подписи: требуем кириллицу и деловой контекст, исключаем стоп-метки.
        if not (has_cyr and has_biz_doc):
            continue
        if _DIRECT_OTHER_LABEL_RE.search(left64):
            continue
        if _has_active_neg_win48(left64[-48:]):
            continue
        _try_add(ms, me, allow_pan_retype=True)

    result = kept + added
    # Дедупликация и стабильная сортировка по (start, end, type)
    seen: set[tuple[int, int, str]] = set()
    uniq: list[tuple[int, int, str]] = []
    for sp in result:
        if sp not in seen:
            seen.add(sp)
            uniq.append(sp)
    uniq.sort(key=lambda x: (x[0], x[1], x[2]))
    return uniq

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

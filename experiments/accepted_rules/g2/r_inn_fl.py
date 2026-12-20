"""Правило постобработки для поля ИНН_ФЛ.

Автономная копия исходного правила без внешних зависимостей и сетевых вызовов, чтобы его можно
было подключить в образе без сети.
Сохраняет confidence и source на нетронутых Span и гарантирует 0 <= start < end <= len(text).
"""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Sequence

from pii.contracts import Span

RULE_ID: str = 'b12_inn_fl'
GROUP: str = 'g2'
STAGE: str = 'B12'
ORDER_IDX: int = 5
ENV_FLAG: str = 'PII_B19_INN_FL'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '2b91afa095fc39b1ade9492b1ca805f9a155a18032698f77454e3db6938c8b26'
AFFECTED_TYPES: tuple[str, ...] = ('ИНН_ФЛ',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = f'tc:{RULE_ID}'

# --- Код исходного правила ---

import re

TARGET = 'ИНН_ФЛ'

# 1-к-1 нормализация пробельных и дефисных символов Unicode (сохраняет смещения).
_NORMALIZE = str.maketrans({
    **dict.fromkeys('\u00a0\u202f\u205f' + ''.join(chr(c) for c in range(0x2002, 0x200b)), ' '),
    **dict.fromkeys('\u2010\u2011\u2012\u2013\u2212', '-'),
})

# Коды субъектов РФ по справочнику ФНС России (01–92 и 99 — иностранные/межрегиональные).
_VALID_REGIONS = frozenset(range(1, 93)) | frozenset({99})

# Веса контрольных разрядов 12-значного ИНН (Приказ ФНС № ММВ-7-6/435@).
_W11 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
_W12 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)

# Стандартные формы записи 12-значного ИНН ФЛ (слитно и с группировкой пробелом/дефисом).
_CAND_RE = re.compile(
    r'(?<![\w.,/+])(?<!\d[-:])(?:'
    r'\d{12}'
    r'|\d{4}(?P<s1>[ -])\d{4}(?P=s1)\d{4}'
    r'|\d{4}(?P<s2>[ -])\d{6}(?P=s2)\d{2}'
    r'|\d{2}(?P<s3>[ -])\d{2}(?P=s3)\d{6}(?P=s3)\d{2}'
    r'|\d{2}(?P<s4>[ -])\d{2}(?P=s4)\d{2}(?P=s4)\d{2}(?P=s4)\d{2}(?P=s4)\d{2}'
    r'|\d{4}[ -]\d{8}'
    r')(?!\w|[.,+]\d|/\w|-\d)'
)

_ADJ_LEFT_DIG = re.compile(r'(?:\+[ \t-]*|\d[ \t-]{1,2})\Z')
_ADJ_RIGHT_DIG = re.compile(r'[ \t-]{1,2}\d')

# Явные подписи поля ИНН.
_INN_CAPTION_RE = re.compile(
    r'(?<!\w)(?:инн|inn|'
    r'идентификационн\w*\s+номер\w*\s+налогоплательщик\w*|'
    r'налогов\w*\s+(?:номер\w*|идентификатор\w*)|'
    r'tax\s*(?:id|number)|taxpayer\s*id)(?!\w)',
    re.I,
)

# Подписи чужих числовых полей непосредственно перед значением.
_NEG_LEFT_RE = re.compile(
    r'(?<!\w)(?:'
    r'телефон\w*|тел\.?|моб\.?|phone|mobile|fax|факс|whatsapp|ватсап|telegram|'
    r'заказ\w*|order|артикул\w*|sku|трек\w*|track\w*|посылк\w*|штрих\w*|barcode|ean|upc|'
    r'накладн\w*|заявк\w*|договор\w*|контракт\w*|'
    r'сч[её]т\w*|account|card|карт\w*|pan|бик|кпп|огрн(?:ип)?|iban|swift|'
    r'снилс|snils|паспорт\w*|полис\w*|осаго|каско|стс|птс|vin|imei|iccid|'
    r'id|uid|uuid|guid|session|token|key|hash|sha|md5|ts|timestamp|epoch|'
    r'version|ver|build|commit|port|pid|tid'
    r')(?:\s*\([^()]{1,25}\))?[ \t:№#=«»"\'–—-]{0,12}\Z',
    re.I,
)

_CYR_RE = re.compile(r'[А-Яа-яЁё]')
_TIMESTAMP12_RE = re.compile(
    r'^(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?:[01]\d|2[0-3])[0-5]\d$'
)


def is_valid_inn12(digits: list[int]) -> bool:
    """Проверяет 12-значный ИНН физического лица по двойной контрольной сумме ФНС."""
    if len(digits) != 12 or len(set(digits)) <= 1:
        return False
    c11 = sum(w * d for w, d in zip(_W11, digits)) % 11 % 10
    if c11 != digits[10]:
        return False
    c12 = sum(w * d for w, d in zip(_W12, digits)) % 11 % 10
    return c12 == digits[11]


def _has_valid_region(digits: list[int]) -> bool:
    return (digits[0] * 10 + digits[1]) in _VALID_REGIONS


def _has_inn_caption(norm: str, start: int, end: int) -> bool:
    """Проверяет наличие явной подписи ИНН слева, справа или на предыдущей строке."""
    left80 = norm[max(0, start - 80):start]
    line_l = left80.rsplit('\n', 1)[-1]
    matches_l = list(_INN_CAPTION_RE.finditer(line_l))
    if matches_l:
        between = line_l[matches_l[-1].end():]
        if not re.search(r'[;!?]', between) and not _NEG_LEFT_RE.search(between):
            return True

    right35 = norm[end:min(len(norm), end + 35)].split('\n', 1)[0]
    m_r = _INN_CAPTION_RE.search(right35)
    if m_r:
        between_r = right35[:m_r.start()]
        if not any(c.isdecimal() for c in between_r) and not re.search(r'[.!?;]', between_r):
            return True

    matches_p = list(_INN_CAPTION_RE.finditer(left80))
    if matches_p:
        between_p = left80[matches_p[-1].end():]
        if between_p.count('\n') == 1 and not any(c.isdecimal() for c in between_p):
            return True

    return False


def _has_neg_left(norm: str, start: int) -> bool:
    line_l = norm[max(0, start - 80):start].rsplit('\n', 1)[-1]
    return _NEG_LEFT_RE.search(line_l) is not None


def _apply_impl(
    text: str,
    spans: list[tuple[int, int, str]],
    *,
    use_caption: bool = True,
    use_unlabeled: bool = True,
    use_filter: bool = True,
) -> list[tuple[int, int, str]]:
    if not text:
        return [(int(s[0]), int(s[1]), str(s[2])) for s in spans]

    norm = text.translate(_NORMALIZE)
    out: list[tuple[int, int, str]] = []

    # Шаг 1 (правило C): фильтрация неподписанных спанов ИНН_ФЛ с неверной КС ФНС.
    for sp in spans:
        s, e, t = int(sp[0]), int(sp[1]), str(sp[2])
        if use_filter and t == TARGET and 0 <= s < e <= len(norm):
            digits = [int(c) for c in norm[s:e] if c.isdecimal()]
            if not is_valid_inn12(digits) and not _has_inn_caption(norm, s, e):
                continue
        out.append((s, e, t))

    if not (use_caption or use_unlabeled):
        return out

    # Шаг 2 (правила A и B): поиск незанятых валидных 12-значных ИНН ФЛ.
    occupied = [(s, e) for s, e, _ in out]
    added: list[tuple[int, int, str]] = []

    for m in _CAND_RE.finditer(norm):
        a, b = m.span()
        if any(os_ < b and a < oe for os_, oe in occupied):
            continue
        if a > 0 and _ADJ_LEFT_DIG.search(norm[max(0, a - 4):a]):
            continue
        if b < len(norm) and _ADJ_RIGHT_DIG.match(norm[b:b + 4]):
            continue

        val = m.group(0)
        digits = [int(c) for c in val if c.isdecimal()]
        if not is_valid_inn12(digits):
            continue

        captioned = _has_inn_caption(norm, a, b)
        if captioned:
            if not use_caption:
                continue
            # Явная подпись ИНН + двойная КС ФНС.
            added.append((a, b, TARGET))
            occupied.append((a, b))
            continue

        if not use_unlabeled:
            continue

        # Без подписи: строгие защитные условия (код региона ФНС, кириллица, не дата, не чужая подпись).
        if not _has_valid_region(digits):
            continue
        dstr = ''.join(str(d) for d in digits)
        if _TIMESTAMP12_RE.match(dstr):
            continue
        if _has_neg_left(norm, a):
            continue
        if not _CYR_RE.search(norm[max(0, a - 80):min(len(norm), b + 80)]):
            continue

        added.append((a, b, TARGET))
        occupied.append((a, b))

    if not added:
        return out

    out.extend(added)
    out.sort(key=lambda x: (x[0], x[1], x[2]))
    return out


def apply(text: str, spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """Применяет постобработку для ИНН_ФЛ и возвращает обновлённый список спанов."""
    return _apply_impl(text, spans, use_caption=True, use_unlabeled=True, use_filter=True)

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

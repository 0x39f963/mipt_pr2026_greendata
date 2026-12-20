"""Правило постобработки для поля ОТРАСЛЬ.

Автономная копия исходного правила без внешних зависимостей и сетевых вызовов, чтобы его можно
было подключить в образе без сети.
Сохраняет confidence и source на нетронутых Span и гарантирует 0 <= start < end <= len(text).
"""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Sequence

from pii.contracts import Span

RULE_ID: str = 'b12_industry'
GROUP: str = 'g2'
STAGE: str = 'B12'
ORDER_IDX: int = 8
ENV_FLAG: str = 'PII_B19_INDUSTRY'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = 'c78cacb94357a0a70c20bef474ce1ca87cad6d84fbb2630aafdacc2c7985f32e'
AFFECTED_TYPES: tuple[str, ...] = ('ОТРАСЛЬ',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = f'tc:{RULE_ID}'

# --- Код исходного правила ---

import re

TARGET = 'ОТРАСЛЬ'

# Правило 1: начало формулировки ОКВЭД сразу перед ответом ОТРАСЛЬ.
_RE_DEYAT_V_OBL = re.compile(
    r'(?i)(?<!\w)(деятельност[ьию]?\s+в\s+области)\s+\Z'
)

# Правило 2: однозначные заголовки столбца «отрасль/вид деятельности» в многоколоночных таблицах компаний.
# Намеренно без двусмысленных одиночных заголовков вроде «профиль», «профиль компании»
# (часто это заголовок раздела в двухколоночной карточке компании) или «направление».
_HDR_OTRASL = re.compile(
    r'(?i)^\s*(?:'
    r'чем\s+занима(?:ется|ются)(?:\s+(?:компания|организация|предприятие|фирма|работодатель))?'
    r'|(?:основн(?:ая|ой|ое|ые)\s+)?(?:отрасль|индустрия|специализация)'
    r'(?:\s+(?:экономической\s+|основной\s+)?деятельности|\s+(?:компании|организации|предприятия|фирмы|работодателя|бизнеса|экономики))?'
    r'|(?:основн(?:ая|ой|ое|ые)\s+)?(?:сфера|направление|профиль|область)\s+'
    r'(?:(?:экономической|основной)\s+)?деятельности'
    r'|(?:основн(?:ой|ые)\s+)?вид(?:ы)?\s+(?:экономической\s+|основной\s+)?(?:деятельности|бизнеса)'
    r'|(?:основн(?:ая|ой)\s+)?деятельность(?:\s+(?:компании|организации|предприятия|фирмы|бизнеса))?'
    r'|род\s+(?:деятельности|занятий)'
    r'|сектор\s+(?:экономики|рынка|деятельности|бизнеса)'
    r'|бизнес[- ]?(?:направление|профиль|сектор|сегмент|сфера)'
    r'|отраслевая\s+(?:принадлежность|специализация)'
    r'|(?:company\s+|business\s+)?(?:industry|business\s+sector|line\s+of\s+business|business\s+activity|field\s+of\s+activity)'
    r')[?:*]?\s*$'
)

# Пустые значения, заглушки и знаки повтора в ячейках таблиц (русские и английские).
_PLACEHOLDER_VAL = re.compile(
    r'(?i)^\s*(?:'
    r'нет|нет\s+(?:данных|информации|сведений)|н/д|б/д|'
    r'не\s+(?:указан[аоы]?|заполнен[аоы]?|определен[аоы]?|известн[аоы]?|задан[аоы]?|требуется|применимо)|'
    r'отсутствует|неизвестно|уточняется|требует\s+уточнения|'
    r'см\.?\s*выше\.?|то\s+же(?:\s+самое)?|та\s+же|те\s+же|так\s+же|ditto|'
    r'прочее|разное|иное|другое|null|none|n/?a|[-–—_.*]+'
    r')\s*$'
)
_MD_SEP_LINE = re.compile(r'^\s*\|?[\s:|-]+\|?\s*$')
_BAD_VAL = re.compile(r'[@=]|://|^\s*\d[\d\s.,/-]*\s*$')
_ALPHA_PAIR = re.compile(r'[а-яА-ЯёЁa-zA-Z]{2}')

_CORP_TYPES = frozenset({
    'ОРГАНИЗАЦИЯ', 'БАНК', 'БИК', 'ИНН_ЮЛ', 'ОГРН',
    'КОРР_СЧЕТ', 'РАСЧЕТНЫЙ_СЧЕТ', 'SWIFT', 'ОТРАСЛЬ',
})


def _overlaps_any(a: int, b: int, spans: list, skip_idx: int = -1) -> bool:
    for i, s in enumerate(spans):
        if i != skip_idx and min(b, s[1]) > max(a, s[0]):
            return True
    return False


def _is_valid_cell_value(val: str) -> bool:
    if not val or len(val) < 3 or len(val) > 120:
        return False
    if _PLACEHOLDER_VAL.match(val) or _BAD_VAL.search(val):
        return False
    if not _ALPHA_PAIR.search(val):
        return False
    if len(val.split()) > 12:
        return False
    return True


def _parse_pipe_row(raw_ln: str, line_start: int) -> list[tuple[int, int, str]]:
    cells: list[tuple[int, int, str]] = []
    cpos = 0
    for part in raw_ln.split('|'):
        cend = cpos + len(part)
        s_strip = part.strip()
        if s_strip:
            lpad = len(part) - len(part.lstrip())
            rpad = len(part) - len(part.rstrip())
            ca = line_start + cpos + lpad
            cb = line_start + cend - rpad
        else:
            ca = cb = line_start + cpos
        cells.append((ca, cb, s_strip))
        cpos = cend + 1
    # Убираем пустые крайние ячейки у строки вида "| col1 | col2 | col3 |".
    if len(cells) >= 3 and not cells[0][2] and not cells[-1][2]:
        cells = cells[1:-1]
    return cells


def apply(text: str, spans: list) -> list:
    """Применяет детерминированную постобработку ОТРАСЛЬ к спанам (start, end, type, ...).

    Сохраняет тип элементов (tuple/list) и дополнительные поля у существующих спанов.
    Спаны других типов не меняет, не перетипизирует и не удаляет.
    """
    if not text:
        return list(spans)

    text_len = len(text)
    out = [list(s) for s in spans]
    changed = False

    # Правило 1: расширяем ОТРАСЛЬ влево на начало формулировки ОКВЭД «деятельность в области ».
    for i, s in enumerate(out):
        if s[2] != TARGET:
            continue
        a, b = s[0], s[1]
        if not (0 <= a < b <= text_len):
            continue
        win = text[max(0, a - 48):a]
        m = _RE_DEYAT_V_OBL.search(win)
        if m:
            na = a - len(win) + m.start(1)
            if 0 <= na < b and not _overlaps_any(na, b, out, i):
                s[0] = na
                changed = True

    # Правило 2: берем ячейки ОТРАСЛЬ из однозначных столбцов отрасли в таблицах с разделителем «|»
    # (не меньше 3 столбцов и хотя бы один ответ организации или банка в таблице).
    added: list[tuple[int, int, str]] = []
    if '|' in text:
        lines = text.splitlines(keepends=True)
        offsets: list[tuple[int, int]] = []
        pos = 0
        for ln in lines:
            offsets.append((pos, pos + len(ln)))
            pos += len(ln)

        i = 0
        n_lines = len(lines)
        while i < n_lines:
            if '|' in lines[i]:
                j = i
                while j < n_lines and '|' in lines[j]:
                    j += 1
                if j - i >= 2:
                    rows: list[list[tuple[int, int, str]]] = []
                    for k in range(i, j):
                        raw_ln = lines[k].rstrip('\r\n')
                        if _MD_SEP_LINE.fullmatch(raw_ln):
                            continue
                        rows.append(_parse_pipe_row(raw_ln, offsets[k][0]))
                    if len(rows) >= 2:
                        hdr = rows[0]
                        ncols = len(hdr)
                        if ncols >= 3:
                            target_cols = [
                                ci for ci, (_, _, htxt) in enumerate(hdr)
                                if htxt and _HDR_OTRASL.match(htxt)
                            ]
                            if target_cols:
                                t_start = rows[0][0][0]
                                t_end = max(c[1] for r in rows for c in r)
                                has_corp_span = any(
                                    s[2] in _CORP_TYPES and min(s[1], t_end) > max(s[0], t_start)
                                    for s in out
                                )
                                if has_corp_span:
                                    for row in rows[1:]:
                                        if len(row) != ncols:
                                            continue
                                        for ci in target_cols:
                                            ca, cb, ctxt = row[ci]
                                            if 0 <= ca < cb <= text_len and _is_valid_cell_value(ctxt):
                                                if not _overlaps_any(ca, cb, out) and not _overlaps_any(ca, cb, added):
                                                    added.append((ca, cb, TARGET))
                i = j
            else:
                i += 1

    if not changed and not added:
        return list(spans)

    res = [type(sp)(s) if isinstance(sp, tuple) else s for sp, s in zip(spans, out)]
    if added:
        use_list = bool(spans) and isinstance(spans[0], list)
        for ca, cb, tp in added:
            res.append([ca, cb, tp] if use_list else (ca, cb, tp))
    return res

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

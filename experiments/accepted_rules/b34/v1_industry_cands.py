"""Генератор кандидатов для правила ОТРАСЛЬ и извлечение контекстных признаков.

Работает только на стандартной библиотеке Python, без моделей и без сети.
Кандидаты никогда не пересекают существующие ответы любых типов из spans и
отсекаются в технических журналах и коде.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Iterable, Sequence

TARGET = 'ОТРАСЛЬ'

_CYR = 'А-Яа-я\u0401\u0451'
_E_YO = '[е\u0451]'
_TOKEN_RE = re.compile(rf'[{_CYR}A-Za-z0-9]+(?:-[{_CYR}A-Za-z0-9]+)*')
_DEYAT_LEFT_RE = re.compile(r'(?i)(?<!\w)(деятельност[ьию]?\s+в\s+области)\s+\Z')
_DEYAT_START_RE = re.compile(r'(?i)^деятельност[ьию]?\s+в\s+области\b')

# Русские окончания от длинных к коротким для простого выделения основы
_RU_SUFFIXES = (
    'остью', 'остей', 'остям', 'остях', 'ением', 'ениям', 'ениях',
    'анием', 'аниям', 'аниях', 'ского', 'скому', 'скими', 'иями',
    'иях', 'иям', 'ями', 'ами', 'ого', 'его', 'ому', 'ему', 'ыми',
    'ими', 'ая', 'яя', 'ое', 'ее', 'ые', 'ие', 'ой', 'ей', 'ую',
    'юю', 'ом', 'ем', 'им', 'ым', 'ов', 'ев', 'ам', 'ям', 'ах',
    'ях', 'ия', 'ии', 'ию', 'ье', 'ья', 'ью', 'а', 'я', 'у', 'ю',
    'е', 'и', 'ы', 'о', 'ь',
)

# Детектор окна технического журнала или кода (та же идея, что у общей проверки looks_technical, плюс защита от кода и журналов)
_WIN_LINES = 3
_TS_LINE = re.compile(
    r'^\W{0,3}(\d{2,4}[-./]\d{1,2}[-./]\d{1,4}|\d{1,2}:\d{2}:\d{2}|\d{9,13}\b|[A-Z][a-z]{2} +\d{1,2} )'
)
_LEVEL = re.compile(r'\b(INFO|WARN|WARNING|ERROR|DEBUG|TRACE|FATAL|CRITICAL|SEVERE|NOTICE)\b')
_KV = re.compile(r'\w[\w.-]*[=:][^\s=:]')
_JSONK = re.compile(r'"[\w.-]+"\s*:')
_CODE = re.compile(r'[{}\[\]();=<>/\\|`$_]')
_RU_WORD = re.compile(r'[а-я\u0451]{3}', re.I)
_HTTP_LOG = re.compile(r'\b(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+/|\bHTTP/\d\.\d\b')
_STACK_LINE = re.compile(r'^\s*(?:at\s+[\w.$]+\(|File\s+"[^"]+",\s+line\s+\d+|Traceback\s+\(|Caused\s+by:)')
_ADJ_TECH_CHARS = frozenset('/\\@=_<>{}[]`$')

# Закрытый список общих русских и английских подсказок для распознавания отрасли
_OTRASL_LBL_RE = re.compile(
    rf'(?i)(?:отрасл\w*|индустри\w*|сектор\w*|сфер[аыеу]\s+деятельност\w*|'
    rf'вид[аы]?\s+(?:экономической\s+|основной\s+)?деятельност\w*|'
    rf'направлени[еяю]\s+деятельност\w*|род\s+деятельност\w*|'
    rf'специализац\w*|чем\s+заним\w*|деятельност[ьию]?\s+в\s+области|'
    rf'профил[ьяе]\s+(?:компани|организац|деятельн)|бизнес[- ]?(?:направлени|сектор|сегмент|сфер)|'
    rf'\bindustry\b|\bsector\b|\bline\s+of\s+business\b|\bbusiness\s+activity\b)'
)
_WORK_IN_RE = re.compile(
    rf'(?i)(?:работа\w*\s+в\s+|занима\w*\s+|специализир\w*|действу\w*\s+в\s+|'
    rf'функционир\w*\s+в\s+|опыт\w*\s+(?:работы\s+)?в\s+|'
    rf'в\s+сфер[еу]\s+|в\s+област[иь]\s+|в\s+отрасл[иь]\s+|в\s+сектор[еа]\s+|'
    rf'на\s+рынк[еа]\s+|по\s+направлени[юя]\s+|в\s+индустри[ию]\s+|из\s+сфер[ые]\s+)'
)
_COMPANY_CTX_RE = re.compile(
    rf'(?i)(?:компани\w*|организац\w*|предприят\w*|фирм[аыеу]\b|работодател\w*|'
    rf'корпорац\w*|холдинг\w*|бизнес\w*|завод\w*|фабрик\w*|банк\w*|'
    rf'(?<![{_CYR}])(?:ооо|пао|зао|ао|оао|нко|ип)(?![{_CYR}])|'
    rf'ваканси\w*|резюме|должност\w*|сотрудник\w*|работник\w*|'
    rf'\bcompany\b|\borganization\b|\benterprise\b|\bemployer\b)'
)
_ANTI_CTX_RE = re.compile(
    rf'(?i)(?:паспорт\w*|водительск\w*|снилс|автомобил\w*|госномер|вин[- ]?код|\bvin\b|'
    rf'протокол\w*|приговор\w*|диагноз\w*|рецепт\w*|жалоб[аыеу]|'
    rf'заказ\s*№|доставк[аиеу]\s+товар|квитанц\w*)'
)

_CORP_SPAN_TYPES = frozenset({
    'ОРГАНИЗАЦИЯ', 'БАНК', 'ИНН_ЮЛ', 'ОГРН', 'БИК',
    'РАСЧЕТНЫЙ_СЧЕТ', 'КОРР_СЧЕТ', 'SWIFT',
})
_JOB_SPAN_TYPES = frozenset({'ДОЛЖНОСТЬ', 'ЗАРПЛАТА'})
_PERS_DOC_SPAN_TYPES = frozenset({
    'ПАСПОРТ_СЕРИЯ', 'ПАСПОРТ_НОМЕР', 'ПАСПОРТ_КЕМ_ВЫДАН', 'ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ',
    'ВУ_СЕРИЯ', 'ВУ_НОМЕР', 'VIN', 'ГОСНОМЕР', 'КАРТА_PAN', 'КАРТА_CVV', 'КАРТА_PIN', 'КАРТА_СРОК',
})
_TECH_SPAN_TYPES = frozenset({'IP', 'URL', 'ТОКЕН', 'ПАРОЛЬ', 'COOKIE', 'ЛОГИН'})

FEATURE_NAMES: tuple[str, ...] = (
    'is_multiword',
    'nw_eq_1',
    'nw_eq_2',
    'nw_eq_3',
    'nw_ge_4',
    'char_len_log',
    'is_exact',
    'log_exact_freq',
    'log_stem_freq',
    'is_title',
    'is_lower',
    'is_upper',
    'starts_with_deyat',
    'has_hyphen',
    'at_line_start',
    'at_line_end',
    'is_whole_line',
    'in_pipe_table',
    'in_quotes',
    'in_parens',
    'prev_colon',
    'prev_dash',
    'prev_pipe',
    'prev_comma',
    'prev_newline',
    'next_period',
    'next_comma',
    'next_pipe',
    'next_newline',
    'line_len_log',
    'doc_len_log',
    'left80_otrasl_lbl',
    'left160_otrasl_lbl',
    'prev_line_otrasl_lbl',
    'right80_otrasl_lbl',
    'left80_work_in',
    'left160_work_in',
    'left80_company',
    'left160_company',
    'right80_company',
    'doc_company',
    'left80_anti_ctx',
    'doc_anti_ctx',
    'near200_corp_span',
    'doc_corp_span',
    'near200_job_span',
    'doc_job_span',
    'near200_pers_doc_span',
    'doc_tech_span',
    'nw1_x_otrasl_lbl',
    'nw1_x_work_or_pipe',
    'nw1_x_corp_near',
)


@dataclass(frozen=True)
class Candidate:
    start: int
    end: int
    n_words: int
    is_exact: bool
    exact_freq: int
    stem_freq: int


def norm_token(tok: str) -> str:
    return tok.lower().replace('\u0451', 'е')


def stem_ru(tok: str) -> str:
    w = norm_token(tok)
    if len(w) <= 4 or not any('а' <= c <= 'я' for c in w):
        return w
    for suf in _RU_SUFFIXES:
        if w.endswith(suf) and len(w) - len(suf) >= 4:
            return w[:-len(suf)]
    return w


def tokenize_with_offsets(text: str) -> list[tuple[int, int, str]]:
    return [(m.start(), m.end(), m.group(0)) for m in _TOKEN_RE.finditer(text)]


def tech_line(ln: str) -> bool:
    st = ln.lstrip()
    if _TS_LINE.search(ln) or _LEVEL.search(ln) or _HTTP_LOG.search(ln) or _STACK_LINE.search(ln):
        return True
    if len(_KV.findall(ln)) >= 2:
        return True
    if st[:1] in ('{', '[', '"', '<') or _JSONK.search(ln):
        return True
    return len(_CODE.findall(ln)) >= 3 and not _RU_WORD.search(ln)


def looks_technical(text: str, a: int, b: int) -> bool:
    lo = text.rfind('\n', 0, a) + 1
    hi = text.find('\n', b)
    hi = len(text) if hi < 0 else hi
    cur_line = text[lo:hi]
    if _HTTP_LOG.search(cur_line) or _STACK_LINE.search(cur_line) or _LEVEL.search(cur_line):
        return True
    if _TS_LINE.search(cur_line) and (len(_KV.findall(cur_line)) >= 1 or not _RU_WORD.search(cur_line)):
        return True
    lines = [cur_line]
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
        return tech_line(cur_line)
    return 2 * sum(tech_line(x) for x in lines) >= len(lines)


def build_lexicon(
    docs: Iterable[dict],
    *,
    target: str = TARGET,
    max_words: int = 8,
    min_single_word_len: int = 4,
) -> dict:
    """Строит словарь отраслевых фраз (точных и по основам) только из эталонной разметки документов."""
    exact_counts: dict[str, int] = {}
    stem_counts: dict[str, int] = {}
    max_seen = 1

    for doc in docs:
        text = doc['text']
        for g in doc.get('gold') or ():
            if g[2] != target:
                continue
            gs, ge = int(g[0]), int(g[1])
            if not (0 <= gs < ge <= len(text)):
                continue
            val = text[gs:ge]
            toks = [t for _, _, t in tokenize_with_offsets(val)]
            if not toks or len(toks) > max_words:
                continue
            if len(toks) == 1 and len(toks[0]) < min_single_word_len:
                continue
            ex_key = ' '.join(norm_token(t) for t in toks)
            st_key = ' '.join(stem_ru(t) for t in toks)
            exact_counts[ex_key] = exact_counts.get(ex_key, 0) + 1
            stem_counts[st_key] = stem_counts.get(st_key, 0) + 1
            if len(toks) > max_seen:
                max_seen = len(toks)

    return {
        'exact_counts': exact_counts,
        'stem_counts': stem_counts,
        'max_words': min(max_seen, max_words),
        'min_single_word_len': min_single_word_len,
    }


def _span_overlaps(a: int, b: int, intervals: Sequence[tuple[int, int]]) -> bool:
    for s, e in intervals:
        if s < b and a < e:
            return True
    return False


def _gap_ok(gap: str) -> bool:
    if not gap or '\n' in gap or '\r' in gap or '|' in gap:
        return False
    return re.fullmatch(r'[ \t\u00a0,/\-]+', gap) is not None


def extract_candidates(
    text: str,
    spans: Sequence,
    lexicon: dict,
    *,
    skip_technical: bool = True,
    require_ctx_for_single: bool = True,
) -> list[Candidate]:
    """Ищет словарных кандидатов на свободных интервалах, не пересекающихся с ответами."""
    if not text:
        return []

    exact_counts: dict[str, int] = lexicon['exact_counts']
    stem_counts: dict[str, int] = lexicon['stem_counts']
    max_w: int = int(lexicon.get('max_words', 8))
    min_single: int = int(lexicon.get('min_single_word_len', 4))

    if not exact_counts and not stem_counts:
        return []

    first_stems = {k.split(' ', 1)[0] for k in stem_counts}
    first_exact = {k.split(' ', 1)[0] for k in exact_counts}

    toks = tokenize_with_offsets(text)
    nt = len(toks)
    if nt == 0:
        return []

    norm_toks = [norm_token(t) for _, _, t in toks]
    stem_toks = [stem_ru(t) for _, _, t in toks]

    occupied: list[tuple[int, int]] = []
    for sp in spans:
        if hasattr(sp, 'start'):
            occupied.append((int(sp.start), int(sp.end)))
        else:
            occupied.append((int(sp[0]), int(sp[1])))

    n = len(text)
    raw_cands: list[Candidate] = []

    for i in range(nt):
        if stem_toks[i] not in first_stems and norm_toks[i] not in first_exact:
            continue
        best: Candidate | None = None
        max_len = min(max_w, nt - i)
        for length in range(max_len, 0, -1):
            if length > 1:
                ok_gaps = True
                for j in range(i, i + length - 1):
                    if not _gap_ok(text[toks[j][1]:toks[j + 1][0]]):
                        ok_gaps = False
                        break
                if not ok_gaps:
                    continue
            a = toks[i][0]
            b = toks[i + length - 1][1]
            if length == 1 and (b - a) < min_single:
                continue
            ex_key = ' '.join(norm_toks[i:i + length])
            st_key = ' '.join(stem_toks[i:i + length])
            ef = exact_counts.get(ex_key, 0)
            sf = stem_counts.get(st_key, 0)
            if ef == 0 and sf == 0:
                continue
            if a > 0 and text[a - 1] in _ADJ_TECH_CHARS:
                continue
            if b < n and text[b] in _ADJ_TECH_CHARS:
                continue
            win_l = text[max(0, a - 40):a]
            m_d = _DEYAT_LEFT_RE.search(win_l)
            if m_d:
                na = a - len(win_l) + m_d.start(1)
                if 0 <= na < b and not _span_overlaps(na, b, occupied):
                    a = na
            if _span_overlaps(a, b, occupied):
                continue
            if skip_technical and looks_technical(text, a, b):
                continue
            # Однословные названия отраслей ("строительство", "логистика") часто встречаются
            # в обычной прозе (на проверочной части данных это 99,2 % отрицательных примеров), поэтому
            # нужна явная подпись отрасли или фраза о работе в отрасли на той же или предыдущей строке.
            if require_ctx_for_single and length == 1:
                lo_c = text.rfind('\n', 0, a) + 1
                prev_e_c = max(0, lo_c - 1)
                prev_s_c = text.rfind('\n', 0, prev_e_c) + 1 if prev_e_c > 0 else 0
                l80_c = text[max(0, a - 80):a]
                pl_c = text[prev_s_c:prev_e_c]
                if not (_OTRASL_LBL_RE.search(l80_c) or _WORK_IN_RE.search(l80_c) or _OTRASL_LBL_RE.search(pl_c)):
                    continue
            best = Candidate(
                start=a,
                end=b,
                n_words=length,
                is_exact=(ef > 0),
                exact_freq=ef,
                stem_freq=sf,
            )
            break
        if best is not None:
            raw_cands.append(best)

    raw_cands.sort(key=lambda c: (-(c.end - c.start), -int(c.is_exact), -c.stem_freq, c.start))
    selected: list[Candidate] = []
    sel_ivs: list[tuple[int, int]] = []
    for c in raw_cands:
        if not _span_overlaps(c.start, c.end, sel_ivs):
            selected.append(c)
            sel_ivs.append((c.start, c.end))
    selected.sort(key=lambda c: (c.start, c.end))
    return selected


def extract_features(text: str, spans: Sequence, cand: Candidate) -> list[float]:
    """Считает для кандидата плотный вектор контекстных признаков фиксированного размера (только stdlib)."""
    n = len(text)
    a, b = cand.start, cand.end
    val = text[a:b]

    lo = text.rfind('\n', 0, a) + 1
    hi = text.find('\n', b)
    hi = n if hi < 0 else hi
    line = text[lo:hi]
    line_left = text[lo:a]
    line_right = text[b:hi]

    prev_end = max(0, lo - 1)
    prev_start = text.rfind('\n', 0, prev_end) + 1 if prev_end > 0 else 0
    prev_line = text[prev_start:prev_end]

    left80 = text[max(0, a - 80):a]
    left160 = text[max(0, a - 160):a]
    right80 = text[b:min(n, b + 80)]

    l_strip = line_left.rstrip(' \t\u00a0')
    r_strip = line_right.lstrip(' \t\u00a0')
    prev_ch = l_strip[-1] if l_strip else ('\n' if lo > 0 else '^')
    next_ch = r_strip[0] if r_strip else ('\n' if hi < n else '$')

    at_line_start = 1.0 if not l_strip else 0.0
    at_line_end = 1.0 if (not r_strip or r_strip in ('.', ';', ',')) else 0.0
    is_whole_line = 1.0 if (at_line_start and at_line_end) else 0.0
    in_pipe_table = 1.0 if ('|' in line_left or '|' in line_right) else 0.0
    in_quotes = 1.0 if (prev_ch in '"\'«' and next_ch in '"\'»') else 0.0
    in_parens = 1.0 if (prev_ch == '(' and next_ch == ')') else 0.0

    # Соседние ответы без самого целевого типа, чтобы распределения при обучении и применении совпадали
    near_corp = doc_corp = near_job = doc_job = near_pdoc = doc_tech = 0.0
    for sp in spans:
        if hasattr(sp, 'start'):
            ps, pe, pt = int(sp.start), int(sp.end), str(sp.type)
        else:
            ps, pe, pt = int(sp[0]), int(sp[1]), str(sp[2])
        if pt == TARGET:
            continue
        is_near = (pe >= a - 200 and ps <= b + 200)
        if pt in _CORP_SPAN_TYPES:
            doc_corp = 1.0
            if is_near:
                near_corp = 1.0
        elif pt in _JOB_SPAN_TYPES:
            doc_job = 1.0
            if is_near:
                near_job = 1.0
        elif pt in _PERS_DOC_SPAN_TYPES:
            if is_near:
                near_pdoc = 1.0
        elif pt in _TECH_SPAN_TYPES:
            doc_tech = 1.0

    l80_lbl = 1.0 if _OTRASL_LBL_RE.search(left80) else 0.0
    l160_lbl = 1.0 if _OTRASL_LBL_RE.search(left160) else 0.0
    pl_lbl = 1.0 if _OTRASL_LBL_RE.search(prev_line) else 0.0
    r80_lbl = 1.0 if _OTRASL_LBL_RE.search(right80) else 0.0
    l80_work = 1.0 if _WORK_IN_RE.search(left80) else 0.0
    l160_work = 1.0 if _WORK_IN_RE.search(left160) else 0.0
    l80_comp = 1.0 if _COMPANY_CTX_RE.search(left80) else 0.0
    l160_comp = 1.0 if _COMPANY_CTX_RE.search(left160) else 0.0
    r80_comp = 1.0 if _COMPANY_CTX_RE.search(right80) else 0.0
    doc_comp = 1.0 if _COMPANY_CTX_RE.search(text) else 0.0
    l80_anti = 1.0 if _ANTI_CTX_RE.search(left80) else 0.0
    doc_anti = 1.0 if _ANTI_CTX_RE.search(text) else 0.0

    nw = cand.n_words
    nw1 = 1.0 if nw == 1 else 0.0

    return [
        1.0 if nw >= 2 else 0.0,
        nw1,
        1.0 if nw == 2 else 0.0,
        1.0 if nw == 3 else 0.0,
        1.0 if nw >= 4 else 0.0,
        math.log1p(max(0, b - a)),
        1.0 if cand.is_exact else 0.0,
        math.log1p(cand.exact_freq),
        math.log1p(cand.stem_freq),
        1.0 if (val[:1].isupper() and not val.isupper()) else 0.0,
        1.0 if val.islower() else 0.0,
        1.0 if val.isupper() else 0.0,
        1.0 if _DEYAT_START_RE.match(val) else 0.0,
        1.0 if '-' in val else 0.0,
        at_line_start,
        at_line_end,
        is_whole_line,
        in_pipe_table,
        in_quotes,
        in_parens,
        1.0 if prev_ch == ':' else 0.0,
        1.0 if prev_ch in '-\u2013\u2014' else 0.0,
        1.0 if prev_ch == '|' else 0.0,
        1.0 if prev_ch == ',' else 0.0,
        1.0 if prev_ch == '\n' else 0.0,
        1.0 if next_ch == '.' else 0.0,
        1.0 if next_ch == ',' else 0.0,
        1.0 if next_ch == '|' else 0.0,
        1.0 if next_ch == '\n' else 0.0,
        math.log1p(len(line)),
        math.log1p(n),
        l80_lbl,
        l160_lbl,
        pl_lbl,
        r80_lbl,
        l80_work,
        l160_work,
        l80_comp,
        l160_comp,
        r80_comp,
        doc_comp,
        l80_anti,
        doc_anti,
        near_corp,
        doc_corp,
        near_job,
        doc_job,
        near_pdoc,
        doc_tech,
        nw1 * max(l80_lbl, pl_lbl),
        nw1 * max(l80_work, in_pipe_table),
        nw1 * near_corp,
    ]

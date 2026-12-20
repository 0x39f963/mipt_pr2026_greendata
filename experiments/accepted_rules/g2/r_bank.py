"""Правило постобработки для поля БАНК.

Автономная копия исходного правила без внешних зависимостей и сетевых вызовов, чтобы его можно
было подключить в образе без сети.
Сохраняет confidence и source на нетронутых Span и гарантирует 0 <= start < end <= len(text).
"""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Sequence

from pii.contracts import Span

RULE_ID: str = 'b11_bank'
GROUP: str = 'g2'
STAGE: str = 'B11'
ORDER_IDX: int = 4
ENV_FLAG: str = 'PII_B19_BANK'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '0d5113c3a388cf6ef299d6aa56cc22581bfac626922ab0dbeb8a6f2e7fc5978e'
AFFECTED_TYPES: tuple[str, ...] = ('БАНК', 'ОРГАНИЗАЦИЯ', 'ГОРОД', 'МЕСТОПОЛОЖЕНИЕ')
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = f'tc:{RULE_ID}'

# --- Код исходного правила ---

import re

TYPE_BANK = 'БАНК'
TYPE_ORG = 'ОРГАНИЗАЦИЯ'
GEO_TYPES = frozenset({'ГОРОД', 'МЕСТОПОЛОЖЕНИЕ'})

# --- Правило A ---
_BANK_NOUN_WORD = re.compile(
    r'(?<!\w)(?:'
    r'[а-яёa-z]+(?:[-‐‑–][а-яёa-z]+)?[-‐‑–]?банк(?:а|е|у|ом|и|ов|ам|ами|ах)?|'
    r'банк(?:а|е|у|ом)?|'
    r'[a-z]+[-‐‑–]?bank|bank|'
    r'акб|кб|скб|укб|киб|аикб|комбанк(?:а|е|у|ом)?'
    r')(?!\w)',
    re.I,
)
_NONBANK_PHRASE = re.compile(
    r'\b(?:'
    r'банк\w*\s+(?:данных|крови|спермы|идей|задач|вопросов|памяти|вакансий|кадров|'
    r'резюме|рефератов|знаний|изображений|фотографий|звуков|генов|стволовых)|'
    r'(?:онлайн|интернет|мобильн\w*|клиент)[-‐‑–]?банк\w*'
    r')\b',
    re.I,
)

_NKO_START = re.compile(r'^\s*Р?НКО\b')
_FIN_CONTEXT = re.compile(
    r'\b(?:БИК|BIK|к/?с|корр\.?\s*сч|р/?с|расч\.?\s*сч|SWIFT|IBAN|'
    r'карт[аеуы]|сч[её]т|кредит|вклад|ипотек|депозит|эквайринг|банкомат|'
    r'перевод|плат[её]ж|кошел[её]к|ЭСП)\b',
    re.I,
)
_NONPROFIT_CONTEXT = re.compile(
    r'\b(?:некоммерческ|благотворительн|пожертвован|грант|волонт[её]р|'
    r'общественн\w+\s+организац|автономн\w+\s+некоммерческ)\b',
    re.I,
)

# --- Правило B ---
_ONLY_DIGITS_OR_BIK = re.compile(r'^(?:БИК\s*[:№#]?\s*)?[\d\s\-‐‑–./:+()]+$', re.I)
_SWIFT_CODE = re.compile(r'^[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?$')
_JSON_BANK_KEY_LEFT = re.compile(r'["\']?bank[a-z_]*["\']?\s*[:=]\s*["\']?\s*$', re.I)
_BARE_BANK = re.compile(r'^(?:банк(?:а|е|у|ом)?|bank)$', re.I)

# --- Правило C ---
_CAND_1W = re.compile(
    r'(?<![А-ЯЁа-яёA-Za-z0-9_-])'
    r'(?:[А-ЯЁ][а-яё]{1,25}|[А-ЯЁ]{1,8}[-‐‑–]|[А-ЯЁ][а-яё]{1,15}[-‐‑–])'
    r'[Бб]анк(?:а|е|у|ом)?'
    r'(?![А-ЯЁа-яёA-Za-z0-9_-])'
)
_NONBANK_1W_PREFIX = re.compile(
    r'^(?:онлайн|интернет|мобильн|клиент|мини|эко|био|крио|веб|теле|медиа|фото|видео|'
    r'дата|инфо|мега|мульти|авто|экспресс|гос|нац|центр|обл|гор|рай|спец|внеш|внутр|ино|'
    r'не|псевдо|анти|контр|суб|полу|квази|прото|пост|пред|до|пере|раз|вы|за|на|под|от|'
    r'при|про|с|у|об|из|в|к|о|во|со)[-‐‑–]?банк',
    re.I,
)
_CAND_2W = re.compile(
    r'(?<![А-ЯЁа-яёA-Za-z0-9_-])'
    r'(?:[А-ЯЁ][а-яё]{2,20}|[А-ЯЁ]{2,8})'
    r'[ \t\u00a0]+Банк(?:а|е|у|ом)?'
    r'(?![А-ЯЁа-яёA-Za-z0-9_-])'
)
_NONBANK_2W_FIRST = frozenset({
    'центральный', 'центрального', 'центральному', 'центральном', 'центральным',
    'национальный', 'национального', 'национальному', 'национальном', 'национальным',
    'государственный', 'государственного', 'народный', 'народного', 'международный', 'международного',
    'европейский', 'европейского', 'мировой', 'мирового', 'всемирный', 'всемирного',
    'коммерческий', 'коммерческого', 'инвестиционный', 'инвестиционного', 'сберегательный', 'сберегательного',
    'кредитный', 'кредитного', 'ипотечный', 'ипотечного', 'розничный', 'розничного', 'корпоративный',
    'мобильный', 'мобильного', 'мобильном', 'мобильному', 'интернет', 'онлайн', 'клиент',
    'крупный', 'крупного', 'крупнейший', 'крупнейшего', 'российский', 'российского',
    'иностранный', 'иностранного', 'зарубежный', 'зарубежного', 'местный', 'местного',
    'частный', 'частного', 'другой', 'другого', 'любой', 'любого', 'данный', 'данного',
    'указанный', 'указанного', 'наш', 'нашего', 'ваш', 'вашего', 'этот', 'этого', 'тот', 'того',
    'новый', 'нового', 'старый', 'старого', 'первый', 'второй', 'третий', 'один', 'одного',
    'основной', 'основного', 'главный', 'главного', 'обслуживающий', 'обслуживающего',
    'уполномоченный', 'уполномоченного', 'головной', 'головного', 'дочерний', 'дочернего',
    'вышеуказанный', 'вышеуказанного', 'настоящий', 'настоящего', 'каждый', 'каждого',
    'прочий', 'прочего', 'иной', 'иного', 'следующий', 'следующего', 'предыдущий',
    'банк', 'банка', 'банке', 'банку', 'банком', 'оао', 'зао', 'пао', 'ооо', 'ао',
    'наименование', 'реквизиты', 'отделение', 'филиал', 'офис', 'клиент', 'счет', 'счёт', 'карта',
    'перевод', 'платеж', 'платёж', 'кредит', 'вклад', 'договор', 'сотрудник', 'менеджер',
    'данных', 'крови', 'идей', 'задач', 'вопросов', 'памяти', 'вакансий', 'кадров',
})


def _has_bank_word(val: str) -> bool:
    return bool(_BANK_NOUN_WORD.search(val)) and not bool(_NONBANK_PHRASE.search(val))


def _overlaps(a: int, b: int, spans: list) -> bool:
    return any(min(b, x[1]) > max(a, x[0]) for x in spans)


def _make_added_span(a: int, b: int, template_span) -> list | tuple:
    if template_span is None:
        return (a, b, TYPE_BANK)
    is_tup = isinstance(template_span, tuple)
    n = len(template_span)
    if n <= 3:
        item = [a, b, TYPE_BANK]
    elif n == 4:
        item = [a, b, TYPE_BANK, 0.9]
    else:
        item = [a, b, TYPE_BANK, 0.9, 'tc_bank'] + list(template_span[5:])
    return tuple(item) if is_tup else item


def apply(
    text: str,
    spans: list,
    *,
    use_retype: bool = True,
    use_nko: bool = True,
    use_geo_retype: bool = True,
    use_fp_filter: bool = True,
    use_bare_filter: bool = True,
    use_add_compound: bool = True,
    use_add_two_word: bool = True,
) -> list:
    """Применяет постобработку типа БАНК к списку спанов (start, end, type, ...).

    Сохраняет формат (tuple/list) и дополнительные поля (score, source) исходных спанов.
    """
    template = spans[0] if spans else None
    text_len = len(text)
    out: list = []

    for sp in spans:
        s, e, t = int(sp[0]), int(sp[1]), sp[2]
        if s < 0 or e > text_len or s >= e:
            out.append(sp)
            continue

        val = text[s:e]
        val_s = val.strip()

        # Правило B: снятие явных ложных срабатываний БАНК
        if t == TYPE_BANK:
            if use_fp_filter:
                if _ONLY_DIGITS_OR_BIK.match(val_s):
                    continue
                if _SWIFT_CODE.match(val_s) and 'BANK' not in val_s:
                    continue
                if val_s.islower() and any(c.isalpha() for c in val_s):
                    left20 = text[max(0, s - 20):s]
                    if not _JSON_BANK_KEY_LEFT.search(left20):
                        continue
            if use_bare_filter and _BARE_BANK.match(val_s):
                continue

        # Правило A: переквалификация ОРГАНИЗАЦИЯ / ГОРОД / МЕСТОПОЛОЖЕНИЕ -> БАНК
        new_t = t
        if t == TYPE_ORG:
            if use_retype and _has_bank_word(val_s):
                new_t = TYPE_BANK
            elif use_nko and _NKO_START.match(val_s):
                win = text[max(0, s - 160):min(text_len, e + 160)]
                if _FIN_CONTEXT.search(win) and not _NONPROFIT_CONTEXT.search(win):
                    new_t = TYPE_BANK
        elif t in GEO_TYPES and use_geo_retype and _has_bank_word(val_s):
            new_t = TYPE_BANK

        if new_t != t:
            item = list(sp)
            item[2] = new_t
            out.append(tuple(item) if isinstance(sp, tuple) else item)
        else:
            out.append(sp)

    # Правило C: добор пропущенных названий банков без пересечения с существующими ответами
    if use_add_compound:
        for m in _CAND_1W.finditer(text):
            a, b = m.span()
            val = text[a:b]
            if len(val) < 6 and not any(h in val for h in '-‐‑–'):
                continue
            if _NONBANK_1W_PREFIX.match(val):
                continue
            if not _overlaps(a, b, out):
                out.append(_make_added_span(a, b, template))

    if use_add_two_word:
        for m in _CAND_2W.finditer(text):
            a, b = m.span()
            val = text[a:b]
            w0 = val.split()[0].lower().replace('ё', 'е')
            if w0 in _NONBANK_2W_FIRST:
                continue
            if not _overlaps(a, b, out):
                out.append(_make_added_span(a, b, template))

    out.sort(key=lambda x: (x[0], x[1], x[2]))
    return out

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

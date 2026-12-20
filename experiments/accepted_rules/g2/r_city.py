"""Правило постобработки для поля ГОРОД.

Автономная копия исходного правила без внешних зависимостей и сетевых вызовов, чтобы его можно
было подключить в образе без сети.
Сохраняет confidence и source на нетронутых Span и гарантирует 0 <= start < end <= len(text).
"""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Sequence

from pii.contracts import Span

RULE_ID: str = 'b12_city'
GROUP: str = 'g2'
STAGE: str = 'B12'
ORDER_IDX: int = 7
ENV_FLAG: str = 'PII_B19_CITY'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '34cfcba2b50d3c841167952d563952343824e24b98161b86df3d54f9cd9a9d42'
AFFECTED_TYPES: tuple[str, ...] = ('ГОРОД',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = f'tc:{RULE_ID}'

# --- Код исходного правила ---

import re
from typing import Sequence

# Стандартные маркеры типа населенного пункта (базовый набор и общепринятые сокращения КЛАДР/ФИАС).
SETTLEMENT_MARKERS: frozenset[str] = frozenset({
    # Базовый набор (тот же, что geo_bounds.CITY_MARKERS)
    'г', 'гор', 'город', 'п', 'пос', 'поселок', 'посёлок', 'пгт', 'с', 'село',
    'д', 'дер', 'деревня', 'ст', 'ст-ца', 'станица', 'рп', 'р.п', 'х', 'хутор',
    'аул', 'нп', 'н.п', 'к', 'сл', 'мкр',
    # Дополнительные стандартные типы н.п. по КЛАДР/ФИАС (клх уже есть в pii/rules/identity.py)
    'клх', 'свх', 'снт', 'днт', 'рзд', 'поч', 'выс', 'аал', 'киш',
    'кп', 'дп', 'гп', 'сп', 'мкр-н', 'микр',
    'колхоз', 'совхоз', 'разъезд', 'починок', 'выселки', 'слобода',
    'улус', 'кишлак', 'станция', 'поселение', 'городок', 'заимка', 'кордон',
})

_LEFT_TOKEN = re.compile(r'([^\W\d_][\w\-]*(?:\.[^\W\d_]+)?)(\.?)([ \t\u00a0]*)\Z')

_CITY_PREFIX_RE = re.compile(
    r'^(?:' + '|'.join(sorted((re.escape(m) for m in SETTLEMENT_MARKERS), key=len, reverse=True)) + r')\.?(?:\s|$)',
    re.IGNORECASE,
)

# Слова адресного контекста (адрес, улица, дом, квартира, почтовый индекс).
_ADDR_CUE = re.compile(
    r'\b(?:адрес\w*|address|прожив\w*|пропис\w*|зарегистрир\w*|регистрац\w*|'
    r'место\s+жительств\w*|место\s+пребыван\w*|'
    r'ул\.|улица|проспект|пр-т|пр\.|пер\.|переулок|шоссе|наб\.|набережная|'
    r'бул\.|бульвар|пл\.|площадь|аллея|проезд|пр-д|тупик|мкр\.?|микрорайон|квартал|'
    r'street|road|avenue|st\.|ave\.|rd\.|'
    r'дом|д\.\s*\d|кв\.\s*\d|квартира|корп\.|корпус|стр\.|строение|индекс|zip|postal)\b|\b\d{6}\b',
    re.IGNORECASE,
)

# Непосредственное продолжение адреса сразу после города через запятую («Москва, ул. ...»).
_IMMED_ADDR_CONT = re.compile(
    r'^[ \t]*,[ \t]*(?:ул\.|улица|проспект|пр-т|пер\.|переулок|шоссе|наб\.|'
    r'бул\.|пл\.|проезд|д\.|дом|кв\.|корп\.|стр\.|мкр\.?)',
    re.IGNORECASE,
)

# Региональные слова рядом с городом в составе адреса.
_REGION_WORD = re.compile(
    r'\b(?:обл\.|област\w*|кра[йяю]|р-н|район\w*|респ\.|республик\w*|округ\w*|ао\b)\b',
    re.IGNORECASE,
)

# Слова поля «Город» / «Населенный пункт» слева.
_CITY_WORD_LEFT = re.compile(
    r'\b(?:город[ауеом]?|гор\.?|насел[её]нн\w*\s+пункт\w*|нас\.?\s*пункт\w*|'
    r'city|town|locality|municipality)\b',
    re.IGNORECASE,
)

# Наименования органов выдачи паспорта РФ (для снятия вложенного ГОРОД).
_PASP_AUTHORITY = re.compile(
    r'(?<![\w])(?:кем\s+выдан|выдан[оа]?\s+(?:отд|о?уфмс|о?мвд|гу\s*мвд|увд|р?г?овд|тп|мп|пункт|паспортн)|'
    r'о?уфмс|гу\s*мвд|у?мвд|р?г?овд|увд|фмс|'
    r'отдел(?:ом|ением|ение)?\s+(?:по\s+вопросам\s+миграц|внутренних\s+дел|полиции|уфмс|оуфмс|мвд|овд|миграц|управления)|'
    r'отдел(?:ом|ением)\b|управлением\b|пунктом\s+(?:уфмс|оуфмс|мвд|полиции|миграц)|'
    r'миграционн\w*\s+(?:пункт|отдел|служб)|паспортн\w*\s+стол\w*|полиции\s+по\b|внутренних\s+дел)(?![\w])',
    re.IGNORECASE,
)

# Граница предложения или поля (не срабатывает на точках стандартных сокращений).
_STRONG_BREAK = re.compile(
    r'[;|!?]|(?<!\bг)(?<!\bп)(?<!\bс)(?<!\bд)(?<!\bк)(?<!\bх)(?<!\bул)(?<!\bст)(?<!\bпос)'
    r'(?<!\bдер)(?<!\bобл)(?<!\bресп)(?<!\bр-н)(?<!\bгор)(?<!\bотд)(?<!\bим)(?<!\bклх)\.\s+(?=[А-ЯЁA-Z])'
)

_ADDR_SPAN_TYPES = frozenset({'УЛИЦА', 'ДОМ_КВАРТИРА', 'ИНДЕКС'})
_GEO_SPAN_TYPES = frozenset({'СТРАНА', 'МЕСТОПОЛОЖЕНИЕ'})
_FIELD_DELIM_LEFT = re.compile(r'[:=]\s*["\'«]?$')
_ADDR_WORD_BRIDGE = re.compile(r'\b(?:адрес|прожив|зарегистр|пропис)\w*', re.IGNORECASE)


def _extend_left(text: str, start: int, markers: frozenset[str], max_chain: int = 3) -> int:
    """Сдвигает начало ответа влево через цепочку маркеров н.п. в пределах строки."""
    pos = start
    for _ in range(max_chain):
        window = text[max(0, pos - 24):pos]
        m = _LEFT_TOKEN.search(window)
        if not m:
            break
        tok, dot, sp = m.group(1), m.group(2), m.group(3)
        if tok.lower() not in markers:
            break
        if not dot and not sp:
            break
        tok_start = pos - len(window) + m.start(1)
        if tok_start > 0 and (text[tok_start - 1].isalnum() or text[tok_start - 1] in '-_'):
            break
        pos = tok_start
    return pos


def _overlaps(a: int, b: int, spans: Sequence, skip_idx: int) -> bool:
    return any(i != skip_idx and min(b, s[1]) > max(a, s[0]) for i, s in enumerate(spans))


def _in_passport_issuer(text: str, idx: int, spans: Sequence) -> bool:
    """True, если спан ГОРОД находится внутри наименования органа выдачи паспорта."""
    s, e = spans[idx][0], spans[idx][1]
    ls = text.rfind('\n', 0, s) + 1
    le = text.find('\n', e)
    if le < 0:
        le = len(text)
    lline = text[ls:s]
    rline = text[e:le]

    # Если сразу рядом без разрыва идет компонент адреса (ул./д./индекс) — это адрес, не орган выдачи.
    if _IMMED_ADDR_CONT.match(rline):
        return False
    for j, sp in enumerate(spans):
        if j == idx or sp[2] not in _ADDR_SPAN_TYPES:
            continue
        ps, pe = sp[0], sp[1]
        if e <= ps <= e + 25 and '\n' not in text[e:ps]:
            gap = text[e:ps]
            if not _STRONG_BREAK.search(gap) and not _ADDR_WORD_BRIDGE.search(gap):
                return False
        if s - 25 <= pe <= s and '\n' not in text[pe:s]:
            if not _STRONG_BREAK.search(text[pe:s]):
                return False

    # 1) Непосредственно после спана ПАСПОРТ_КЕМ_ВЫДАН на той же строке (до 45 знаков).
    for j, sp in enumerate(spans):
        if j != idx and sp[2] == 'ПАСПОРТ_КЕМ_ВЫДАН' and ls <= sp[0] and sp[1] <= s and s - sp[1] <= 45:
            gap = text[sp[1]:s]
            if not _ADDR_CUE.search(gap) and not _STRONG_BREAK.search(gap):
                return True

    # 2) Фраза органа выдачи паспорта слева на той же строке (до 130 знаков) без адресных слов и разрыва.
    win = lline[-130:]
    last_end = -1
    for m in _PASP_AUTHORITY.finditer(win):
        if m.end() > last_end:
            last_end = m.end()
    if last_end >= 0:
        tail = win[last_end:]
        if len(tail) <= 95 and not _ADDR_CUE.search(tail) and not _STRONG_BREAK.search(tail):
            return True
    return False


def _is_bare_city_outside_address(text: str, idx: int, spans: Sequence) -> bool:
    """True, если ГОРОД — одиночное название без маркера/подписи поля и без адресного контекста."""
    s, e = spans[idx][0], spans[idx][1]
    val = text[s:e]
    ls = text.rfind('\n', 0, s) + 1
    le = text.find('\n', e)
    if le < 0:
        le = len(text)
    lline = text[ls:s]
    rline = text[e:le]

    # Явный маркер типа н.п. («г.», «город», «пос.», «клх» и т. п.) -> оставляем.
    if _CITY_PREFIX_RE.match(val):
        return False
    # Значение поля после «:» или «=» -> оставляем.
    if _FIELD_DELIM_LEFT.search(lline):
        return False
    # Явное упоминание слова «город» / «населенный пункт» / «city» слева (до 120 знаков) -> оставляем.
    if _CITY_WORD_LEFT.search(text[max(0, s - 120):s]):
        return False
    # Перечисление частей адреса через запятую справа («Москва, ...») -> оставляем.
    if rline.lstrip().startswith(','):
        return False

    # Рядом есть спан адреса (УЛИЦА / ДОМ_КВАРТИРА / ИНДЕКС в пределах 150 знаков) -> оставляем.
    for j, sp in enumerate(spans):
        if j == idx:
            continue
        ps, pe, pt = sp[0], sp[1], sp[2]
        if pt in _ADDR_SPAN_TYPES and (abs(ps - e) <= 150 or abs(s - pe) <= 150):
            return False
        if pt in _GEO_SPAN_TYPES and ps >= ls and pe <= le and (abs(ps - e) <= 40 or abs(s - pe) <= 40):
            return False

    # Адресные или региональные слова в окне вокруг спана -> оставляем.
    w_left = text[max(0, s - 160):s]
    w_right = text[e:min(len(text), e + 160)]
    if (_ADDR_CUE.search(w_left) or _ADDR_CUE.search(w_right)
            or _REGION_WORD.search(lline[-40:]) or _REGION_WORD.search(rline[:40])):
        return False

    return True


def apply(text: str, spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """Применяет постобработку для ГОРОД.

    Вход и выход: список (start, end, type) (или кортежей/списков с хвостом score/source —
    хвост и тип элемента сохраняются). Остальные 50 типов не изменяются.
    Инварианты: 0 <= start < end <= len(text), без дублей и пересечений.
    """
    if not text or not spans:
        return list(spans)

    n_text = len(text)
    work = []
    orig_types = []
    for sp in spans:
        a, b, t = sp[0], sp[1], sp[2]
        if not (0 <= a < b <= n_text):
            continue
        work.append(list(sp))
        orig_types.append(type(sp))

    # Шаг 1: сдвиг левой границы ГОРОД через стандартные маркеры н.п. (включая КЛАДР клх/свх/...).
    for i, sp in enumerate(work):
        if sp[2] != 'ГОРОД':
            continue
        na = _extend_left(text, sp[0], SETTLEMENT_MARKERS, max_chain=3)
        if na != sp[0] and 0 <= na < sp[1] <= n_text and not _overlaps(na, sp[1], work, i):
            sp[0] = na

    # Шаг 2: снятие ГОРОД внутри органа выдачи паспорта (ПАСПОРТ_КЕМ_ВЫДАН).
    keep_after_pasp = []
    keep_types_pasp = []
    for i, sp in enumerate(work):
        if sp[2] == 'ГОРОД' and _in_passport_issuer(text, i, work):
            continue
        keep_after_pasp.append(sp)
        keep_types_pasp.append(orig_types[i])

    # Шаг 3: снятие «голого» ГОРОД вне адресного контекста (по описанию класса).
    out = []
    seen: set[tuple[int, int, str]] = set()
    for i, sp in enumerate(keep_after_pasp):
        if sp[2] == 'ГОРОД' and _is_bare_city_outside_address(text, i, keep_after_pasp):
            continue
        key = (sp[0], sp[1], sp[2])
        if key in seen:
            continue
        seen.add(key)
        ctor = keep_types_pasp[i]
        out.append(ctor(sp) if ctor is tuple else list(sp))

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

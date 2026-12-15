"""Банковские и налоговые реквизиты с подписью в другой строке чтения."""

from bisect import bisect_left, bisect_right
import re
from statistics import median
from typing import Iterator, NamedTuple

from pii.contracts import Page, Span
from pii.rules.columns import IGNORE, SERVICE_WORD
from pii.rules.finance import ACCOUNT, inn, ogrn


NUMBER = re.compile(r"(?<![\w+])(?<!\d[./:-])(?:[012]\d[ -]\d\d[ -]\d\d[ -]\d{3}|\d{9,13})(?!\w|[./:-]\d)")
EMPTY = r"(?<!\S)[—–-]{1,3}(?!\S)|не +(?:указан|заполнен|представлен)\w*"
TOKEN = re.compile(rf"{EMPTY}|" + r"[^\W\d_]+|[012]\d[ -]\d\d[ -]\d\d[ -]\d{3}(?!\w)|\d+|[₽$€]", re.I)
EMPTY_CELL = re.compile(rf"{EMPTY}|нет|отсутству\w*")
LABELS = {
    "бик": "БИК", "bik": "БИК", "bic": "БИК",
    "инн": "ИНН", "inn": "ИНН", "огрн": "ОГРН", "ogrn": "ОГРН",
    "полныйинн": "ИНН", "полныйбик": "БИК", "полныйогрн": "ОГРН",
    "неясныйреквизит": IGNORE,
}
PHRASES = re.compile(
    r"\b(?:идентификационный\s+номер\s+налогоплательщика|"
    r"банковский\s+идентификационный\s+код|"
    r"основной\s+государственный\s+регистрационный\s+номер|"
    r"идентификационный\s+номер|номер\s+налогоплательщика|"
    r"государственный\s+регистрационный\s+номер|регистрационный\s+номер|"
    r"банковский\s+идентификационный\s+номер|код\s+банка)\b", re.I)
PHRASE_KINDS = {
    "идентификационный номер налогоплательщика": "полныйинн",
    "банковский идентификационный код": "полныйбик",
    "основной государственный регистрационный номер": "полныйогрн",
}
OTHER = re.compile(r"телефон\w*|тел|факс|мобильн\w*|phone|kpp|заказ\w*|сборк\w*|заявк\w*|сумм\w*|"
                   r"платеж\w*|руб\w*|₽|договор\w*|штрихкод\w*|инвентарн\w*|огрнип|трек|id|задач\w*")
CURRENCY = re.compile(r"[ \xa0\u202f]*(?:[₽$€]|р\.|(?:руб\w*|коп\w*|rub|usd|eur)\b)", re.I)


class Word(NamedTuple):
    start: int
    end: int
    left: float
    right: float
    y: float
    line: tuple[int, int]
    value: str


def words(page: Page) -> list[Word]:
    # Высота строки задает масштаб. Наклон оцениваем по буквам длинных слов.
    items, angles, heights = [], [], []
    for match in TOKEN.finditer(page.text):
        glyphs = [g for g in page.glyphs[match.start():match.end()] if g]
        if not glyphs:
            continue
        l, t, r, b = zip(*(g.bbox for g in glyphs))
        height = median(v-u for u, v in zip(t, b))
        heights.append(height)
        dx = l[-1]+r[-1]-l[0]-r[0]
        if dx > 4*height:
            slope = (t[-1]+b[-1]-t[0]-b[0])/dx
            if abs(slope) < .06:
                angles.append(slope)
        y = median((u+v)/2 for u, v in zip(t, b))
        line = glyphs[0].block_id, glyphs[0].line_id
        items.append(Word(*match.span(), min(l), max(r), y, line, match[0].casefold().replace("\u0451", "е")))
    if not items:
        return []
    h = max(1, median(heights))
    tilt = median(angles) if angles else 0
    items = [w._replace(left=w.left/h, right=w.right/h, y=(w.y-tilt*(w.left+w.right)/2)/h)
             for w in items]
    # Склеиваем только точные названия, причём слова должны действительно
    # образовывать подпись на странице, а не соседние колонки в порядке текста.
    by_start = {w.start: i for i, w in enumerate(items)}
    replacements, consumed = {}, set()
    for match in PHRASES.finditer(page.text):
        indices = [by_start.get(m.start()) for m in TOKEN.finditer(page.text, *match.span())]
        if not indices or any(i is None for i in indices):
            continue
        group = [items[i] for i in indices]
        if group[-1].end != match.end():
            continue
        if any((a.line == b.line and (b.left < a.right or b.left-a.right > 3)) or
               (a.line != b.line and (not 0 < b.y-a.y <= 3 or
                   abs(min(w.left for w in group if w.line == a.line)-b.left) > 5))
               for a, b in zip(group, group[1:])):
            continue
        name = " ".join(match.group().casefold().split())
        last_line = [w for w in group if w.line == group[-1].line]
        replacements[indices[0]] = Word(group[0].start, group[-1].end,
            min(w.left for w in last_line), max(w.right for w in last_line),
            group[-1].y, group[-1].line, PHRASE_KINDS.get(name, "неясныйреквизит"))
        consumed.update(indices[1:])
    return [replacements.get(i, w) for i, w in enumerate(items) if i not in consumed]


def number_type(digits):
    if len(set(digits)) < 2:
        return None
    if len(digits) == 9 and digits[0] in "012":
        return "БИК"
    if len(digits) == 13 and digits[0] in "15" and ogrn(list(map(int, digits))):
        return "ОГРН"
    if len(digits) in (10, 12) and inn(list(map(int, digits))):
        return "ИНН_ЮЛ" if len(digits) == 10 else "ИНН_ФЛ"


def support(value, kind, nearby):
    expected = kind.split("_")[0]
    left, above, accounts = [], [], set()
    for w in nearby:
        if w == value:
            continue
        gap = max(w.left-value.right, value.left-w.right)
        dy = value.y-w.y
        if w.value[0].isdecimal():
            if gap <= 6 and abs(dy) <= 2.8 and ACCOUNT.fullmatch(w.value):
                accounts.add(w.value.startswith("301"))
            # Не переносим подпись на второе однотипное число за первой клеткой.
            if len(w.value) == len(value.value) and abs(dy) <= .8 and w.right < value.left:
                left.append((w.right, IGNORE, w))
            continue
        key = LABELS.get(w.value)
        if not key:
            if not (SERVICE_WORD.fullmatch(w.value) or OTHER.fullmatch(w.value)
                    or EMPTY_CELL.fullmatch(w.value)):
                continue
            key = IGNORE
        if key not in (expected, IGNORE):
            continue
        if w.right <= value.left+.2 and abs(dy) <= .9:
            left.append((w.right, key if w.line != value.line else IGNORE, w))
        elif .6 < dy < 7 and gap <= .8 and w.line != value.line:
            above.append((w.y, key, w))

    if left or above:
        _, key, label = max(left or above)
        if key == expected:
            return label, bool(left)
    # В общей клетке банковский код может стоять между двумя счетами без подписи.
    elif kind == "БИК" and value.value.startswith("04") and len(accounts) == 2:
        return value, False


def same_column(a, b):
    overlap = min(a.right, b.right) - max(a.left, b.left)
    return 2*overlap >= min(a.right-a.left, b.right-b.left)


def intervening_header(anchor, value, rows, heights):
    # Самостоятельная строка текста внутри той же колонки начинает новое поле.
    # Текст соседней колонки и строка с числом в этой колонке не являются шапкой.
    lo = bisect_right(heights, anchor.y + .6)
    hi = bisect_left(heights, value.y - .6)
    between = rows[lo:hi]
    numbers = [w for w in between if w.value[0].isdecimal() and same_column(w, value)]
    number_heights = [w.y for w in numbers]
    for w in between:
        if (not any(c.isalpha() for c in w.value) or not same_column(w, value)
                or abs(w.left-value.left) > 1):
            continue
        if bisect_left(number_heights, w.y-.6) == bisect_right(number_heights, w.y+.6):
            return True
    return False


# Сторона подписи относительно числа. У противоположных направлений
# отличается младший бит. Размеры уже приведены к высоте строки.
LEFT, RIGHT, TOP, BOTTOM = range(4)
MARGIN = .3


class Link(NamedTuple):
    label: Word
    number: Word
    side: int
    distance: float
    kind: str


def direction(label, number):
    dy = abs(label.y-number.y)
    if dy <= .6:
        if label.right <= number.left+.2:
            return LEFT, max(0., number.left-label.right) + dy
        if number.right <= label.left+.2:
            return RIGHT, max(0., label.left-number.right) + dy
    if .6 < dy <= 3 and same_column(label, number):
        # У чисел и подписей разная ширина. Совпасть может край или центр.
        offset = min(abs(label.left-number.left), abs(label.right-number.right),
                     abs(label.left+label.right-number.left-number.right)/2)
        return (TOP if label.y < number.y else BOTTOM), max(0., dy-1) + offset/2


class Assignment:
    """У каждого конца связи оставляем ближайшего соседа на каждой стороне."""

    def __init__(self):
        self.labels = {}
        self.numbers = {}
        self.previous = {}
        self.obstructions = {}
        self.second = {}

    def add(self, number, nearby):
        previous = None
        for label in nearby:
            if label is number or abs(label.y-number.y) > 3:
                continue
            if (label.value[0].isdecimal() and abs(label.y-number.y) <= .6
                    and label.right < number.left and (not previous or label.right > previous.right)):
                previous = label
            if label.left > number.right+5 or number.left > label.right+5:
                continue
            where = direction(label, number)
            if where is None:
                continue
            side, distance = where
            if distance > 5:
                continue
            if side in (RIGHT, BOTTOM) and EMPTY_CELL.fullmatch(label.value):
                continue  # Пропуск под значением сам по себе не подпись к этому значению.
            kind = LABELS.get(label.value)
            if not kind:
                if not (SERVICE_WORD.fullmatch(label.value) or OTHER.fullmatch(label.value)
                        or EMPTY_CELL.fullmatch(label.value)):
                    # Не связываем число через чужой текст с идущей после него подписью.
                    if side in (RIGHT, BOTTOM):
                        key = number.start, side
                        self.obstructions[key] = min(self.obstructions.get(key, distance), distance)
                    continue
                kind = IGNORE
            edge = Link(label, number, side, distance, kind)
            for table, key in ((self.labels, label.start), (self.numbers, number.start)):
                options = table.setdefault(key, {})
                if side not in options:
                    options[side] = edge
                    continue
                # В одной области могут наложиться две подписи. Запоминаем
                # и второе расстояние, чтобы исход не зависел от порядка OCR.
                first = options[side].distance
                slot = table is self.labels, key, side
                self.second[slot] = min(self.second.get(slot, 6.), max(first, distance))
                if distance < first:
                    options[side] = edge

        if previous:
            self.previous[number.start] = previous.start

    def uncertain(self, label, number, side):
        for table, key in ((self.labels, label.start), (self.numbers, number.start)):
            first = table.get(key, {}).get(side)
            if first and self.second.get((table is self.labels, key, side), 6.) <= first.distance+MARGIN:
                return True
        return False

    def mutual(self, edge):
        return (self.labels[edge.label.start][edge.side] is edge and
                self.numbers[edge.number.start][edge.side] is edge and
                not self.uncertain(edge.label, edge.number, edge.side))

    def parallel(self, edge):
        # Два соседних поля с одинаковой ориентацией отличают две пары
        # «число подпись» от одной связи через межколоночный просвет.
        side = edge.side
        right = self.labels[edge.label.start].get(side ^ 1)
        left = self.numbers[edge.number.start].get(side ^ 1)
        adjacent = (self.numbers[right.number.start].get(side) if right else None,
                    self.labels[left.label.start].get(side) if left else None)
        for other in adjacent:
            if not other or not self.mutual(other):
                continue
            # Ширина подписей и отступы в соседних полях могут различаться.
            if side in (LEFT, RIGHT):
                if abs(other.number.y-edge.number.y) <= .6 and abs(other.label.y-edge.label.y) <= .6:
                    return True
            elif same_column(other.number, edge.number) and same_column(other.label, edge.label):
                return True
        return False

    def best(self, choices):
        # По почти одинаковым расстояниям направление надежно не определяется.
        ranks = [(not self.parallel(e), e.distance, e) for e in choices if self.mutual(e)]
        if not ranks:
            return None
        ranks.sort()
        if len(ranks) > 1 and ranks[0][0] == ranks[1][0] and ranks[1][1]-ranks[0][1] <= MARGIN:
            return None
        return ranks[0][2]

    def accept(self, value, kind, prior):
        if prior and prior[0] == value:
            return True  # БИК между счетами без самостоятельной подписи.
        options = []
        for e in self.numbers.get(value.start, {}).values():
            if not self.mutual(e):
                continue
            winner = self.best(self.labels[e.label.start].values())
            if winner is e:
                options.append(e)
        if prior:
            label, horizontal = prior
            choices = self.labels.get(label.start, {})
            old_side = LEFT if horizontal else TOP
            if self.uncertain(label, value, old_side):
                return False
            # Дальний прежний владелец может лежать за пределами ближней
            # области. Второй связи по той же подписи в этом случае тоже нет.
            if any(self.mutual(e) for e in choices.values() if e.side != old_side):
                winner = self.best(choices.values())
                if winner is None or winner.side != old_side:
                    return False
            if not options:
                return True
        picked = self.best(options)
        if not picked or picked.kind != kind.split("_")[0]:
            return False
        if prior:
            return True
        if any(e.kind != picked.kind and e.side in (LEFT, TOP) for e in options):
            return False  # Подпись с обратной стороны не отменяет явное служебное поле.
        if picked.side == TOP:
            # У правой ячейки соседнее число слева не заменяет заголовок.
            # Обе колонки должны иметь отдельные подписи на одной высоте.
            prev = self.previous.get(value.start)
            peer = self.numbers.get(prev, {}).get(TOP)
            return bool(peer and self.mutual(peer) and abs(peer.label.y-picked.label.y) <= .6
                        and picked.label.line != value.line)
        # Справа и снизу добавляем только короткую связь. Далекая подпись
        # без подтверждения соседней пары может начинать следующее поле.
        if picked.side not in (RIGHT, BOTTOM):
            return False
        if self.obstructions.get((value.start, picked.side), 6.) <= picked.distance:
            return False
        return self.parallel(picked) or (picked.distance <= 2.5 and picked.label.line != value.line)


def suggestions(page: Page, cells) -> Iterator[Span]:
    """Ищем реквизиты по соседним подписям. Приоритет готовых находок задает pipeline._finalize."""
    if not NUMBER.search(page.text):
        return
    blocked = bytearray(len(page.text))
    for kind, parts in cells:
        if kind in (IGNORE, None):
            for a, b in parts:
                blocked[a:b] = b"\1" * (b-a)
    rows = sorted(words(page), key=lambda w: w.y)
    heights = [w.y for w in rows]
    pending, owners, eligible = [], {}, []
    layout = Assignment()
    has_captions = any(w.value in LABELS for w in rows)
    for word in rows:
        a, b = word.start, word.end
        if word.value[0].isdecimal():
            match = NUMBER.match(page.text, a)
            if not match or match.end() != b:
                continue
            kind = number_type(word.value.replace(" ", "").replace("-", ""))
        elif has_captions and EMPTY_CELL.fullmatch(word.value):
            # Явный пропуск уже занимает поле, рядом может быть номер из другой колонки.
            kind = None
        else:
            continue
        lo, hi = bisect_left(heights, word.y-7), bisect_right(heights, word.y+3)
        # Ограничиваем число соседей на очень плотных страницах.
        if hi-lo > 512:
            continue
        nearby = rows[lo:hi]
        # Занятые и неверные номера участвуют в выборе направления,
        # но ни один из них не может дать новую находку.
        if has_captions:
            layout.add(word, nearby)
        if not kind or any(blocked[a:b]) or CURRENCY.match(page.text, b):
            continue
        eligible.append((word, kind))
        if not (link := support(word, kind, nearby)):
            continue
        label, horizontal = link
        # Сравниваем просветы между краями в высотах строки. Для связи
        # сверху вычитаем две полувысоты из расстояния между центрами.
        gap = max(0., word.left-label.right, label.left-word.right)
        if not horizontal:
            gap += max(0., word.y-label.y-1)
        rank = (gap, horizontal, word.left, word.y, word)
        owners[label.start] = min(owners.get(label.start, rank), rank)
        pending.append((label, horizontal, word))

    # Подпись сбоку относится к одному полю, шапка — ко всему столбцу.
    prior = {}
    for label, horizontal, word in pending:
        _, side, _, _, anchor = owners[label.start]
        if word == anchor or (not side and not horizontal and same_column(anchor, word)):
            if (word != anchor and not horizontal and label.value in PHRASE_KINDS.values()
                    and intervening_header(anchor, word, rows, heights)):
                continue
            prior[word.start] = label, horizontal
    for word, kind in eligible:
        if layout.accept(word, kind, prior.get(word.start)):
            yield Span(word.start, word.end, kind, .97, "label:geometry")

"""Разбор таблиц в координатах чтения, до обратного поворота страницы."""

from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
import os
import re
from statistics import median

import numpy as np

from pii.rules import finance, network
from pii.rules.cells import approximate, column_types, form_heading, heading
from pii.rules.columns import document, semantic, shape, tokens
from pii.rules.layout import COLUMN
from . import forms, repair
from .requisites import suggestions


FORM_TYPES = {"ДАТА_РОЖДЕНИЯ", "ПАСПОРТ", "ПАСПОРТ_НОМЕР", "ПАСПОРТ_СЕРИЯ",
              "ПАСПОРТ_КЕМ_ВЫДАН", "ИНН"}
STAFF_TYPES = {"ДОЛЖНОСТЬ"}


class PageText(str):
    """Интервалы таблиц сопровождают строку при передаче page.text в detect."""

    cells: list
    number_candidates: list
    form_candidates: list


@dataclass
class Line:
    start: int
    end: int
    x: float
    right: float
    y: float
    height: float
    value: str

    @property
    def center(self):
        return (self.x + self.right) / 2

    @property
    def bounds(self):
        return self.start, self.end


def lines(page):
    # Не полагаемся на последовательность блоков, включая порядок колонок PDF.
    groups = defaultdict(list)
    for i, g in enumerate(page.glyphs):
        if g:
            groups[g.block_id, g.line_id].append(i)
    for ids in groups.values():
        x, t, r, b = zip(*(page.glyphs[i].bbox for i in ids))
        a, z = ids[0], ids[-1] + 1
        yield Line(a, z, min(x), max(r), (min(t)+max(b))/2,
                   max(b)-min(t), page.text[a:z])


def aligned(a, b, h):
    return abs(a.x-b.x) < 1.4*h or abs(a.center-b.center) < 1.4*h


INLINE = re.compile(r"^[\w .()/,-]{2,45}:\s+\S")


def continued(kind, first, second):
    """Проверяем всё значение до привязки обоих интервалов к одной ячейке."""
    if kind == "ГЕОЛОКАЦИЯ":
        pair = network.GEO.fullmatch(first + " " + second)
        if not pair:
            return False
        lat, lon = (float(s.upper().lstrip("NSСЮEWВЗ ").replace(",", ".")) for s in pair.groups())
        return abs(lat) <= 90 and abs(lon) <= 180
    if not first.replace(" ", "").isdecimal() or not second.replace(" ", "").isdecimal():
        return False
    digits = (first + second).replace(" ", "")
    if kind == "ПАСПОРТ_НОМЕР":
        return len(digits) == 6 and digits != "000000"
    return bool(kind == "КОРР_СЧЕТ" and digits.startswith("301") and finance.ACCOUNT.fullmatch(digits))


def continued_fields(page, matrix, h):
    # Отдельная подпись и число могут идти в обратном порядке в тексте OCR.
    # Выбираем по месту на листе, не включая в интервал чужие столбцы.
    for i, (row, below) in enumerate(zip(matrix, matrix[1:])):
        for j, label in enumerate(row):
            key, colon, rest = label.value.partition(":")
            if not colon or not key:
                continue
            kind = "ГЕОЛОКАЦИЯ" if key.casefold() == "геопозиция" else heading(key)
            if kind not in {"ПАСПОРТ_НОМЕР", "ГЕОЛОКАЦИЯ", "КОРР_СЧЕТ"}:
                continue
            if rest.strip():
                first = label
                start = label.end - len(rest.lstrip())
            elif j+1 < len(row) and 0 <= row[j+1].x-label.right < 2*h:
                first = row[j+1]
                start = first.start
            else:
                continue
            # Любая новая подпись в полосе поля запрещает продолжение.
            peers = [a for a in below if a.right > label.x-2*h and a.x < first.right+.4*h]
            if len(peers) != 1 or not .65*h < peers[0].y-first.y <= 1.4*h:
                continue
            tail = peers[0]
            glyph = page.glyphs[start]
            if not glyph:
                continue
            if abs(tail.x-glyph.bbox[0]) > .4*h:
                # В колонке реквизитов подпись и число занимают общую ячейку.
                # Её левый край должен повториться и у следующей подписи.
                if (kind != "КОРР_СЧЕТ" or first is label or abs(tail.x-label.x) > .4*h
                        or i+2 >= len(matrix)
                        or not any(abs(a.x-label.x) <= .4*h and a.value.endswith(":")
                                   for a in matrix[i+2])):
                    continue
            if continued(kind, page.text[start:first.end], tail.value):
                yield kind, [(start, first.end), tail.bounds]


def side(rows, h, contexts=None):
    """Матрица с подписями слева. Отсутствие значения не меняет номер строки."""
    # Повторяющиеся подписи вдоль левой кромки важнее реквизитов
    # наверху. Ряд из нескольких подписей сам может быть шапкой.
    def separate(row):
        return (not (row[0].value.endswith(":") and len(row) > 2)
                and not any(INLINE.match(a.value) or a.value.endswith(":") for a in row[1:]))

    keys = [i for i, row in enumerate(rows) if separate(row) and heading(row[0].value)
            and not any(heading(a.value) for a in row[1:])]
    if len({heading(rows[i][0].value) for i in keys}) < 2:
        return
    first, last = keys[0], keys[-1]
    anchor = rows[first][0]
    if sum(len(rows[i]) > 1 and abs(rows[i][0].x-anchor.x) < 4*h for i in keys) < 2:
        return
    # Названия записей и заголовок колонки подписей.
    titles = []
    if first and COLUMN.fullmatch(rows[first-1][0].value) and aligned(rows[first-1][0], anchor, h):
        titles = rows[first-1][1:]
        yield None, [a.bounds for a in rows[first-1]]
    while first and approximate(rows[first-1][0].value):
        first -= 1
    while last+1 < len(rows) and approximate(rows[last+1][0].value):
        last += 1
    for i in range(first, last+1):
        row = rows[i]
        label = row[0]
        if abs(label.x-anchor.x) > 4*h:
            continue
        kind = heading(label.value) or approximate(label.value)
        if not kind or not separate(row):
            continue
        yield None, [label.bounds]
        cells = [[a] for a in row[1:]]
        for following in rows[i+1:i+8]:
            if following[0].x < label.right or following[0].y-row[0].y > 6*h:
                break
            for a in following:
                if not cells:
                    break
                col = min(cells, key=lambda c: abs(c[0].x-a.x))
                if aligned(a, col[0], h) and a.y-col[-1].y < 1.65*h:
                    col.append(a)
        for col in cells:
            parts = [a.bounds for a in col]
            if contexts is not None:
                title = next((t.value for t in titles if aligned(t, col[0], h)), "")
                contexts.append((label.value, title, None, parts))
            yield kind, parts


def group(items, key, tolerance):
    out = []
    for item in sorted(items, key=key):
        if not out or key(item) - key(out[-1][0]) > tolerance:
            out.append([])
        out[-1].append(item)
    return out


def slope(a, b, span):
    # Длинные пары голосуют за общий наклон. Ограничиваем матрицу пар
    # даже на PDF с десятками тысяч слов.
    step = max(1, (len(a)+511)//512)
    a, b = a[::step], b[::step]
    da, db = a[:, None]-a, b[:, None]-b
    mask = (da > span*.36) & (np.abs(db) < .08*da)
    angles = db[mask]/da[mask]
    if len(angles) < 3:
        return 0.
    counts, bins = np.histogram(angles, bins=80, range=(-.08, .08))
    mode = bins[np.convolve(counts, [1, 2, 3, 2, 1], 'same').argmax()] + .001
    return float(np.median(angles[abs(angles-mode) < .006]))


class Table:
    """Координаты выпрямляем только для группировки, интервалы остаются исходными."""

    def __init__(self, page, items):
        self.text = page.text
        self.contexts = [] if os.getenv("PII_CELL_CONTEXT") == "1" else None
        self.width = page.width
        self.bounds = []
        self.by_line = defaultdict(list)
        boxes = []
        for line in items:
            for m in re.finditer(r"\S+", line.value):
                a, b = line.start+m.start(), line.start+m.end()
                ink = [g.bbox for g in page.glyphs[a:b] if g]
                if ink:
                    l, t, r, bottom = zip(*ink)
                    boxes.append((min(l), min(t), max(r), max(bottom)))
                    self.by_line[line.start].append(len(self.bounds))
                    self.bounds.append((a, b))
        if not boxes:
            return
        l, t, r, b = np.asarray(boxes, float).T
        x, y = (l+r)/2, (t+b)/2
        self.h = h = max(1., float(np.median(b-t)))
        self.angle = slope(x, y, page.width)
        self.y = y - self.angle*x
        vertical = slope(y, l, max(4*h, np.ptp(y)))
        self.x = x - vertical*y
        self.cx = x  # центр слова без поправки на наклон, в тех же координатах, что края строк
        self.l = l - vertical*y
        self.r = r - vertical*y
        self.height = page.height

    def region(self):
        idx = np.argsort(self.y)
        ys = self.y[idx]
        gaps = np.diff(ys)
        h = self.h
        start, stop = 0, len(idx)
        # Отделяем название и реквизиты над таблицей. Короткая таблица
        # может начинаться непосредственно с подписей.
        for j in range(1, len(gaps)):
            if gaps[j] > 2*h and ys[j] < .25*self.height and ys[j]-ys[0] > 1.4*h:
                prefix = [self.word(i) for i in idx[:j+1]]
                if (not any(map(heading, prefix)) and sum(bool(semantic(w)) for w in prefix) < 2
                        and sum(bool(shape(w)) for w in prefix) < 2):
                    start = j+1
                break
        if start:
            for j in range(start, len(gaps)):
                if ys[j]-ys[start] > 1.6*h:
                    break
                if gaps[j] > 2.32*h:
                    line = idx[start:j+1]
                    if ((len(line) > 10 and np.ptp(self.y[line]) > .85*h) or
                            (2 < len(line) <= 7 and np.sum(self.r[line]-self.l[line]) < .48*self.width
                             and np.ptp(self.x[line]) > .63*self.width and gaps[j-1] < .6*h)):
                        start = j+1
                    break
        for j in range(start+4, len(gaps)):
            if ((gaps[j] > 2.55*h and len(idx)-j <= 7 and j-start > 10)
                    or (start >= 15 and 12 < len(idx)-j <= 23 and gaps[j] > 2.12*h
                        and ys[min(j+10, len(idx)-1)]-ys[j+1] < 1.35*h)):
                stop = j+1
                break
        return idx[start:stop].tolist()

    def word(self, i):
        a, b = self.bounds[i]
        return self.text[a:b]

    def header(self):
        h = self.h
        top = self.y[self.ids[0]]
        # Полоса нумерации, включая часто распознанную как «з» тройку.
        nums = [i for i in self.ids if self.y[i] < top+4.3*h
                and re.fullmatch(r"[1-9зЗ]|1\d", self.word(i).strip('.)'))]
        for g in group(nums, self.y.__getitem__, .64*h):
            y = median(self.y[g])
            if len(g) >= 2 and y > top+.95*h and np.ptp(self.x[g]) > .18*self.width:
                seq = [self.word(i).strip('.)').lower().replace('з', '3')
                       for i in sorted(g, key=self.x.__getitem__)]
                # На длинной полосе допустима потеря одного номера.
                numbers = list(map(int, seq))
                if numbers == sorted(set(numbers)) and numbers[-1] <= len(g)+(len(g) >= 3):
                    return y-.55*h, y+.64*h, sorted(self.x[g])
        # Общая подпись над парой столбцов или заголовок над таблицей.
        first = [i for i in self.ids if self.y[i] < top+.65*h]
        if len(first) <= 3 and np.ptp(self.x[first]) < min(.29*self.width, 12*h):
            rest = [i for i in self.ids if self.y[i] >= top+.65*h]
            if rest and self.y[rest[0]]-top <= 2.5*h:
                top = self.y[rest[0]]
        return top+1.55*h, top+1.55*h, []

    def columns(self, data, strip):
        h = self.h
        starts = []
        # Левый край повторяется, а непосредственно перед ним есть просвет.
        left, right = np.sort(self.l[data]), np.sort(self.r[data])
        for g in group(data, self.l.__getitem__, .46*h):
            if len(g) < 2:
                continue
            x = median(self.l[g])
            before = left.searchsorted(x-.46*h)
            crosses = before - right.searchsorted(x-.30*h, side='right')
            close = before - right.searchsorted(x-.59*h, side='right')
            if crosses <= .24*len(g) and close <= .46*len(g):
                starts.append((x, len(g)))
        if not starts or starts[0][0] > left[0]+h:
            starts.insert(0, (left[0], 1))
        kept = []
        for x, n in starts:
            if kept and x-kept[-1][0] < 1.8*h:
                if n > kept[-1][1]:
                    kept[-1] = (x, n)
            else:
                kept.append((x, n))
        large = max(n for x, n in kept)
        kept = [x for x, n in kept if n >= .29*large or x == kept[0][0]]
        if len(strip) > len(kept) and len(data) < 6*len(strip):
            bounds = []
            prev = left[0]-.38*h
            for x in strip[:-1]:
                prev = 2*x-prev
                bounds.append(prev)
            for i, c in enumerate(strip[1:]):
                near = [x for x, n in starts if abs(bounds[i]-x) < h and x < c]
                if near:
                    bounds[i] = min(near)-.38*h
            return bounds
        return [x-.38*h for x in kept[1:]]

    def rowcuts(self, columns):
        # Внутри многострочной клетки интервал меньше, чем между записями.
        # У плотной формы шаг записей бывает всего в один кегль.
        # Если одновременно начинаются обе колонки, это новая запись.
        restart = set()
        if len(columns) == 2:
            col = {i: k for k, ids in columns.items() for i in ids}
            for line in group(col, self.y.__getitem__, .53*self.h):
                if len({col[i] for i in line}) == 2:
                    restart.update(line)
        runs = []
        for ids in columns.values():
            lines = group(ids, self.y.__getitem__, .53*self.h)
            chunks = []
            for line in lines:
                y = median(self.y[line])
                if not chunks or line[0] in restart or y-chunks[-1][-1] > 1.38*self.h:
                    chunks.append([])
                chunks[-1].append(y)
            runs.extend((g[0], g[-1]) for g in chunks)
        bands = group(runs, lambda z: sum(z)/2, .74*self.h)
        return [(max(t[1] for t in a)+min(t[0] for t in b))/2 for a, b in zip(bands, bands[1:])]

    def parts(self, ids):
        # Объединяем пробелы внутри исходной строки, но не чужие слова
        # и не интервалы соседних строк или блоков.
        out = []
        for line in group(ids, self.y.__getitem__, self.h*.53):
            for i in sorted(line, key=self.x.__getitem__):
                a, b = self.bounds[i]
                if out and out[-1][1] <= a and not self.text[out[-1][1]:a].strip(" "):
                    out[-1] = (out[-1][0], b)
                else:
                    out.append((a, b))
        return out

    def form_header(self, matrix, start=0, depth=3, wanted=FORM_TYPES, lookup=None, raw=False):
        """Ищем нижнюю границу многострочной шапки по первой записи."""
        lookup = lookup or (lambda h: form_heading(h) or semantic(h))
        # Просветы записи заданы краями строк без поправки на наклон. С raw слова шапки
        # берутся в тех же координатах, иначе на странице с отступами столбцы сдвигаются.
        place = self.cx if raw else self.x
        for j, row in enumerate(matrix[start:], start):
            if j == start or len(row) < 2 or not any(re.search(r"\d", a.value) for a in row):
                continue
            if row[-1].center-row[0].center < .18*self.width:
                continue
            # Просветы первой записи отделяют подписи даже при отсутствии
            # общей базовой линии у заголовков соседних столбцов.
            cuts = [(a.right+b.x)/2 for a, b in zip(row, row[1:])]
            # Сначала прежний поиск по трём строкам, затем глубокая шапка.
            for deep in ((False, True) if depth > 3 else (False,)):
                labels = [[] for _ in row]
                below = row
                best = None
                for prev in reversed(matrix[max(start, j-(depth if deep else 3)):j]):
                    # Глубокую шапку ограничивает шаг её строк, обычную — общая высота.
                    far = (below[0].y-prev[0].y > 1.7*self.h if deep
                           else row[0].y-prev[0].y > 4.5*self.h)
                    if (far or any(a.height > 2*self.h or a.right-a.x > .65*self.width
                                   or re.search(r"[:=\d]", a.value) for a in prev)):
                        break
                    below = prev
                    for a in prev:
                        for i in self.by_line[a.start]:
                            labels[bisect_right(cuts, place[i])].append(i)
                    headers = [" ".join(self.text[a:b] for a, b in self.parts(ids)) for ids in labels]
                    kinds = [lookup(h) for h in headers]
                    known = sum(bool(k) for k in kinds)
                    if known >= 2 and wanted.intersection(kinds):
                        if not deep:
                            return j, headers, cuts
                        # Верхняя строка глубокой шапки может назвать документ для всей группы.
                        if not best or known >= best[0]:
                            best = known, headers
                if best:
                    return j, best[1], cuts

    def form_cells(self, matrix, every=False):
        # Для анкеты с подписями слева не распространяем тип на всю строку.
        for row in matrix:
            if len(row) == 2 and row[0].right < row[1].x:
                kind = form_heading(row[0].value)
                if kind in {"ДАТА_РОЖДЕНИЯ", "ПАСПОРТ_СЕРИЯ", "ПАСПОРТ_КЕМ_ВЫДАН"}:
                    yield kind, [row[1].bounds]

        # С PII_TABLE_FORM разбираем все таблицы страницы и шапки до восьми строк.
        self.form_columns = []
        start = 0
        while found := self.form_header(matrix, start, 8 if every else 3):
            j, headers, cuts = found
            values = [[] for _ in headers]
            entries = []
            start = len(matrix)
            for n, row in enumerate(matrix[j:], j):
                if len(row) < 2 or row[0].y-matrix[n-1][0].y > 3*self.h:
                    start = max(n, j+1)
                    break
                for a in row:
                    col = bisect_right(cuts, a.center)
                    values[col].append(a.value)
                    entries.append((col, a))
            self.form_columns += [(h, [a for c, a in entries if c == col]) for col, h in enumerate(headers)]
            kinds = column_types(headers, values, form=True)
            if kinds:
                passports = {i for i, h in enumerate(headers) if document(set(tokens(h))) == "ПАСПОРТ"}
                for col, a in entries:
                    kind = kinds[col]
                    # Общая подпись паспорта может пересекать границу с органом выдачи.
                    pair = re.fullmatch(r"(\d{2}[ -]?\d{2})[ №-]+(\d{6})", a.value)
                    if every and not pair:
                        # OCR иногда приклеивает к паре слово из соседнего столбца.
                        pair = re.search(r"(?<![\d./-])(\d{2}[ -]?\d{2})[ №-]+(\d{6})$", a.value)
                    if pair and passports.intersection((col-1, col, col+1)):
                        # Проверяем части независимо, как в двух соседних ячейках.
                        yield "ПАСПОРТ_СЕРИЯ", [(a.start+pair.start(1), a.start+pair.end(1))]
                        yield "ПАСПОРТ_НОМЕР", [(a.start+pair.start(2), a.start+pair.end(2))]
                    elif kind in FORM_TYPES:
                        yield kind, [a.bounds]
            if not every:
                break

    def staff_cells(self, matrix):
        """Столбец должности под многострочной шапкой, например в перечне вакансий.

        Зарплату этот проход не добавляет: у заказчика она размечается вместе с валютой,
        а в таких таблицах единицы стоят только в шапке.
        """
        start = 0
        while found := self.form_header(matrix, start, 8, STAFF_TYPES, forms.staff_heading, raw=True):
            j, headers, cuts = found
            kinds = [forms.staff_heading(h) for h in headers]
            start = len(matrix)
            values = defaultdict(list)
            for n, row in enumerate(matrix[j:], j):
                if len(row) < 2 or row[0].y-matrix[n-1][0].y > 3*self.h:
                    start = max(n, j+1)
                    break
                columns = defaultdict(list)
                for a in row:
                    ids = self.by_line[a.start]
                    if not ids:
                        continue
                    # Длинное название заходит за просвет первой записи, поэтому столбец задаёт
                    # начало фрагмента. Число из следующей графы, приклеенное OCR, отделяем.
                    home = bisect_right(cuts, self.cx[ids[0]])
                    keep = len(ids)
                    while keep > 1 and bisect_right(cuts, self.cx[ids[keep-1]]) > home and re.fullmatch(
                            r"[\d.,/–—-]+", self.word(ids[keep-1])):
                        keep -= 1
                    columns[home] += ids[:keep]
                    for i in ids[keep:]:
                        columns[bisect_right(cuts, self.cx[i])].append(i)
                for col, ids in columns.items():
                    values[col].append(self.parts(ids))
            # Анкета с подписями слева похожа на таблицу из двух столбцов. В таблице записей
            # столбцов больше, а среди значений нет подписей других полей.
            if len(headers) < 3:
                continue
            for col, cells in values.items():
                texts = [" ".join(self.text[a:b] for a, b in parts) for parts in cells]
                if kinds[col] not in STAFF_TYPES or any(form_heading(v) or semantic(v) for v in texts):
                    continue
                for parts, value in zip(cells, texts):
                    if len(parts) == 1 and forms.JOB.fullmatch(value):
                        yield kinds[col], parts[0]

    def cells(self, matrix):
        # Формы могут повторять шапку перед каждой записью. Каждая
        # такая полоса задаёт начало новой области той же сетки.
        anchors = [j for j, row in enumerate(matrix[:-1])
                   if len(row) >= 2 and all(heading(a.value) for a in row)
                   and not any(a.value.endswith(":") for a in row)]
        if not anchors:
            # Нет строки подписей вообще: нужны самостоятельные форматы
            # в разных столбцах, затем их ещё проверит голосование.
            if sum(bool(shape(a.value)) for a in matrix[0]) >= 2:
                self.ids = np.argsort(self.y).tolist()
                top = self.y[self.ids[0]]
                yield from self.grid(top, top, [])
                return
            self.ids = self.region()
            yield from self.grid(*self.header())
            return
        for j, stop in zip(anchors, anchors[1:] + [len(matrix)]):
            band = matrix[j:stop]
            ids = []
            for n, row in enumerate(band):
                if n and (row[0].y-band[n-1][0].y > 4*self.h
                          or any(INLINE.match(a.value) or a.value.endswith(":") for a in row)
                          or any(a.x < band[0][0].center < band[0][-1].center < a.right for a in row)):
                    break
                ids.extend(i for a in row for i in self.by_line[a.start])
            if ids:
                self.ids = sorted(ids, key=self.y.__getitem__)
                end, start, strip = self.header()
                if not strip and (len(anchors) > 1 or len(band[0]) == 2):
                    end = start = self.y[self.ids[0]]+.7*self.h
                yield from self.grid(end, start, strip, band[0])

    def grid(self, end, start, strip, anchor=None):
        data = [i for i in self.ids if self.y[i] >= start]
        if not data:
            return
        cuts = self.columns(data, strip)
        heads = [i for i in self.ids if self.y[i] < end]
        # В короткой или почти пустой таблице используем просветы шапки.
        if anchor and not strip and len(cuts)+1 < len(anchor):
            cuts = [(a.right+b.x)/2 for a, b in zip(anchor, anchor[1:])]
        if not cuts:
            ordered = sorted(heads, key=self.l.__getitem__)
            cuts = [self.l[j]-.38*self.h for i, j in zip(ordered, ordered[1:])
                    if self.l[j]-self.r[i] > 1.8*self.h]
        if not cuts:
            return
        cols, labels = defaultdict(list), defaultdict(list)
        for i in data:
            cols[bisect_right(cuts, self.x[i])].append(i)
        for i in heads:
            labels[bisect_right(cuts, self.x[i])].append(i)
        rows = self.rowcuts(cols)
        bins = defaultdict(list)
        for col, ids in cols.items():
            for i in ids:
                bins[col, bisect_right(rows, self.y[i])].append(i)
        entries = {k: self.parts(g) for k, g in bins.items()}

        def value(parts):
            return " ".join(self.text[a:b] for a, b in parts)

        headers = [value(self.parts(labels[j])) for j in range(len(cuts)+1)]
        values = [[] for _ in headers]
        for (col, _), parts in entries.items():
            values[col].append(value(parts))
        kinds = column_types(headers, values)
        if kinds:
            yield None, [self.bounds[i] for i in self.ids if self.y[i] < start]
        for (col, row), parts in entries.items():
            if self.contexts is not None:
                label = value(entries.get((0, row), [])) if col else ""
                self.contexts.append((label, headers[col], kinds[col] if kinds else None, parts))
            if kinds and kinds[col]:
                yield kinds[col], parts
            elif len(parts) == 2 and len(bins[col, row]) == 2:
                # Нижняя строка общей шапки «Паспорт РФ» может оказаться
                # первой строкой данных. Не распространяем тип на весь столбец.
                if headers[col].casefold() == "геопозиция":
                    kind = "ГЕОЛОКАЦИЯ"
                elif (col and semantic(headers[col-1]) in {"ПАСПОРТ", "ПАСПОРТ_СЕРИЯ"}
                      and headers[col].casefold() in {"", "рф"}
                      and values[col][0].casefold() in {"№", "номер", "ном."}):
                    kind = "ПАСПОРТ_НОМЕР"
                else:
                    continue
                a, b = bins[col, row]
                if (.65*self.h < self.y[b]-self.y[a] <= 1.38*self.h
                        and abs(self.l[a]-self.l[b]) <= .4*self.h
                        and continued(kind, self.word(a), self.word(b))):
                    yield kind, parts


def bind(page):
    """Ищем подписи сбоку, затем заголовки столбцов и переносы. Храним интервалы в тексте страницы."""
    items = sorted(lines(page), key=lambda a: a.y)
    if len(items) < 2:
        return
    h = median(a.height for a in items)
    if h <= 0:
        return
    table = Table(page, items)
    if not table.bounds:
        return
    for item in items:
        item.y -= table.angle * item.center
    matrix = [sorted(row, key=lambda a: a.x) for row in group(items, lambda a: a.y, .65*h)]
    cells = []
    if len(items) >= 4:
        cells = list(side(matrix, h, table.contexts)) or list(table.cells(matrix))
    if not cells:
        cells = list(continued_fields(page, matrix, h))
    numbers = list(suggestions(page, cells)) if len(items) >= 4 else []
    form = os.getenv("PII_TABLE_FORM") == "1"
    if len(items) >= 4 and (form or os.getenv("PII_TABLE_HEADER") == "1"):
        # Дополняем исходную разметку, сохраняя привязки вне найденной таблицы.
        for cell in table.form_cells(matrix, form):
            if cell not in cells:
                cells.append(cell)
    extra = list(forms.fields(page.text, matrix, h, getattr(table, "form_columns", ()))) if form and len(items) >= 4 else []
    if os.getenv("PII_OCR_REPAIR") == "1":
        extra += repair.fields(page.text, items, matrix, h, cells)
    if os.getenv("PII_PAGE_FIX") == "1" and len(items) >= 4:
        # Как и поля анкеты, эти находки только дополняют ответ на свободных местах.
        staff = [forms.span(a, b, kind) for kind, (a, b) in table.staff_cells(matrix)]
        extra += [s for s in staff if s not in extra]
    if cells or numbers or table.contexts or extra:
        page.text = PageText(page.text)
        if table.contexts:
            page.text.cell_contexts = table.contexts
        page.text.cells = cells
        page.text.number_candidates = numbers
        if extra:
            page.text.form_candidates = extra

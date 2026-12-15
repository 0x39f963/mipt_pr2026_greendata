"""Восстановление строк и порядка чтения по геометрии."""

from dataclasses import dataclass
from itertools import pairwise
from math import isfinite
from statistics import median

from pii.contracts import BBox, Glyph, Page
from pii.rules.identity import DATE, JOINT_CAPTION, YEAR_SUFFIX, valid_birth_date


@dataclass
class Fragment:
    text: str
    boxes: list[BBox | None]
    source: str
    center: float
    height: float
    left: float
    right: float
    space: bool = False
    ink: BBox | None = None  # Контур PDF для проверки видимости и маски перед OCR.


def _lines(parts):
    rows = []
    for item in sorted(parts, key=lambda p: p.center):
        if not rows or item.center - rows[-1][0].center > .45*min(item.height, rows[-1][0].height):
            rows.append([])
        rows[-1].append(item)
    for row in rows:
        line = []
        for part in sorted(row, key=lambda p: p.left):
            if line and part.left - line[-1].right > .8*max(part.height, line[-1].height):
                yield line
                line = []
            line.append(part)
        yield line


def _blocks(lines):
    # Сквозной вертикальный просвет отделяет колонки.
    block = []
    right = 0
    for line in sorted(lines, key=lambda line: line[0].left):
        if block and line[0].left - right > .65*line[0].height:
            yield sorted(block, key=lambda row: (row[0].center, row[0].left))
            block = []
        block.append(line)
        right = max(right, line[-1].right)
    if block:
        yield sorted(block, key=lambda row: (row[0].center, row[0].left))


def _sections(lines, grid):
    if grid:
        yield sorted(lines, key=lambda line: (round(line[0].center), line[0].left))
        return
    # Заголовок над просветом между колонками образует отдельную секцию.
    section = []
    for i, line in enumerate(lines):
        if i+2 < len(lines):
            a, b = lines[i+1:i+3]
            if (line[0].center < a[0].center and
                    abs(a[0].center-b[0].center) < .45*a[0].height and
                    line[0].left < a[-1].right < b[0].left < line[-1].right):
                yield from _blocks(section)
                yield [line]
                section = []
                continue
        section.append(line)
    yield from _blocks(section)


def _space(prev, part):
    threshold = .13 if part.source == prev.source == 'pdf' else .15
    return part.space or part.left - prev.right > threshold * min(prev.height, part.height)


def _line_text(line):
    return line[0].text + ''.join((' ' if _space(a, b) else '') + b.text
                                  for a, b in pairwise(line))


def _birth_neighbors(lines):
    # До сортировки блоков соседство по X известно. Запоминаем только пары,
    # у которых правая дата чуть выше подписи и может уйти перед ней.
    for left, right in pairwise(lines):
        h = min(left[-1].height, right[0].height)
        if not (0 < left[0].center - right[0].center <= .25*h
                and 0 < right[0].left - left[-1].right <= 2.5*h):
            continue
        if not JOINT_CAPTION.fullmatch(_line_text(left)):
            continue
        value = _line_text(right).strip()
        day = DATE.match(value)
        if not day or not valid_birth_date(day):
            continue
        if day.end() == len(value) or YEAR_SUFFIX.fullmatch(value, day.end()):
            yield id(right), left


def compose(number, width, height, parts, grid=False):
    # Для добавленных пробелов и переносов ставим None. Так индекс символа остается индексом его рамки.
    chars, glyphs = [], []
    line_id = 0
    lines = list(_lines(parts))
    neighbors = dict(_birth_neighbors(lines))
    for block_id, block in enumerate(_sections(lines, grid)):
        # Меняем местами только соседей в том же блоке. У каждого остаётся
        # отдельная строка с исходными рамками и источниками символов.
        if neighbors:
            for i in range(1, len(block)):
                if neighbors.get(id(block[i-1])) is block[i]:
                    block[i-1], block[i] = block[i], block[i-1]
        for line in block:
            if chars:
                chars.append('\n')
                glyphs.append(None)
            prev = None
            for p in line:
                if prev and _space(prev, p):
                    chars.append(' ')
                    glyphs.append(None)
                chars.append(p.text)
                glyphs.extend(Glyph(b, line_id, block_id, p.source) if b else None
                              for b in p.boxes)
                prev = p
            line_id += 1
    return Page(number, width, height, ''.join(chars), glyphs)


def from_ocr(lines, width, height):
    for text, boxes in lines:
        start = 0
        for row in text.splitlines(keepends=True):
            end = start + len(row)
            yield from _ocr_row(row, boxes[start:end], width, height)
            start = end


def _ocr_row(text, boxes, width, height):
    boxes = [clip(b, width, height) if b else None for b in boxes]
    ink = [b for b in boxes if b]
    if not ink:
        return
    a = len(text) - len(text.lstrip())
    z = len(text.rstrip())
    yield Fragment(text[a:z], boxes[a:z], 'ocr',
                   median((b[1]+b[3])/2 for b in ink),
                   max(b[3] for b in ink)-min(b[1] for b in ink),
                   min(b[0] for b in ink), max(b[2] for b in ink))


def clip(box, width, height):
    if not all(map(isfinite, box)):
        return None
    l, t, r, b = box
    l, t, r, b = max(0, l), max(0, t), min(width, r), min(height, b)
    if l < r and t < b:
        return l, t, r, b

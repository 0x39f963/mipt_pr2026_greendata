"""Оценка кегля и базовой линии по видимым буквам распознанной строки."""

from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass, field
from itertools import pairwise
from math import ceil, radians, tan
from statistics import median
from typing import NamedTuple

import cv2
import numpy as np

from pii.contracts import Glyph, Page
from .layout import clip


ASCENT, DESCENT = .905, .212
CAP_HEIGHT, X_HEIGHT, TAIL = .716, .52, .21
MAX_SLOPE = tan(radians(2))

# Подъём, спуск, высота прописной, шаг табличных цифр в долях кегля.
FONTS = {
    'Arial': (.906, .212, .716, .556),
    'Liberation Sans': (.906, .212, .688, .556),
    'Times New Roman': (.892, .217, .663, .500),
    'Calibri': (.750, .250, .632, .507),
    'Tahoma': (1.001, .207, .727, .546),
    'Verdana': (1.006, .210, .727, .636),
    'Courier New': (.833, .301, .571, .600),
    'Segoe UI': (1.080, .251, .701, .539),
}


class FontMetrics(NamedTuple):
    family: str
    ascent: float
    descent: float
    confidence: float


@dataclass
class _Features:
    digits: list[tuple[float, int]] = field(default_factory=list)
    ones: list[tuple[float, float, int]] = field(default_factory=list)
    letters: list[tuple[float, int, int]] = field(default_factory=list)
    caps: list[int] = field(default_factory=list)
    serifs: list[float] = field(default_factory=list)
    terminals: list[float] = field(default_factory=list)
    diagonals: list[float] = field(default_factory=list)

    def add(self, ch, mid, x, y, w, h, mask):
        if h < 7 or w < 2 or w > 1.3*h:
            return
        if ch.isdigit():
            self.digits.append((mid, h))
            if ch == '1' and .2*h < w < .8*h:
                # У единицы хорошо видны и нижняя засечка, и длина
                # наклонного штриха. Пустая строка снизу возможна при наклоне.
                ink = mask[y:y+h, x:x+w]
                thickness = cv2.countNonZero(ink[h//2])/h
                if not .045 < thickness < .31:
                    return
                foot = max(cv2.countNonZero(ink[-1]), cv2.countNonZero(ink[-2]))
                flag = cv2.boundingRect(ink[:h//2, :max(1, w//3)])
                self.ones.append((foot/h, (flag[1]+flag[3])/h, w))
            elif ch in '2359':
                # У Arial и Liberation Sans концы дуг загнуты внутрь.
                # У Calibri и Segoe UI в этой части глифа обычно просвет.
                start = .2 if ch in '23' else .62
                a, b = y+round(start*h), y+round((start+.2)*h)
                tip = mask[a:b, x:x+max(1, round(.2*w))]
                self.terminals.append(cv2.countNonZero(tip)/tip.size)
                if ch == '2':
                    # У Segoe UI диагональ двойки раньше выходит к левому
                    # краю, чем у внешне очень похожей Noto Sans.
                    leg = mask[y+round(.62*h):y+round(.82*h), x:x+tip.shape[1]]
                    self.diagonals.append(cv2.countNonZero(leg)/leg.size)
        elif ch.isupper():
            self.caps.append(h)
        elif ch in 'аевиклмнопстх':
            self.letters.append((mid, h, w))
            if ch in 'инп':
                edge = max(cv2.countNonZero(mask[y+j, x:x+w]) for j in (0, 1, h-2, h-1))
                self.serifs.append(edge/w)


def _pitch(digits):
    # Длинные цепочки цифр дают субпиксельную точность даже при
    # округлённых границах глифов. Разрывы между словами исключаем.
    digits = sorted(digits)
    for (a, h), (b, _), (c, _), (d, k) in zip(digits, digits[1:], digits[2:], digits[3:]):
        step = (d-a)/3
        if (.55 < step/max(h, k) < 1.08 and
                max(b-a, c-b, d-c)-min(b-a, c-b, d-c) < .2*step+1):
            yield step


def _monospace(group, step):
    # Одинаковый шаг узких и широких букв, широкие строчные и низкая
    # прописная. Одного постоянного шага цифр недостаточно.
    letters = [(h, w) for f in group for _, h, w in f.letters]
    if len(letters) < 8 or median(w/h for h, w in letters) < .96:
        return
    gaps = [b-a for f in group for (a, *_), (b, *_) in pairwise(sorted(f.letters))]
    caps = [h for f in group for h in f.caps]
    cap = median(caps) if len(caps) >= 5 else None
    if cap and not .62 < median(h for h, _ in letters)/cap < .88:
        return
    if step is None:
        if not cap or len(gaps) < 15:
            return
        step = median(gaps)
        if not .93 < step/cap < 1.12:
            return
    errors = [abs(g/step-1) for g in gaps if g < 1.5*step]
    if len(errors) >= 5 and median(errors) < .10:
        return 'Courier New', step, .9


def _identify(group):
    """None — мало наблюдений, нулевая уверенность — есть противоречие."""
    steps = [s for f in group for s in _pitch(f.digits)]
    if len(steps) < 4:
        return _monospace(group, None)
    step = median(steps)
    height = median(h for f in group for _, h in f.digits)
    # При слипшихся цифрах ширина шага систематически завышена.
    if median(abs(s-step) for s in steps) > .07*step:
        return '', step, 0.
    ratio = step/height
    ones = [p for f in group for p in f.ones]
    if .845 < ratio < 1.03 and (len(ones) < 3 or median(p[0] for p in ones) > .49):
        return _monospace(group, step)
    if len(ones) < 3:
        return
    feet, flags, widths = zip(*ones)
    foot, flag, width = median(feet), median(flags), median(widths)/step
    if median(abs(v-foot) for v in feet) > .08:
        return '', step, 0.
    # Уверенность определяется числом наблюдений обоих признаков.
    confidence = min(1., len(ones)/6, len(steps)/8)
    tips = [v for f in group for v in f.terminals]
    curl = median(tips) if len(tips) >= 6 else None
    if foot < .255 and .65 < ratio < .82:
        legs = [v for f in group for v in f.diagonals]
        if (.15 < flag < .32 and (curl is None or curl < .12)
                and len(legs) >= 3 and median(legs) > .30):
            return 'Segoe UI', step, confidence
        if .34 < flag < .47:
            return 'Arial', step, confidence
    serifs = [v for f in group for v in f.serifs]
    serif = len(serifs) >= 4 and median(serifs) > .78
    if .28 < foot < .43 and (flag < .24 or serif) and .65 < ratio < .80:
        return 'Times New Roman', step, confidence
    if serif:
        return '', step, 0.
    if curl is not None and curl > .12 and foot > .54 and .72 < ratio < .86 and height > 13:
        return 'Liberation Sans', step, confidence
    # На мелком кегле округление ширины на полпикселя заметно меняет
    # отношение к шагу. Расширяем допуск лишь при открытых концах дуг.
    narrow = height <= 12 and curl is not None and curl < .12
    if (.495 < foot < .625 and .245 < flag < .38 and .68 < ratio < .84
            and .685 < width < (.85 if narrow else .785)):
        return 'Calibri', step, confidence
    if .40 < foot < .51 and .19 < flag < .32 and .64 < ratio < .75:
        return 'Tahoma', step, confidence
    if .47 < foot < .55 and .24 < flag < .34 and .79 < ratio < .87:
        return 'Verdana', step, confidence
    return '', step, 0.


def _default_metrics(em):
    return FontMetrics('', ASCENT*em, DESCENT*em, 0.)


def _metrics(em, style):
    """Вертикальные размеры в пикселях от базовой линии и уверенность 0..1."""
    if not style or style[2] < .5:
        return _default_metrics(em)
    family, step, confidence = style
    up, down, cap, advance = FONTS[family]
    size = step/advance
    if not .82 < size*cap/(em*CAP_HEIGHT) < 1.18:
        return _default_metrics(em)
    # Округление метрик вверх и внешней границы растра добавляет
    # около пикселя. Низ контура уже немного ниже базовой линии.
    return FontMetrics(family, up*size+1.2, down*size+.4, confidence)


def _samples(gray, chars, left, right, features=None):
    """Для каждой связной компоненты находим ближайшую букву OCR."""
    h = median(b-t for _, (_, t, _, b) in chars)
    if h < 5:
        return
    top = max(0, int(min(t for _, (_, t, _, _) in chars) - .2*h))
    bottom = ceil(max(b for _, (_, _, _, b) in chars) + .2*h)
    roi = gray[top:bottom, left:right]
    if not roi.size:
        return
    _, mask = cv2.threshold(roi, 0, 255, cv2.THRESH_BINARY_INV | cv2.THRESH_OTSU)
    if cv2.countNonZero(mask) > mask.size / 2:
        mask = cv2.bitwise_not(mask)
    centers = [(l+r)/2 for _, (l, _, r, _) in chars]
    # Отбрасываем точки, линии таблиц и фрагменты соседних строк.
    stats = cv2.connectedComponentsWithStats(mask)[2][1:]
    keep = (stats[:, 3] >= .25*h) & (stats[:, 3] <= 1.2*h) & (stats[:, 2] <= 2*h)
    for x, y, w, height, _ in stats[keep].tolist():
        mid = left + x + w/2
        j = bisect_left(centers, mid)
        if j and (j == len(chars) or mid-centers[j-1] < centers[j]-mid):
            j -= 1
        ch, (l, t, r, b) = chars[j]
        if not (l-1 <= mid <= r+1 and abs(top+y+height/2-(t+b)/2) < .45*h):
            continue
        if not ch.isalnum():
            continue
        if features is not None:
            features.add(ch, mid, x, y, w, height, mask)
        tall = ch.isupper() or ch.isdigit() or ch in 'бфbdfhklt'
        tail = TAIL if ch in 'руфцщдgjpqy' else 0
        em = height / ((CAP_HEIGHT if tall else X_HEIGHT) + tail)
        yield mid, top+y+height, em, tail


def _fit(samples):
    if not samples:
        return
    # Медиана устойчива к слипшимся буквам и ошибкам регистра OCR.
    em = median(s[2] for s in samples)
    points = [(x, bottom-tail*em) for x, bottom, size, tail in samples
              if .7*em <= size <= 1.3*em]
    if not points:
        return
    # Наклон по удалённым друг от друга точкам меньше зависит от
    # округления до пикселя. Сравниваем половины строки за линейное время.
    points.sort()
    half = len(points)//2
    slopes = [(b-a)/(v-u) for (u, a), (v, b) in zip(points, points[half:])
              if v-u > em]
    slope = max(-MAX_SLOPE, min(MAX_SLOPE, median(slopes))) if slopes else 0.
    base = median(y-slope*x for x, y in points)
    return em, slope, base


def fit_ocr_lines(page: Page, pixels, *, before_refinement=None):
    """Сначала даем таблицам рамки с общей высотой строки. Затем уточняем высоту для ответа."""
    lines = defaultdict(list)
    for i, g in enumerate(page.glyphs):
        if g and g.source == 'ocr':
            lines[g.block_id, g.line_id].append(i)
    if not lines:
        if before_refinement is not None:
            before_refinement(page)
        return
    gray = cv2.cvtColor(pixels, cv2.COLOR_BGR2GRAY) if pixels.ndim == 3 else pixels
    measured = []
    blocks = defaultdict(list)
    for indices in sorted(lines.values(), key=lambda ids: page.glyphs[ids[0]].bbox[1]):
        chars = [(page.text[i], page.glyphs[i].bbox) for i in indices]
        chars.sort(key=lambda p: p[1][0]+p[1][2])
        left = max(0, int(min(box[0] for _, box in chars)))
        right = min(page.width, ceil(max(box[2] for _, box in chars)))
        if right <= left:
            continue
        features = _Features()
        metrics = _fit(list(_samples(gray, chars, left, right, features)))
        if not metrics:
            continue
        block = page.glyphs[indices[0]].block_id
        blocks[block].append(features)
        measured.append((indices, left, right, metrics, features, block))

    styles = {key: _identify(group) for key, group in blocks.items()}
    common = _identify([f for group in blocks.values() for f in group]) if len(blocks) > 1 else None
    layout, fitted = [], []
    for indices, left, right, metrics, features, block in measured:
        # Короткой строке помогаем сначала её колонкой, затем страницей.
        # Противоречивые наблюдения не заменяем чужими метриками.
        local = _identify([features]) if len(blocks[block]) > 1 else None
        style = local or styles[block] or common
        em, slope, base = metrics
        line = indices, left, right, em, slope, base
        layout.append((line, _default_metrics(em)))
        fitted.append((line, _metrics(em, style)))

    if before_refinement is not None:
        # Допуски таблицы зависят от высот и центров слов. Оба прохода
        # используют одни измерения, но независимо учитывают соседние строки.
        original = page.glyphs.copy() if layout != fitted else None
        _apply_boxes(page, layout)
        before_refinement(page)
        if original is None:
            return
        page.glyphs = original
    _apply_boxes(page, fitted)


def _apply_boxes(page, lines):
    # Предыдущая строка в каждой колонке пикселей. Сравниваем границы
    # в одной и той же точке x, чтобы сохранить наклон длинных строк.
    previous = np.full(page.width+1, -np.inf)
    for (indices, left, right, em, slope, base), font in lines:
        baseline = base+slope*np.arange(left, right+1)
        above = previous[left:right+1]
        # Если оценка кегля завышена, сокращаем только свободное поле
        # над прописными буквами. Не отрезаем сами буквы и хвостики.
        room = float((baseline-above).min())
        ascent = min(font.ascent, max(CAP_HEIGHT*em, room))
        above[:] = baseline+font.descent
        for i in indices:
            g = page.glyphs[i]
            l, _, r, _ = g.bbox
            y1, y2 = sorted((base+slope*l, base+slope*r))
            box = clip((l, y1-ascent, r, y2+font.descent), page.width, page.height)
            if box:
                page.glyphs[i] = Glyph(box, g.line_id, g.block_id, g.source)

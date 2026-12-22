"""Постраничное чтение PDF и растровых изображений."""

import os
import sys
import warnings
from contextlib import closing
from ctypes import c_double, c_float, c_uint
from math import atan2, ceil, isfinite, nextafter, pi
from pathlib import Path
from typing import Iterator
from unicodedata import category

import pypdfium2 as pdf
import pypdfium2.raw as raw

from pii.contracts import Glyph, Page, ResourceLoadError
from .layout import Fragment, clip, compose, from_ocr
from .line_metrics import ASCENT, DESCENT, fit_ocr_lines
from .ocr import OCR
from .raster import read_image, ratio
from .rotation import read_oriented
from .tables import PageText, bind

# Исключаем лишний пиксель при округлении вверх в рендере PDFium.
SCALE = nextafter(150 / 72, 0)
_DESKEW_TRUE = frozenset({'1', 'true', 'yes', 'on'})


def deskew_enabled() -> bool:
    """Единая проверка флага PII_DESKEW (по умолчанию выключен)."""
    raw_val = os.environ.get('PII_DESKEW')
    return raw_val is not None and raw_val.strip().lower() in _DESKEW_TRUE


def _attach_reading_glyphs(page: Page, boxes) -> None:
    """Сохраняет координаты чтения для правил адреса при повороте/выравнивании страницы."""
    text = page.text
    if isinstance(text, PageText):
        text.reading_glyphs = boxes
        return
    wrapped = PageText(text)
    wrapped.reading_glyphs = boxes
    page.text = wrapped


def _turn(box, width, height, angle):
    l, t, r, b = box
    if angle == 90:
        return height-b, l, height-t, r
    if angle == 180:
        return width-r, height-b, width-l, height-t
    if angle == 270:
        return t, width-r, b, width-l
    return box


def _font_metrics(obj):
    font = raw.FPDFTextObj_GetFont(obj)
    up, down = c_float(), c_float()
    if (font and raw.FPDFFont_GetAscent(font, 1, up)
            and raw.FPDFFont_GetDescent(font, 1, down)
            and 0 < up.value <= 2 and -1 <= down.value < 0):
        return up.value, -down.value
    return ASCENT, DESCENT


def _font_box(layer, i, obj, matrix, bounds):
    # В PDF начало символа лежит на базовой линии. Кегль ещё не
    # масштабирован матрицей текста. Сохраняем ширину контура вдоль строки.
    x, y = c_double(), c_double()
    size = raw.FPDFText_GetFontSize(layer, i)
    if not (isfinite(size) and size > 0 and raw.FPDFText_GetCharOrigin(layer, i, x, y)):
        return bounds
    a, b, c, d = matrix.a, matrix.b, matrix.c, matrix.d
    vertical = abs(b) > abs(a)
    if vertical:
        x, y, a, b, c, d = y, x, b, a, d, c
    if not a:
        return bounds
    l, t, r, u = bounds
    start, end = (t, u) if vertical else (l, r)
    slope = b/a
    base = y.value + (start-x.value)*slope
    last = base + (end-start)*slope
    em = size*(d-c*slope)
    if not em or not all(map(isfinite, (base, last, em))):
        return bounds
    ascent, descent = _font_metrics(obj)
    low, high = sorted((-descent*em, ascent*em))
    low += min(base, last)
    high += max(base, last)
    return (low, t, high, u) if vertical else (l, low, r, high)


def _native(layer, bbox, width, height, scale):
    left, _, _, top = bbox
    parts = []
    bad = 0
    space = False
    angle = None
    check_contrast = False

    def project(bounds):
        l, b, r, t = bounds
        return _turn(((l-left)*scale, (top-t)*scale, (r-left)*scale, (top-b)*scale),
                     width, height, angle)

    count = layer.count_chars()
    if count > 200_000:
        raise OverflowError
    for i in range(count):
        code = raw.FPDFText_GetUnicode(layer, i)
        ch = chr(code) if code <= 0x10ffff else '\ufffd'
        if ch.isspace():
            space = ch == ' ' and not raw.FPDFText_IsGenerated(layer, i)
            continue
        if category(ch).startswith('C') or ch == '\ufffd':
            bad += 1
            continue
        obj = raw.FPDFText_GetTextObject(layer, i)
        if not obj:
            continue
        mode = raw.FPDFTextObj_GetTextRenderMode(obj)
        if mode in (raw.FPDF_TEXTRENDERMODE_INVISIBLE, raw.FPDF_TEXTRENDERMODE_CLIP):
            continue
        if mode in (raw.FPDF_TEXTRENDERMODE_FILL, raw.FPDF_TEXTRENDERMODE_FILL_CLIP):
            red, green, blue, alpha = (c_uint() for _ in range(4))
            if raw.FPDFText_GetFillColor(layer, i, red, green, blue, alpha):
                check_contrast |= min(red.value, green.value, blue.value) == 255
                if not alpha.value:
                    continue
        # Убираем поворот текста до сортировки. Размер ячейки уже учитывает матрицу.
        matrix = raw.FS_MATRIX()
        raw.FPDFText_GetMatrix(layer, i, matrix)
        if angle is None:
            angle = round(atan2(matrix.b, matrix.a)*2/pi)*90 % 360
        w, h = (height, width) if angle % 180 else (width, height)
        bounds = layer.get_charbox(i)
        ink = clip(project(bounds), w, h)
        if ink:
            box = clip(project(_font_box(layer, i, obj, matrix, bounds)), w, h) or ink
            l, t, r, b = project(layer.get_charbox(i, loose=True))
            if b <= t or r <= l:
                l, t, r, b = ink
            parts.append(Fragment(ch, [box], 'pdf', (t+b)/2, b-t, l, r, space, ink))
        space = False
    return (parts, angle or 0, check_contrast) if bad <= len(parts)*.1 else ([], 0, False)


def _grid(page):
    # Сетка содержит пересекающиеся горизонтальные и вертикальные отрезки.
    horizontal, vertical = [], []
    for obj in page.get_objects(filter=[raw.FPDF_PAGEOBJ_PATH]):
        if len(horizontal) + len(vertical) >= 1000:
            break
        previous = None
        matrix = obj.get_matrix()
        for i in range(raw.FPDFPath_CountSegments(obj)):
            segment = raw.FPDFPath_GetPathSegment(obj, i)
            x, y = c_float(), c_float()
            if not raw.FPDFPathSegment_GetPoint(segment, x, y):
                continue
            a, b = matrix.on_point(x.value, y.value)
            if previous and raw.FPDFPathSegment_GetType(segment) == raw.FPDF_SEGMENT_LINETO:
                u, v = previous
                if abs(a-u) < .1 and abs(b-v) > 10:
                    vertical.append((a, min(b,v), max(b,v)))
                if abs(b-v) < .1 and abs(a-u) > 10:
                    horizontal.append((b, min(a,u), max(a,u)))
            previous = a, b
            if len(horizontal) + len(vertical) >= 1000:
                break
    # Соседние ячейки могут быть нарисованы отдельными прямоугольниками.
    vertical_joints = {(x, t) for x, t, _ in vertical} & {(x, b) for x, _, b in vertical}
    horizontal_joints = {(l, y) for y, l, _ in horizontal} & {(r, y) for y, _, r in horizontal}
    return bool(vertical_joints & horizontal_joints) or any(
        l < x < r and t < y < b for y, l, r in horizontal for x, t, b in vertical)


def _orient(page, orientation, angle=0):
    # В обратном порядке снимаем дополнительный поворот и преобразование EXIF.
    if not angle and orientation not in range(2, 9):
        return page
    width, height = page.width, page.height
    if bool(angle % 180) != (orientation >= 5):
        page.width, page.height = page.height, page.width
        # Высота рамки страницы здесь не высота строки: поправка рамок OCR не применяется.
        page.axes_swapped = not page.axes_swapped
    for i, glyph in enumerate(page.glyphs):
        if glyph:
            l, t, r, b = _turn(glyph.bbox, width, height, -angle % 360)
            if orientation >= 5:
                l, t, r, b = t, l, b, r
            if orientation in (2, 3, 7, 8):
                l, r = page.width-r, page.width-l
            if orientation in (3, 4, 6, 7):
                t, b = page.height-b, page.height-t
            page.glyphs[i] = Glyph((l, t, r, b), glyph.line_id, glyph.block_id, glyph.source)
    return page


def _resize(page, w, h):
    if min(page.width, page.height, w, h) <= 0:
        return Page(page.page, 0, 0)
    if (page.width, page.height) != (w, h):
        sx, sy = w/page.width, h/page.height
        for i, g in enumerate(page.glyphs):
            if g:
                l, t, r, b = g.bbox
                # После обрезки у символа за пределами листа нет рамки.
                box = clip((l*sx, t*sy, r*sx, b*sy), w, h)
                page.glyphs[i] = Glyph(box, g.line_id, g.block_id, g.source) if box else None
        page.width, page.height = w, h
    return page


class PageReader:
    """Модели загружаются при первом вызове OCR и используются повторно."""

    def __init__(self, models_dir='models', size='small', use_gpu=False):
        if size not in ('small', 'medium'):
            raise ValueError('Размер модели должен быть small или medium')
        self.file_number = 0
        self.ocr = OCR(models_dir, size, use_gpu)
        self._reset_orientation()

    def preload(self):
        """Загружает обе модели OCR до начала обработки страниц."""
        if hasattr(self.ocr, 'preload'):
            self.ocr.preload()

    def _reset_orientation(self):
        self.last_orientation = dict(angle=0, reason='skipped', elapsed_ms=0, attempts=0)
        self.last_deskew = dict(angle=0.0, applied=False, reason='skipped', confidence=0.0, elapsed_ms=0.0)

    def _scan(self, number, pixels, orientation=1):
        image, lines, self.last_orientation = read_oriented(self.ocr, pixels)

        def build(img, ocr_lines):
            height, width = img.shape[:2]
            page = compose(number, width, height, from_ocr(ocr_lines, width, height))
            fit_ocr_lines(page, img, before_refinement=bind)
            return page

        result = None
        if deskew_enabled():
            from pii.pages.deskew import apply_deskew_page
            result, self.last_deskew = apply_deskew_page(self.ocr, image, lines, build)
        else:
            self.last_deskew = dict(angle=0.0, applied=False, reason='disabled', confidence=0.0, elapsed_ms=0.0)
        if result is None:
            result = build(image, lines)
            if self.last_orientation['angle'] or orientation in range(2, 9):
                _attach_reading_glyphs(result, [g.bbox if g is not None else None for g in result.glyphs])
        return _orient(result, orientation, self.last_orientation['angle'])

    def read_pages(self, path: str) -> Iterator[Page]:
        self.file_number += 1
        # Номера страниц начинаются заново в каждом документе.
        self.partial_ocr_page = None
        self._reset_orientation()
        index = self.file_number
        count, done = 1, 0
        try:
            if Path(path).suffix.lower() != '.pdf':
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    pixels, orientation, w, h = read_image(path)
                    result = _resize(self._scan(0, pixels, orientation), w, h)
                yield result
                return
            with pdf.PdfDocument(str(path)) as doc:
                count = max(1, len(doc))
                for number in range(count):
                    self._reset_orientation()
                    try:
                        with closing(doc[number]) as page:
                            result = self._pdf(page, number)
                    except ResourceLoadError:
                        raise
                    except Exception as error:
                        print(type(error).__name__, index, file=sys.stderr)
                        result = Page(number, 0, 0)
                    done += 1
                    yield result
        except ResourceLoadError:
            raise
        except Exception as error:
            print(type(error).__name__, index, file=sys.stderr)
            for number in range(done, count):
                yield Page(number, 0, 0)

    def _pdf(self, page, number):
        rotation = page.get_rotation()
        bbox = page.get_bbox()
        w, h = bbox[2]-bbox[0], bbox[3]-bbox[1]
        full = ceil(w*SCALE), ceil(h*SCALE)
        if min(full) <= 0:
            raise ValueError
        scale = SCALE * ratio(*full)
        width, height = ceil(w*scale), ceil(h*scale)
        with closing(page.get_textpage()) as layer:
            parts, angle, check_contrast = _native(layer, bbox, width, height, scale)
            no_text = not layer.count_chars()
        if not parts:
            angle = rotation
        if angle % 180:
            width, height = height, width
            full = full[::-1]
        grid = bool(parts) and _grid(page)
        if check_contrast or not parts or any(page.get_objects(filter=[raw.FPDF_PAGEOBJ_IMAGE])):
            with closing(page.render(scale=scale, rotation=(angle-rotation)%360)) as bitmap:
                pixels = bitmap.to_numpy()
                height, width = pixels.shape[:2]
                if check_contrast:
                    # Белые буквы на тёмном фоне видимы, на белой странице нет.
                    def visible(part):
                        l, t, r, b = part.ink
                        region = pixels[int(t):ceil(b), int(l):ceil(r)]
                        return region.size and region.min() != region.max()

                    parts = [part for part in parts if visible(part)]
                for part in parts:
                    l, t, r, b = part.ink
                    pixels[max(0, int(t)-2):ceil(b)+2, max(0, int(l)-2):ceil(r)+2] = 255
                if pixels.min() != pixels.max():
                    # PDFium уже применил /Rotate. Не меняем ось смешанного PDF,
                    # в том числе скана с невидимым текстовым слоем.
                    if no_text and any(page.get_objects(filter=[raw.FPDF_PAGEOBJ_IMAGE])):
                        return _resize(self._scan(number, pixels), *full)
                    # Сбой чтения картинки не должен удалить текст, уже полученный из PDF.
                    try:
                        scanned = list(from_ocr(self.ocr(pixels), width, height))
                    except ResourceLoadError:
                        raise
                    except Exception as error:
                        if not parts:
                            raise
                        self.partial_ocr_page = number
                        print("OCR:", type(error).__name__, "file", self.file_number,
                              "page", number, file=sys.stderr)
                    else:
                        parts.extend(scanned)
                result = compose(number, width, height, parts, grid)
                fit_ocr_lines(result, pixels, before_refinement=bind)
        else:
            result = compose(number, width, height, parts, grid)
            bind(result)
        # Возвращаемся из уменьшенной копии в координаты PDF при 150 DPI, затем отменяем поворот.
        result = _resize(result, *full)
        return _orient(result, {0: 1, 90: 8, 180: 3, 270: 6}[(rotation-angle)%360])

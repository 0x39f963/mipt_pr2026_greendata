"""Уменьшение растров до распознавания."""

from math import sqrt

import cv2
import numpy as np
from PIL import Image, JpegImagePlugin, PngImagePlugin

MAX_PIXELS = 6_000_000
MAX_SIDE = 8192
MAX_INPUT_PIXELS = 200_000_000  # 600 МБ в памяти при чтении PNG


def ratio(w, h):
    return min(1., sqrt(MAX_PIXELS/(w*h)), MAX_SIDE/max(w, h))


def read_image(path):
    with open(path, 'rb', buffering=0) as stream:
        png = stream.read(8) == b'\x89PNG\r\n\x1a\n'
        stream.seek(0)
        # Сначала только заголовок, лимиты применяем до загрузки пикселей.
        opener = PngImagePlugin.PngImageFile if png else JpegImagePlugin.JpegImageFile
        with opener(stream) as image:
            w, h = image.size
            if w*h > MAX_INPUT_PIXELS or max(w, h) > 100_000:
                raise OverflowError
            scale = ratio(w, h)
            size = max(1, int(w*scale)), max(1, int(h*scale))
            # Тег EXIF 274 задает ориентацию. После чтения вернем рамки в координаты исходного файла.
            orientation = Image.Image.getexif(image).get(274, 1)
            # У 16-битной шкалы серого прямой перевод в RGB обрезает значения выше 255.
            if png and image.mode == 'I;16':
                image = image.point(lambda level: level / 257).convert('L')
            if not png:
                # JPEG умеет декодировать с шагом 2, 4 или 8.
                step = next((n for n in (1, 2, 4, 8) if scale*n >= 1), 8)
                image.draft('RGB', (max(1, w//step), max(1, h//step)))
                if image.width*image.height > 2*MAX_PIXELS:
                    raise OverflowError
            # PNG читается целиком, поэтому сразу уменьшаем, пока нет лишних копий.
            small = image.resize(size, Image.Resampling.BOX) if png and scale < 1 and image.mode != 'P' else image
            if small.has_transparency_data:
                rgba = small.convert('RGBA')
                rgb = Image.new('RGB', small.size, 'white')
                rgb.paste(rgba, mask=rgba.getchannel('A'))
            else:
                rgb = small if small.mode == 'RGB' else small.convert('RGB')
            if png and scale < 1 and rgb.size != size:  # палитровый PNG
                rgb = rgb.resize(size, Image.Resampling.BOX)
            if orientation in range(2, 9):
                rgb = rgb.transpose({2: Image.Transpose.FLIP_LEFT_RIGHT,
                    3: Image.Transpose.ROTATE_180, 4: Image.Transpose.FLIP_TOP_BOTTOM,
                    5: Image.Transpose.TRANSPOSE, 6: Image.Transpose.ROTATE_270,
                    7: Image.Transpose.TRANSVERSE, 8: Image.Transpose.ROTATE_90}[orientation])
            return cv2.cvtColor(np.asarray(rgb), cv2.COLOR_RGB2BGR), orientation, w, h

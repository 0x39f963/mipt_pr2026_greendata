"""Дополнительный поворот скана после EXIF или /Rotate, до разбора строк."""

from dataclasses import dataclass
import re
from time import perf_counter

import cv2

from pii.contracts import ResourceLoadError


_TURN = {90: cv2.ROTATE_90_CLOCKWISE, 180: cv2.ROTATE_180,
         270: cv2.ROTATE_90_COUNTERCLOCKWISE}
_TOKEN = re.compile(r'\w{3,}')
_WORD = re.compile(r'[а-яё]+|[a-z]+')
_ADDRESS = re.compile(r'@|://|\w\.\w')
_CYRILLIC = re.compile(r'[а-яё]{3,}', re.IGNORECASE)


def _words(text):
    for part in text.split():
        # Не дробим адреса и коды на псевдослова разной длины.
        if not _ADDRESS.search(part):
            for token in _TOKEN.findall(part):
                if token.isalpha():
                    yield token


def _readable(token):
    # Смешение алфавитов и регистра внутри слова часто выдаёт переворот.
    word = token.lower()
    return (bool(_WORD.fullmatch(word)) and (token.islower() or token.isupper() or token.istitle())
            and any(c in 'аеёиоуыэюяaeiouy' for c in word) and len(set(word)) >= 2)


@dataclass
class _Reading:
    horizontal: int = 0
    vertical: int = 0
    confidence: float = 0.
    words: int = 0
    readable: int = 0
    cyrillic: int = 0
    weak_lines: int = 0

    @property
    def fraction(self):
        return self.readable / max(1, self.words)

    @property
    def score(self):
        # При близкой уверенности OCR предпочтительнее поворот с большей долей читаемых слов.
        return self.confidence + .25*self.fraction

    @property
    def clear(self):
        return self.confidence >= .91 and (self.words < 2 or self.fraction >= .55
                                            or self.confidence >= .96)

    @property
    def doubtful(self):
        # OCR может восстановить правильные слова даже вверх ногами.
        # Одиночный сбой среди уверенных строк не повод перечитывать лист.
        return (self.confidence < .96 and self.cyrillic >= 5
                and self.weak_lines >= max(2, .2*(self.horizontal + self.vertical)))

    def confirms_turn(self, other):
        return (self.confidence >= max(.975, other.confidence + .05)
                and self.cyrillic >= max(5, .6*other.cyrillic)
                and self.fraction >= other.fraction)

    def suitable(self, original):
        # Несколько удачных слов не должны вытеснять целую таблицу.
        return (self.horizontal >= max(2, 4*self.vertical, .6*(original.horizontal + original.vertical))
                and self.confidence >= max(.84, original.confidence - .08)
                and self.readable >= max(2, .6*original.readable) and self.fraction >= .5)


def _measure(lines):
    result = _Reading()
    for text, boxes in lines:
        confidence = getattr(boxes, 'confidence', None)
        if confidence is None or not 0 <= confidence <= 1:
            continue
        l, t, r, b = boxes.raw_bbox
        w, h = r-l, b-t
        # Одиночные символы и почти квадратные ячейки не голосуют за ось.
        if min(w, h) <= 0 or max(w, h) < 2*min(w, h):
            continue
        if w > h:
            result.horizontal += 1
        else:
            result.vertical += 1
        result.confidence += confidence
        result.weak_lines += confidence < .93
        for word in _words(text):
            result.words += 1
            if confidence >= .80 and _readable(word):
                result.readable += 1
                if _CYRILLIC.fullmatch(word):
                    result.cyrillic += 1
    result.confidence /= max(1, result.horizontal + result.vertical)
    return result


def read_oriented(ocr, pixels):
    """Сохраняем первый результат и повторно не читаем выбранный вариант."""
    start = perf_counter()
    original = list(ocr(pixels))
    base = _measure(original)
    attempts = 1

    def finish(reason, angle=0, image=pixels, lines=original):
        return image, lines, dict(angle=angle, reason=reason, attempts=attempts,
                                  elapsed_ms=round((perf_counter()-start)*1000, 2))

    if base.vertical >= max(2, 4*base.horizontal):
        # RapidOCR обычно разворачивает вертикальные вырезки против часовой.
        # Это лишь подсказка для порядка проб, подтверждаем на всей странице.
        angles = (270, 90) if base.clear else (90, 270)
    elif base.horizontal >= max(2, 4*base.vertical):
        if not base.words or (base.clear and not base.doubtful):
            return finish('horizontal')
        angles = (180,)
    else:
        return finish('insufficient')

    best = None
    for angle in angles:
        try:
            image = cv2.rotate(pixels, _TURN[angle])
            attempts += 1
            lines = list(ocr(image))
        except ResourceLoadError:
            raise
        except Exception:
            # Ошибка необязательной пробы не должна терять исходный OCR.
            return finish('retry_failed')
        reading = _measure(lines)
        if not reading.suitable(base):
            continue
        if angle == 180:
            if base.clear:
                turn = reading.confirms_turn(base)
            else:
                turn = reading.confidence >= base.confidence + .05 and reading.score >= base.score + .10
            if turn:
                return finish('upside_down', angle, image, lines)
            break
        if best is None and reading.confidence >= .96:
            return finish('vertical', angle, image, lines)
        if best is not None and abs(reading.score - best[0].score) < .08:
            if not (reading.confirms_turn(best[0]) or best[0].confirms_turn(reading)):
                return finish('ambiguous')
        if best is None or reading.score > best[0].score:
            best = reading, angle, image, lines
    if best is not None:
        return finish('vertical', *best[1:])
    return finish('weak_gain')

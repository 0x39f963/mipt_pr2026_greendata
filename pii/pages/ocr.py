"""Распознавание PP-OCRv6 с координатами символов."""

from difflib import SequenceMatcher
import os
from pathlib import Path

import cv2
import numpy as np

from pii.contracts import BBox
from .layout import clip


def _engine(root, size, gpu):
    # При импорте среда пытается записать идентификатор в домашний каталог.
    os.environ.setdefault('ORT_DISABLE_TELEMETRY', '1')
    from rapidocr import RapidOCR

    def model(kind):
        path = Path(root) / f"PP-OCRv6_{size}_{kind}_onnx" / "inference.onnx"
        if not path.is_file():
            raise FileNotFoundError(path)
        return str(path)

    engine = RapidOCR(params={
        "Det.model_path": model("det"),
        "Rec.model_path": model("rec_cyrillic"),
        "EngineConfig.onnxruntime.use_cuda": gpu,
        "EngineConfig.onnxruntime.intra_op_num_threads": 4,
        "EngineConfig.onnxruntime.inter_op_num_threads": 1,
        "Global.log_level": "error",
        "Global.return_word_box": True,
        "Global.return_single_char_box": True,
        "Global.use_cls": False,
        "Det.box_thresh": 0.45,
        "Det.thresh": 0.2,
        "Det.unclip_ratio": 1.4,
        "Rec.rec_img_shape": [3, 48, 640],
    })
    rec = engine._load_rec_model()
    resize, decode = rec.resize_norm_img, rec.postprocess_op

    # Декодер должен учитывать ту же ширину с дополнением, что и вход сети.
    def ratio(value):
        return max(640 / 48, 1.5 * value)

    def postprocess(pred, words, wh_ratio_list=None, max_wh_ratio=1.0):
        return decode(pred, words, wh_ratio_list=wh_ratio_list,
                      max_wh_ratio=ratio(max_wh_ratio))

    rec.rec_image_shape = [3, 48, 48]
    rec.resize_norm_img = lambda image, value: resize(image, ratio(value))
    rec.postprocess_op = postprocess
    return engine


def bounds(points) -> BBox:
    x, y = np.asarray(points).T
    return float(x.min()), float(y.min()), float(x.max()), float(y.max())


def _align(text, quad, words):
    chars = [(w[0], bounds(w[2])) for w in words if w and w[2] is not None]
    visible = [(i, c) for i, c in enumerate(text) if not c.isspace()]
    boxes = [None] * len(text)
    # При пропуске знака соседние рамки не должны съехать. Сопоставляем совпавшие фрагменты.
    matcher = SequenceMatcher(None, [c for _, c in visible],
                              [c for c, _ in chars], autojunk=False)
    for a, b, n in matcher.get_matching_blocks():
        for j in range(n):
            boxes[visible[a+j][0]] = chars[b+j][1]
    x, y, r, d = bounds(quad)
    for i, _ in visible:
        if boxes[i] is None or boxes[i][2] <= boxes[i][0] or boxes[i][3] <= boxes[i][1]:
            # Декодер иногда пропускает знак пунктуации.
            step = (r-x) / len(text)
            boxes[i] = (x+i*step, y, x+(i+1)*step, d)
    return boxes


def refine(gray, boxes):
    # OCR может вывести рамку за край страницы. Обрезаем до поиска просветов.
    boxes = [clip(b, gray.shape[1], gray.shape[0]) if b else None for b in boxes]
    visible = [b for b in boxes if b]
    if not visible:
        return boxes
    h = np.median([b[3]-b[1] for b in visible])
    x = max(0, int(min(b[0] for b in visible) - h*.4))
    y = max(0, int(min(b[1] for b in visible) - h*.1))
    roi = gray[y:int(max(b[3] for b in visible)+h*.1)+1,
               x:int(max(b[2] for b in visible)+h*.4)+1]
    if not roi.size or h < 5 or roi.shape[0] > h*2:
        return boxes
    _, mask = cv2.threshold(roi, 0, 255, cv2.THRESH_BINARY_INV | cv2.THRESH_OTSU)
    if cv2.countNonZero(mask) > mask.size / 2:
        mask = cv2.bitwise_not(mask)
    density = np.count_nonzero(mask, axis=0)
    radius = round(.35*h)

    def cut(pos):
        # Ищем просвет между буквами рядом с границей декодера.
        center = pos-x
        start = max(0, round(center)-radius)
        end = min(len(density), round(center)+radius+1)
        dist = abs(np.arange(start, end) - center)
        return start + int(np.argmin(density[start:end] + 0.45*dist))

    result = []
    for box in boxes:
        if box is None:
            result.append(None)
            continue
        l, t, r, b = box
        a, z = cut(l), cut(r)
        if a >= z:
            result.append(box)
            continue
        left, _, width, height = cv2.boundingRect(mask[:, a:z])
        if width and height and width >= .2*(r-l):
            # Высота зависит от регистра и выносных элементов, сохраняем метрики строки.
            # Поля оценены на первых шести исходных страницах.
            x0 = x+a+left
            result.append((max(0., x0-.02*h), t+.10*(b-t),
                           min(gray.shape[1], x0+width+.03*h), b-.06*(b-t)))
        else:
            result.append(box)
    return result


class _Boxes(list):
    """Пара (текст, список рамок) проходит и через наблюдатель reader.ocr."""

    raw_bbox: BBox
    confidence: float | None


class OCR:
    def __init__(self, root, size, gpu):
        self.root, self.size, self.gpu = root, size, gpu
        self.engine = None

    def __call__(self, image, refine_edges=True):
        # На узких полосах детектор теряет строку у края. Начало координат сохраняем.
        height, width = image.shape[:2]
        if height < 150 and width > 3*height:
            image = cv2.copyMakeBorder(image, 0, 150-height, 0, 0,
                                       cv2.BORDER_CONSTANT, value=(255, 255, 255))
        try:
            if self.engine is None:
                self.engine = _engine(self.root, self.size, self.gpu)
            result = self.engine(image)
        except Exception:
            if not self.gpu:
                raise
            # Повторяем чтение на CPU и сохраняем этот режим для следующих страниц.
            self.gpu = False
            self.engine = None
            self.engine = _engine(self.root, self.size, False)
            result = self.engine(image)
        gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY) if refine_edges else None
        scores = getattr(result, 'scores', None)
        for i, text in enumerate(result.txts or ()):
            quad = result.boxes[i]
            words = result.word_results[i] if result.word_results else ()
            boxes = _align(text, quad, words or ())
            chars = _Boxes(refine(gray, boxes) if refine_edges else boxes)
            # RapidOCR может развернуть вырезанное слово до декодирования.
            # Ось строки надёжнее определять по рамке детектора.
            chars.raw_bbox = bounds(quad)
            chars.confidence = float(scores[i]) if scores is not None else None
            yield text, chars

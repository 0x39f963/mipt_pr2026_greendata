"""Распознавание PP-OCRv6 с координатами символов."""

from contextlib import redirect_stdout
from difflib import SequenceMatcher
import io
import os
from pathlib import Path

import cv2
import numpy as np

from pii.contracts import BBox, ResourceLoadError
from .layout import clip


def _prepare_onnxruntime(gpu: bool) -> None:
    """Настраивает логгер ORT и подгружает библиотеки CUDA/cuDNN для GPU."""
    try:
        import onnxruntime as ort
    except Exception:
        return
    if hasattr(ort, "set_default_logger_severity"):
        try:
            # Уровень 3 (ERROR) согласован с Global.log_level="error" и убирает
            # шумное предупреждение ORT 1.32 о plugin EP для встроенного CUDAExecutionProvider.
            ort.set_default_logger_severity(3)
        except Exception:
            pass
    if gpu and hasattr(ort, "preload_dlls"):
        # В venv без LD_LIBRARY_PATH/ldconfig libonnxruntime_providers_cuda.so
        # не находит libcurand/libcublas/libcudnn из колёс nvidia-* без preload_dlls().
        try:
            with redirect_stdout(io.StringIO()):
                ort.preload_dlls()
        except Exception:
            pass


def _engine_uses_cuda(engine) -> bool | None:
    providers = []
    for attr in ("text_det", "text_rec"):
        model_obj = getattr(engine, attr, None)
        sess = getattr(getattr(model_obj, "session", None), "session", None)
        get_providers = getattr(sess, "get_providers", None)
        if not callable(get_providers):
            return None
        try:
            items = get_providers()
        except Exception:
            return None
        if not isinstance(items, (list, tuple)):
            return None
        providers.append(items)
    return all("CUDAExecutionProvider" in items for items in providers)


def _engine(root, size, gpu):
    # При импорте среда пытается записать идентификатор в домашний каталог.
    os.environ.setdefault('ORT_DISABLE_TELEMETRY', '1')
    _prepare_onnxruntime(gpu)
    try:
        from rapidocr import RapidOCR
    except Exception as exc:
        raise ResourceLoadError(f"OCR ({size})", exc) from exc

    def model(kind):
        name = f"PP-OCRv6_{size}_{kind}_onnx"
        path = Path(root) / name / "inference.onnx"
        if not path.is_file():
            raise ResourceLoadError(name, FileNotFoundError(name))
        return str(path)

    det_path = model("det")
    rec_path = model("rec_cyrillic")
    try:
        engine = RapidOCR(params={
            "Det.model_path": det_path,
            "Rec.model_path": rec_path,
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
    except ResourceLoadError:
        raise
    except Exception as exc:
        raise ResourceLoadError(f"OCR ({size})", exc) from exc
    try:
        # RapidOCR загружает детектор лениво при первом вызове; проверяем обе модели сразу.
        engine._load_det_model()
    except Exception as exc:
        raise ResourceLoadError(f"PP-OCRv6_{size}_det_onnx", exc) from exc
    try:
        rec = engine._load_rec_model()
    except Exception as exc:
        raise ResourceLoadError(f"PP-OCRv6_{size}_rec_cyrillic_onnx", exc) from exc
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
    quad: tuple[tuple[float, float], ...] | None = None


class OCR:
    def __init__(self, root, size, gpu):
        self.root, self.size, self.gpu = root, size, gpu
        self.engine = None

    def preload(self):
        """Загружает обе модели OCR (det и rec) заранее. При ошибке поднимает ResourceLoadError."""
        if self.engine is not None:
            return
        try:
            self.engine = _engine(self.root, self.size, self.gpu)
        except ResourceLoadError as exc:
            if not self.gpu or isinstance(exc.cause, FileNotFoundError):
                raise
            # Ошибка инициализации CUDA: повторяем загрузку на CPU и сохраняем этот режим.
            self.gpu = False
            self.engine = None
            self.engine = _engine(self.root, self.size, False)
        else:
            if self.gpu and _engine_uses_cuda(self.engine) is False:
                self.gpu = False

    def __call__(self, image, refine_edges=True, *, allow_cpu_fallback=True):
        # На узких полосах детектор теряет строку у края. Начало координат сохраняем.
        height, width = image.shape[:2]
        if height < 150 and width > 3*height:
            image = cv2.copyMakeBorder(image, 0, 150-height, 0, 0,
                                       cv2.BORDER_CONSTANT, value=(255, 255, 255))
        self.preload()
        try:
            result = self.engine(image)
        except ResourceLoadError:
            raise
        except Exception:
            if not self.gpu or not allow_cpu_fallback:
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
            chars.quad = tuple((float(pt[0]), float(pt[1])) for pt in quad)
            chars.confidence = float(scores[i]) if scores is not None else None
            yield text, chars

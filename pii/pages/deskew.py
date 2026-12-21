"""Выравнивание наклона растровой страницы или PDF-скана под флагом PII_DESKEW (Режим 1: 3..20°)."""

from __future__ import annotations

import inspect
import math
import os
from time import perf_counter

import cv2
import numpy as np

from pii.contracts import BBox, Glyph, Page
from pii.pages import _attach_reading_glyphs, deskew_enabled
from .layout import clip
from .rotation import _measure

_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_FALSE_FLAGS = frozenset({"", "0", "false", "no", "off"})

# Границы по умолчанию: нижняя 3.0°, исправление до 20.0°, поиск до 25.0°.
DEFAULT_MIN_DEG = 3.0
DEFAULT_MAX_DEG = 20.0
DEFAULT_SEARCH_DEG = 25.0
DEFAULT_MAX_OCR_DIFF = 1.5
DEFAULT_MAX_HALF_DIFF = 1.0
DEFAULT_MAX_CONF_DROP = 0.02

MIN_CONFIDENCE = 4.5
_HALF_MIN_CONFIDENCE = 6.0
_MIN_POINTS = 80
_MAX_SIDE = 640
_MAX_POINTS = 12_000

# Ограничение площади расширенного холста до warpAffine (защита памяти на узких длинных листах).
MAX_DESKEW_PIXELS = 12_000_000
MAX_DESKEW_SIDE = 9600

# 1D-гауссово сглаживание профиля (sigma≈1.5) подавляет алиасинг целочисленной сетки на 0°.
_GAUSS = np.array([0.036, 0.111, 0.216, 0.274, 0.216, 0.111, 0.036], dtype=np.float64)

# Кэш тригонометрии для штатной грубой сетки [-25°, +25°] (ускоряет прямой путь).
_TRIG_CACHE: dict[tuple[float, float, float], tuple[np.ndarray, np.ndarray, np.ndarray]] = {}


def _bool_env(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    val = raw.strip().lower()
    if val in _TRUE_FLAGS:
        return True
    if val in _FALSE_FLAGS:
        return False
    return default


def _float_env(name: str, default: float, *, low: float = 0.0, high: float = 45.0) -> float:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw.strip())
    except ValueError:
        return default
    if not math.isfinite(value) or value < low:
        return default
    return min(high, value)


def deskew_min_deg() -> float:
    """Минимальный модуль угла наклона (в градусах) для запуска выравнивания."""
    return _float_env("PII_DESKEW_MIN_DEG", DEFAULT_MIN_DEG, low=0.0, high=44.0)


def deskew_max_deg() -> float:
    """Максимальный модуль угла наклона (в градусах), разрешённый к исправлению."""
    return _float_env("PII_DESKEW_MAX_DEG", DEFAULT_MAX_DEG, low=0.5, high=44.0)


def deskew_search_deg(max_deg: float | None = None) -> float:
    """Диапазон поиска профиля (строго шире диапазона исправления для детекции выхода за предел)."""
    limit = deskew_max_deg() if max_deg is None else float(max_deg)
    val = _float_env("PII_DESKEW_SEARCH_DEG", DEFAULT_SEARCH_DEG, low=2.0, high=45.0)
    return min(45.0, max(val, limit + 1.0))


def deskew_require_ocr() -> bool:
    """Требовать независимого подтверждения угла по 4-угольникам строк первого прохода OCR."""
    return _bool_env("PII_DESKEW_REQUIRE_OCR", True)


def deskew_max_ocr_diff() -> float:
    """Максимально допустимое расхождение |radon_angle - ocr_angle| в градусах."""
    return _float_env("PII_DESKEW_MAX_OCR_DIFF", DEFAULT_MAX_OCR_DIFF, low=0.1, high=15.0)


def deskew_max_half_diff() -> float:
    """Максимально допустимое расхождение углов верхней и нижней половин листа (0 отключает)."""
    return _float_env("PII_DESKEW_MAX_HALF_DIFF", DEFAULT_MAX_HALF_DIFF, low=0.0, high=15.0)


def deskew_rollback_enabled() -> bool:
    """Откатывать выровненный OCR при деградации числа строк/символов/уверенности/рамок."""
    return _bool_env("PII_DESKEW_ROLLBACK", True)


def deskew_max_conf_drop() -> float:
    """Максимально допустимое падение средней уверенности OCR после выравнивания."""
    return _float_env("PII_DESKEW_MAX_CONF_DROP", DEFAULT_MAX_CONF_DROP, low=0.0, high=0.5)


def _to_gray(pixels: np.ndarray) -> np.ndarray:
    if pixels.ndim == 2:
        return pixels
    if pixels.shape[2] == 4:
        return cv2.cvtColor(pixels, cv2.COLOR_BGRA2GRAY)
    return cv2.cvtColor(pixels, cv2.COLOR_BGR2GRAY)


def _extract_points(gray: np.ndarray) -> tuple[np.ndarray, np.ndarray, int, int]:
    h, w = gray.shape[:2]
    if min(h, w) < 16:
        return np.empty(0, np.float32), np.empty(0, np.float32), w, h
    scale = min(1.0, _MAX_SIDE / max(h, w))
    if scale < 1.0:
        sw, sh = max(1, int(w * scale)), max(1, int(h * scale))
        small = cv2.resize(gray, (sw, sh), interpolation=cv2.INTER_AREA)
    else:
        small = gray
        sh, sw = h, w

    # Изотропный blackhat убирает неравномерное освещение, тени и широкие поля без углового смещения.
    kernel = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (9, 9))
    strokes = cv2.morphologyEx(small, cv2.MORPH_BLACKHAT, kernel)
    if float(np.median(small)) < 100.0:
        strokes = np.maximum(strokes, cv2.morphologyEx(small, cv2.MORPH_TOPHAT, kernel))

    thr, mask = cv2.threshold(strokes, 0, 255, cv2.THRESH_BINARY | cv2.THRESH_OTSU)
    if thr < 12:
        _, mask = cv2.threshold(strokes, 12, 255, cv2.THRESH_BINARY)

    # Обрезаем 2% по периметру, чтобы рамка сканера не перебивала наклон строк.
    my, mx = max(2, int(sh * 0.02)), max(2, int(sw * 0.02))
    if sh > 2 * my and sw > 2 * mx:
        mask[:my, :] = 0
        mask[sh - my :, :] = 0
        mask[:, :mx] = 0
        mask[:, sw - mx :] = 0

    ys, xs = np.nonzero(mask)
    n = len(xs)
    if n < _MIN_POINTS:
        return np.empty(0, np.float32), np.empty(0, np.float32), sw, sh
    if n > _MAX_POINTS:
        step = (n + _MAX_POINTS - 1) // _MAX_POINTS
        xs = xs[::step]
        ys = ys[::step]

    xc = xs.astype(np.float32) - (sw * 0.5)
    yc = ys.astype(np.float32) - (sh * 0.5)
    return xc, yc, sw, sh


def _angle_grid(lo: float, hi: float, step: float) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    key = (round(lo, 4), round(hi, 4), round(step, 4))
    cached = _TRIG_CACHE.get(key)
    if cached is not None:
        return cached
    angles = np.arange(lo, hi + 1e-6, step, dtype=np.float64)
    rad = np.deg2rad(angles).astype(np.float32)
    res = (angles, np.sin(rad), np.cos(rad))
    if len(_TRIG_CACHE) < 64:
        _TRIG_CACHE[key] = res
    return res


def _score_angles(
    xc: np.ndarray,
    yc: np.ndarray,
    angles_deg: np.ndarray,
    diag: float,
    *,
    sin_a: np.ndarray | None = None,
    cos_a: np.ndarray | None = None,
) -> np.ndarray:
    if sin_a is None or cos_a is None:
        rad = np.deg2rad(angles_deg).astype(np.float32)
        sin_a = np.sin(rad)
        cos_a = np.cos(rad)
    # Для строки, наклонённой по часовой на +a (y = x*tan(a) + c), проекция y*cos(a) - x*sin(a) постоянна.
    r = yc[:, None] * cos_a[None, :] - xc[:, None] * sin_a[None, :]
    n_bins = int(math.ceil(diag)) + 8
    offset = n_bins * 0.5
    bins = np.clip(np.rint(r + offset).astype(np.int32), 0, n_bins - 1)

    n_ang = len(angles_deg)
    flat = bins + (np.arange(n_ang, dtype=np.int32)[None, :] * n_bins)
    counts = np.bincount(flat.ravel(), minlength=n_ang * n_bins).reshape(n_ang, n_bins).astype(np.float64)

    padded = np.pad(counts, ((0, 0), (3, 3)), mode="constant")
    smooth = (
        _GAUSS[0] * padded[:, :-6]
        + _GAUSS[1] * padded[:, 1:-5]
        + _GAUSS[2] * padded[:, 2:-4]
        + _GAUSS[3] * padded[:, 3:-3]
        + _GAUSS[4] * padded[:, 4:-2]
        + _GAUSS[5] * padded[:, 5:-1]
        + _GAUSS[6] * padded[:, 6:]
    )
    diff = np.diff(smooth, axis=1)
    return np.sum(diff * diff, axis=1)


def _estimate_from_points(
    xc: np.ndarray,
    yc: np.ndarray,
    diag: float,
    search_limit: float,
    *,
    skip_fine_below: float = 0.0,
) -> tuple[float, float, bool]:
    """Возвращает (angle_cw_deg, confidence, edge_peak) по набору точек."""
    limit = max(2.0, float(search_limit))
    coarse, c_sin, c_cos = _angle_grid(-limit, limit, 0.5)
    c_scores = _score_angles(xc, yc, coarse, diag, sin_a=c_sin, cos_a=c_cos)
    best_idx = int(np.argmax(c_scores))
    best_coarse = float(coarse[best_idx])

    med = float(np.median(c_scores))
    confidence = float(c_scores[best_idx] / med) if med > 0.0 else 0.0
    if best_idx == 0 or best_idx == len(coarse) - 1:
        return best_coarse, confidence, True

    # Быстрый выход на заведомо прямых страницах: точный шаг не может перевести угол через порог.
    if skip_fine_below > 0.0 and abs(best_coarse) + 0.85 < skip_fine_below:
        return best_coarse, confidence, False

    lo = max(-limit, best_coarse - 0.8)
    hi = min(limit, best_coarse + 0.8)
    fine, f_sin, f_cos = _angle_grid(lo, hi, 0.1)
    f_scores = _score_angles(xc, yc, fine, diag, sin_a=f_sin, cos_a=f_cos)
    fi = int(np.argmax(f_scores))
    angle = float(fine[fi])
    if fi == 0 or fi == len(fine) - 1:
        return angle, confidence, True

    y0, y1, y2 = float(f_scores[fi - 1]), float(f_scores[fi]), float(f_scores[fi + 1])
    denom = y0 - 2.0 * y1 + y2
    if denom < -1e-9:
        delta = 0.5 * (y0 - y2) / denom
        if abs(delta) <= 0.5:
            angle += delta * 0.1

    return angle, confidence, False


def _halves_check(
    xc: np.ndarray,
    yc: np.ndarray,
    diag: float,
    search_limit: float,
    full_angle: float,
    max_half_diff: float,
) -> tuple[bool, str, float | None, float | None]:
    """Сравнивает верхнюю и нижнюю половины листа между собой и с общим углом страницы.

    Возвращает (ok, status, tb_diff, full_half_diff).
    status: 'ok', 'halves_disagree', 'half_low_conf'.
    """
    if len(xc) < 2 * _MIN_POINTS:
        return True, "half_low_conf", None, None

    def sub_angle(mask: np.ndarray) -> float | None:
        xs, ys = xc[mask], yc[mask]
        if len(xs) < _MIN_POINTS:
            return None
        ang, conf, edge = _estimate_from_points(xs, ys, diag, search_limit)
        if edge or conf < _HALF_MIN_CONFIDENCE:
            return None
        return ang

    a_top = sub_angle(yc < 0)
    a_bot = sub_angle(yc >= 0)

    if a_top is not None and a_bot is not None:
        tb_diff = abs(a_top - a_bot)
        full_diff = max(abs(full_angle - a_top), abs(full_angle - a_bot))
        if tb_diff > max_half_diff or full_diff > max_half_diff:
            return False, "halves_disagree", round(tb_diff, 3), round(full_diff, 3)
        return True, "ok", round(tb_diff, 3), round(full_diff, 3)

    if a_top is not None or a_bot is not None:
        only = a_top if a_top is not None else a_bot
        full_diff = abs(full_angle - only)
        if full_diff > max_half_diff:
            return False, "halves_disagree", None, round(full_diff, 3)
        return True, "half_low_conf", None, round(full_diff, 3)

    return True, "half_low_conf", None, None


def estimate_skew(
    pixels: np.ndarray,
    *,
    max_angle: float = DEFAULT_SEARCH_DEG,
) -> tuple[float, float, float]:
    """Оценивает угол наклона страницы по часовой стрелке (в градусах).

    Возвращает (angle_cw_deg, confidence, elapsed_ms).
    Положительный угол означает наклон по часовой стрелке (строки идут сверху-слева вниз-вправо);
    для выравнивания страницу поворачивают против часовой на +angle_cw_deg.
    """
    start = perf_counter()
    gray = _to_gray(pixels)
    xc, yc, sw, sh = _extract_points(gray)
    if len(xc) < _MIN_POINTS:
        return 0.0, 0.0, (perf_counter() - start) * 1000.0
    diag = math.hypot(sw, sh)
    angle, confidence, _ = _estimate_from_points(xc, yc, diag, max_angle)
    return angle, confidence, (perf_counter() - start) * 1000.0


def estimate_ocr_skew(
    lines,
    *,
    agree_tol: float = DEFAULT_MAX_OCR_DIFF,
) -> tuple[float | None, int]:
    """Оценивает медианный угол строк по 4-угольникам детектора OCR с проверкой согласия строк.

    Требует не менее 2 согласных вытянутых строк и большинства согласных строк (чтобы одна
    длинная наклонная строка с большим весом len^2 не определяла угол при несогласии остальных).
    Возвращает (angle_cw_deg | None, n_agree_lines).
    """
    angles: list[float] = []
    weights: list[float] = []
    for _, boxes in lines:
        quad = getattr(boxes, "quad", None)
        if not quad or len(quad) != 4:
            continue
        conf = getattr(boxes, "confidence", None)
        if conf is not None and conf < 0.5:
            continue
        pts = [(float(p[0]), float(p[1])) for p in quad]
        edges = [(pts[(k + 1) % 4][0] - pts[k][0], pts[(k + 1) % 4][1] - pts[k][1]) for k in range(4)]
        lens = [math.hypot(dx, dy) for dx, dy in edges]
        l02 = 0.5 * (lens[0] + lens[2])
        l13 = 0.5 * (lens[1] + lens[3])
        if min(l02, l13) <= 1e-6 or max(l02, l13) < 2.5 * min(l02, l13):
            continue
        long_edges = (edges[0], edges[2]) if l02 >= l13 else (edges[1], edges[3])
        long_len = max(l02, l13)
        vx, vy = 0.0, 0.0
        for dx, dy in long_edges:
            if dx < 0.0:
                dx, dy = -dx, -dy
            vx += dx
            vy += dy
        ang = math.degrees(math.atan2(vy, vx))
        if abs(ang) > 40.0:
            continue
        angles.append(ang)
        weights.append(long_len * long_len)
    total = len(angles)
    if total < 2:
        return None, total
    order = np.argsort(angles)
    a_sorted = np.asarray(angles, dtype=np.float64)[order]
    w_sorted = np.asarray(weights, dtype=np.float64)[order]
    cum = np.cumsum(w_sorted)
    idx = int(np.searchsorted(cum, 0.5 * cum[-1]))
    med = float(a_sorted[min(idx, total - 1)])
    n_agree = int(np.sum(np.abs(a_sorted - med) <= float(agree_tol)))
    if n_agree < 2 or n_agree * 2 < total:
        return None, n_agree
    return med, n_agree


def _valid_box(box) -> bool:
    if box is None or len(box) != 4:
        return False
    l, t, r, b = box
    return all(map(math.isfinite, box)) and l < r and t < b


def _ocr_stats(lines) -> dict:
    valid_lines = 0
    valid_chars = 0
    confs: list[float] = []
    for text, boxes in lines:
        if not text:
            continue
        good = 0
        for ch, box in zip(text, boxes):
            if not ch.isspace() and _valid_box(box):
                good += 1
        if good > 0:
            valid_lines += 1
            valid_chars += good
            conf = getattr(boxes, "confidence", None)
            if conf is not None and 0.0 <= conf <= 1.0:
                confs.append(float(conf))
    m = _measure(lines)
    return {
        "valid_lines": valid_lines,
        "valid_chars": valid_chars,
        "mean_conf": (sum(confs) / len(confs)) if confs else None,
        "horizontal": m.horizontal,
        "score": m.score,
    }


def ocr_quality_ok(
    base_lines,
    new_lines,
    *,
    max_conf_drop: float | None = None,
) -> tuple[bool, dict]:
    """Отклоняет повторный OCR при деградации без округления порогов вниз и при пропаже уверенности."""
    base = _ocr_stats(base_lines)
    new = _ocr_stats(new_lines)
    conf_tol = deskew_max_conf_drop() if max_conf_drop is None else float(max_conf_drop)
    details = {
        "base_lines": base["valid_lines"],
        "new_lines": new["valid_lines"],
        "base_chars": base["valid_chars"],
        "new_chars": new["valid_chars"],
    }
    if base["valid_lines"] == 0:
        return (new["valid_lines"] > 0 or not base_lines), details
    if new["valid_lines"] < 1 or new["valid_lines"] < base["valid_lines"] * 0.70:
        return False, details
    if new["valid_chars"] < base["valid_chars"] * 0.80:
        return False, details
    if base["mean_conf"] is not None:
        if new["mean_conf"] is None:
            return False, details
        if new["mean_conf"] < base["mean_conf"] - conf_tol:
            return False, details
    if base["horizontal"] >= 4 and new["horizontal"] < base["horizontal"] * 0.60:
        return False, details
    return True, details


def page_quality_ok(base_lines, new_lines, page: Page) -> bool:
    """Повторная проверка качества ПОСЛЕ сборки страницы и обратного пересчета рамок (unproject_page)."""
    base = _ocr_stats(base_lines)
    new = _ocr_stats(new_lines)
    placed_chars = sum(1 for ch, g in zip(page.text, page.glyphs) if not ch.isspace() and g is not None)
    placed_lines = len({(g.block_id, g.line_id) for g in page.glyphs if g is not None})
    if base["valid_lines"] > 0 and placed_lines < 1:
        return False
    if base["valid_chars"] > 0 and placed_chars < base["valid_chars"] * 0.80:
        return False
    if new["valid_chars"] > 0 and placed_chars < new["valid_chars"] * 0.85:
        return False
    return True


def deskew_matrix(width: int, height: int, angle_cw_deg: float) -> tuple[np.ndarray, int, int]:
    """Строит аффинную матрицу 2x3 выравнивания (поворот против часовой на angle_cw_deg) с расширением холста."""
    cx, cy = width / 2.0, height / 2.0
    matrix = cv2.getRotationMatrix2D((cx, cy), float(angle_cw_deg), 1.0)
    corners = np.array(
        [[0.0, 0.0, 1.0], [width, 0.0, 1.0], [width, height, 1.0], [0.0, height, 1.0]],
        dtype=np.float64,
    )
    rotated = corners @ matrix.T
    min_x, min_y = float(rotated[:, 0].min()), float(rotated[:, 1].min())
    max_x, max_y = float(rotated[:, 0].max()), float(rotated[:, 1].max())
    matrix[0, 2] -= min_x
    matrix[1, 2] -= min_y
    w_new = max(1, int(math.ceil(max_x - min_x)))
    h_new = max(1, int(math.ceil(max_y - min_y)))
    return matrix, w_new, h_new


def _border_color(pixels: np.ndarray):
    # Медиана внешнего 1-пиксельного периметра совпадает с фоном листа без резкого шва.
    if pixels.ndim == 2:
        rim = np.concatenate([pixels[0, :], pixels[-1, :], pixels[:, 0], pixels[:, -1]])
        return int(np.median(rim))
    rim = np.concatenate([pixels[0, :, :], pixels[-1, :, :], pixels[:, 0, :], pixels[:, -1, :]], axis=0)
    return tuple(int(v) for v in np.median(rim, axis=0))


def rotate_image(pixels: np.ndarray, angle_cw_deg: float) -> tuple[np.ndarray, np.ndarray]:
    """Выравнивает изображение поворотом против часовой на angle_cw_deg; возвращает (warped, M)."""
    height, width = pixels.shape[:2]
    matrix, w_new, h_new = deskew_matrix(width, height, angle_cw_deg)
    warped = cv2.warpAffine(
        pixels,
        matrix,
        (w_new, h_new),
        flags=cv2.INTER_CUBIC,
        borderMode=cv2.BORDER_CONSTANT,
        borderValue=_border_color(pixels),
    )
    return warped, matrix


def _clip_polygon_rect(
    poly: list[tuple[float, float]],
    width: float,
    height: float,
) -> list[tuple[float, float]]:
    """Отсечение выпуклого многоугольника прямоугольником [0, width] x [0, height] (Sutherland-Hodgman)."""
    planes = (
        (lambda p: p[0] >= 0.0, lambda a, b: (0.0, a[1] + (0.0 - a[0]) * (b[1] - a[1]) / (b[0] - a[0]))),
        (lambda p: p[0] <= width, lambda a, b: (width, a[1] + (width - a[0]) * (b[1] - a[1]) / (b[0] - a[0]))),
        (lambda p: p[1] >= 0.0, lambda a, b: (a[0] + (0.0 - a[1]) * (b[0] - a[0]) / (b[1] - a[1]), 0.0)),
        (lambda p: p[1] <= height, lambda a, b: (a[0] + (height - a[1]) * (b[0] - a[0]) / (b[1] - a[1]), height)),
    )
    pts = poly
    for inside, intersect in planes:
        if not pts:
            return []
        out: list[tuple[float, float]] = []
        prev = pts[-1]
        prev_in = inside(prev)
        for cur in pts:
            cur_in = inside(cur)
            if cur_in:
                if not prev_in:
                    out.append(intersect(prev, cur))
                out.append(cur)
            elif prev_in:
                out.append(intersect(prev, cur))
            prev, prev_in = cur, cur_in
        pts = out
    return pts


def unproject_box(box: BBox, inv_matrix: np.ndarray, width: int, height: int) -> BBox | None:
    """Переводит рамку из координат выровненной страницы в осевой прямоугольник исходной."""
    a, b_, tx = float(inv_matrix[0, 0]), float(inv_matrix[0, 1]), float(inv_matrix[0, 2])
    c, d, ty = float(inv_matrix[1, 0]), float(inv_matrix[1, 1]), float(inv_matrix[1, 2])
    l, t, r, bot = box
    poly = [
        (a * l + b_ * t + tx, c * l + d * t + ty),
        (a * r + b_ * t + tx, c * r + d * t + ty),
        (a * r + b_ * bot + tx, c * r + d * bot + ty),
        (a * l + b_ * bot + tx, c * l + d * bot + ty),
    ]
    xs = [p[0] for p in poly]
    ys = [p[1] for p in poly]
    if min(xs) >= 0.0 and max(xs) <= width and min(ys) >= 0.0 and max(ys) <= height:
        return clip((min(xs), min(ys), max(xs), max(ys)), width, height)
    clipped = _clip_polygon_rect(poly, float(width), float(height))
    if not clipped:
        return None
    cxs = [p[0] for p in clipped]
    cys = [p[1] for p in clipped]
    return clip((min(cxs), min(cys), max(cxs), max(cys)), width, height)


def unproject_page(page: Page, matrix: np.ndarray, orig_width: int, orig_height: int) -> Page:
    """Возвращает все глифы страницы из координат выровненного холста в координаты до deskew."""
    inv = cv2.invertAffineTransform(matrix)
    for i, glyph in enumerate(page.glyphs):
        if glyph is not None:
            box = unproject_box(glyph.bbox, inv, orig_width, orig_height)
            page.glyphs[i] = Glyph(box, glyph.line_id, glyph.block_id, glyph.source) if box else None
    page.width, page.height = orig_width, orig_height
    return page


def _supports_allow_cpu_fallback(ocr) -> bool:
    try:
        sig = inspect.signature(ocr)
    except (TypeError, ValueError):
        return False
    params = sig.parameters
    return "allow_cpu_fallback" in params or any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
    )


def _call_ocr_isolated(ocr, image: np.ndarray) -> list:
    """Вызывает необязательный повторный OCR без переключения движка на CPU и без повтора после TypeError."""
    if _supports_allow_cpu_fallback(ocr):
        return list(ocr(image, allow_cpu_fallback=False))
    return list(ocr(image))


def maybe_deskew(
    ocr,
    image: np.ndarray,
    lines,
    *,
    min_deg: float | None = None,
    max_deg: float | None = None,
    search_deg: float | None = None,
    require_ocr: bool | None = None,
    max_ocr_diff: float | None = None,
    max_half_diff: float | None = None,
    rollback: bool | None = None,
    max_conf_drop: float | None = None,
) -> tuple[np.ndarray, list, np.ndarray | None, dict]:
    """При включенном PII_DESKEW проверяет независимые условия, выравнивает страницу и валидирует OCR."""
    if not deskew_enabled():
        return image, lines, None, dict(
            angle=0.0, applied=False, reason="disabled", confidence=0.0, elapsed_ms=0.0
        )

    start = perf_counter()
    threshold = deskew_min_deg() if min_deg is None else float(min_deg)
    limit = deskew_max_deg() if max_deg is None else float(max_deg)
    search = deskew_search_deg(limit) if search_deg is None else max(float(search_deg), limit + 1.0)
    req_ocr = deskew_require_ocr() if require_ocr is None else bool(require_ocr)
    ocr_tol = deskew_max_ocr_diff() if max_ocr_diff is None else float(max_ocr_diff)
    half_tol = deskew_max_half_diff() if max_half_diff is None else float(max_half_diff)
    do_rollback = deskew_rollback_enabled() if rollback is None else bool(rollback)

    angle = 0.0
    confidence = 0.0
    ocr_angle: float | None = None
    ocr_quads = 0
    half_status = "skipped"

    def finish(reason: str, applied: bool = False, out_img=image, out_lines=lines, matrix=None):
        return out_img, out_lines, matrix, dict(
            angle=round(angle, 3),
            applied=applied,
            reason=reason,
            confidence=round(confidence, 2),
            ocr_angle=round(ocr_angle, 3) if ocr_angle is not None else None,
            ocr_quads=ocr_quads,
            half_status=half_status,
            elapsed_ms=round((perf_counter() - start) * 1000.0, 2),
        )

    gray = _to_gray(image)
    xc, yc, sw, sh = _extract_points(gray)
    if len(xc) < _MIN_POINTS:
        return finish("low_confidence")

    diag = math.hypot(sw, sh)
    angle, confidence, edge_peak = _estimate_from_points(xc, yc, diag, search, skip_fine_below=threshold)
    if edge_peak:
        return finish("edge_peak")
    if confidence < MIN_CONFIDENCE:
        return finish("low_confidence")
    if abs(angle) < threshold:
        return finish("below_threshold")
    if abs(angle) > limit:
        return finish("above_max")

    # Проверка согласия верхней и нижней половин листа между собой и с общим углом страницы.
    if half_tol > 0.0:
        half_ok, half_status, _, _ = _halves_check(xc, yc, diag, search, angle, half_tol)
        if not half_ok:
            return finish("halves_disagree")

    # Независимое подтверждение по 4-угольникам текстовых строк из 1-го прохода OCR.
    if req_ocr:
        ocr_angle, ocr_quads = estimate_ocr_skew(lines, agree_tol=ocr_tol)
        if ocr_angle is None:
            return finish("ocr_unconfirmed")
        if abs(angle - ocr_angle) > ocr_tol:
            return finish("ocr_disagree")

    # Проверка площади расширенного холста до warpAffine.
    orig_h, orig_w = image.shape[:2]
    _, w_new, h_new = deskew_matrix(orig_w, orig_h, angle)
    if w_new * h_new > MAX_DESKEW_PIXELS or max(w_new, h_new) > MAX_DESKEW_SIDE:
        return finish("canvas_too_large")

    deskewed, matrix = rotate_image(image, angle)
    try:
        deskewed_lines = _call_ocr_isolated(ocr, deskewed)
    except Exception:
        # Изолируем сбой необязательного повторного OCR: база остаётся нетронутой.
        return finish("ocr_failed")
    if not deskewed_lines and lines:
        return finish("empty_ocr")
    if do_rollback:
        ok, _ = ocr_quality_ok(lines, deskewed_lines, max_conf_drop=max_conf_drop)
        if not ok:
            return finish("ocr_degraded")
    return finish("deskewed", applied=True, out_img=deskewed, out_lines=deskewed_lines, matrix=matrix)


def apply_deskew_page(ocr, base_image: np.ndarray, base_lines, build_page) -> tuple[Page | None, dict]:
    """Полностью изолированная необязательная ветка deskew: любая ошибка или потеря рамок откатывает к базе."""
    if not deskew_enabled():
        return None, dict(angle=0.0, applied=False, reason="disabled", confidence=0.0, elapsed_ms=0.0)
    start = perf_counter()
    try:
        orig_h, orig_w = base_image.shape[:2]
        deskewed, deskewed_lines, matrix, info = maybe_deskew(ocr, base_image, base_lines)
        if matrix is None:
            return None, info
        page = build_page(deskewed, deskewed_lines)
        # Сохраняем координаты выровненной страницы для правил продолжения адреса до unproject_page.
        reading_boxes = [g.bbox if g is not None else None for g in page.glyphs]
        page = unproject_page(page, matrix, orig_w, orig_h)
        if deskew_rollback_enabled() and not page_quality_ok(base_lines, deskewed_lines, page):
            info = {**info, "applied": False, "reason": "unproject_degraded"}
            return None, info
        _attach_reading_glyphs(page, reading_boxes)
        return page, info
    except Exception:
        return None, dict(
            angle=0.0,
            applied=False,
            reason="branch_error",
            confidence=0.0,
            elapsed_ms=round((perf_counter() - start) * 1000.0, 2),
        )

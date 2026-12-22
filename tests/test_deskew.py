"""Юнит-тесты выравнивания наклона страницы (PII_DESKEW, Режим 1: 3..20°)."""

from __future__ import annotations

import math
from pathlib import Path
from unittest.mock import MagicMock

import cv2
import numpy as np
from PIL import Image
import pytest

from pii import pipeline
from pii.contracts import Glyph, Page, Span
from pii.pages import PageReader, SCALE
from pii.pages.deskew import (
    DEFAULT_MAX_DEG,
    DEFAULT_MAX_OCR_DIFF,
    DEFAULT_MIN_DEG,
    DEFAULT_SEARCH_DEG,
    MAX_DESKEW_PIXELS,
    apply_deskew_page,
    deskew_enabled,
    deskew_max_deg,
    deskew_min_deg,
    deskew_search_deg,
    estimate_ocr_skew,
    estimate_skew,
    maybe_deskew,
    ocr_quality_ok,
    page_quality_ok,
    rotate_image,
    unproject_box,
    unproject_page,
)
from pii.pages.ocr import OCR, _Boxes


def _make_synthetic_page(width: int = 901, height: int = 1201, n_lines: int = 14) -> np.ndarray:
    """Генерирует вымышленную страницу (нечетные размеры для проверки границ) без ПДн."""
    img = np.full((height, width, 3), 255, dtype=np.uint8)
    for i in range(n_lines):
        y = 110 + i * 68
        text = f"Synthetic line {i + 1:02d}: alpha beta gamma delta 0123456789"
        cv2.putText(img, text, (70, y), cv2.FONT_HERSHEY_SIMPLEX, 0.78, (25, 25, 25), 2, cv2.LINE_AA)
    return img


def _tilt_clockwise(img: np.ndarray, angle_cw_deg: float) -> tuple[np.ndarray, np.ndarray]:
    """Поворачивает изображение по часовой стрелке на angle_cw_deg с расширением холста."""
    h, w = img.shape[:2]
    cx, cy = w / 2.0, h / 2.0
    m = cv2.getRotationMatrix2D((cx, cy), -float(angle_cw_deg), 1.0)
    corners = np.array([[0.0, 0.0, 1.0], [w, 0.0, 1.0], [w, h, 1.0], [0.0, h, 1.0]], dtype=np.float64)
    rot = corners @ m.T
    min_x, min_y = float(rot[:, 0].min()), float(rot[:, 1].min())
    max_x, max_y = float(rot[:, 0].max()), float(rot[:, 1].max())
    m[0, 2] -= min_x
    m[1, 2] -= min_y
    wn, hn = int(math.ceil(max_x - min_x)), int(math.ceil(max_y - min_y))
    warped = cv2.warpAffine(img, m, (wn, hn), flags=cv2.INTER_LINEAR, borderValue=(255, 255, 255))
    return warped, m


def _make_ocr_line(text: str, bbox: tuple[float, float, float, float], angle_cw: float = 0.0, conf: float = 0.98):
    """Создаёт строку в формате RapidOCR (_Boxes с raw_bbox, confidence и повернутым quad)."""
    l, t, r, b = bbox
    step = (r - l) / max(1, len(text))
    chars = _Boxes((l + i * step, t, l + (i + 1) * step, b) for i in range(len(text)))
    cx, cy = (l + r) / 2.0, (t + b) / 2.0
    rad = math.radians(angle_cw)
    cos_a, sin_a = math.cos(rad), math.sin(rad)
    quad = []
    for x, y in ((l, t), (r, t), (r, b), (l, b)):
        dx, dy = x - cx, y - cy
        quad.append((cx + dx * cos_a - dy * sin_a, cy + dx * sin_a + dy * cos_a))
    chars.quad = tuple(quad)
    xs = [p[0] for p in quad]
    ys = [p[1] for p in quad]
    chars.raw_bbox = (min(xs), min(ys), max(xs), max(ys))
    chars.confidence = conf
    return text, chars


def _make_ocr_lines_at_angle(angle_cw: float, n_lines: int = 4, conf: float = 0.96):
    return [
        _make_ocr_line(f"Строка теста номер {i}", (100.0, 140.0 + i * 60.0, 520.0, 166.0 + i * 60.0), angle_cw, conf)
        for i in range(n_lines)
    ]


def _make_minimal_text_pdf(path: Path) -> None:
    """Создаёт минимальный одностраничный PDF с текстовым слоем."""
    stream = b"BT /F1 18 Tf 72 700 Td (Synthetic PDF native text line 12345) Tj ET"
    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
        ),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        (
            f"5 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii")
            + stream
            + b"\nendstream\nendobj\n"
        ),
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    path.write_bytes(bytes(out))


def _make_scan_pdf_with_rotate(path: Path, img_bgr: np.ndarray, rotate: int = 0) -> None:
    """Создаёт PDF-скан (только изображение JPEG, без текстового слоя) с заданным /Rotate."""
    ok, enc = cv2.imencode(".jpg", img_bgr, [int(cv2.IMWRITE_JPEG_QUALITY), 95])
    assert ok
    jpeg = enc.tobytes()
    h, w = img_bgr.shape[:2]
    # Размер страницы в пунктах (72 DPI) так, чтобы при 150 DPI рендер совпал с (w, h)
    pt_w, pt_h = w * 72.0 / 150.0, h * 72.0 / 150.0
    content = f"q {pt_w:.4f} 0 0 {pt_h:.4f} 0 0 cm /Im0 Do Q".encode("ascii")
    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            f"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {pt_w:.4f} {pt_h:.4f}] /Rotate {rotate} "
            f"/Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
        ).encode("ascii"),
        (
            f"4 0 obj\n<< /Type /XObject /Subtype /Image /Width {w} /Height {h} "
            f"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length {len(jpeg)} >>\nstream\n"
        ).encode("ascii")
        + jpeg
        + b"\nendstream\nendobj\n",
        f"5 0 obj\n<< /Length {len(content)} >>\nstream\n".encode("ascii") + content + b"\nendstream\nendobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    path.write_bytes(bytes(out))


@pytest.mark.parametrize(
    "angle_cw",
    [0.0, -1.0, 1.0, -2.0, 2.0, -3.0, 3.0, -5.0, 5.0, -7.0, 7.0, -10.0, 10.0, -15.0, 15.0, -20.0, 20.0],
)
def test_estimate_skew_accuracy(angle_cw: float):
    base = _make_synthetic_page()
    img = base if angle_cw == 0.0 else _tilt_clockwise(base, angle_cw)[0]
    est, conf, elapsed_ms = estimate_skew(img)
    assert abs(est - angle_cw) <= 0.5, f"angle={angle_cw}, est={est}, conf={conf}"
    assert conf >= 5.0
    assert elapsed_ms >= 0.0


def test_estimate_skew_blank_and_noise():
    white = np.full((800, 600, 3), 255, dtype=np.uint8)
    black = np.zeros((800, 600, 3), dtype=np.uint8)
    noise = np.random.default_rng(123).integers(0, 256, (800, 600, 3), dtype=np.uint8)

    a_w, c_w, _ = estimate_skew(white)
    a_b, c_b, _ = estimate_skew(black)
    _, c_n, _ = estimate_skew(noise)

    assert a_w == 0.0 and c_w == 0.0
    assert a_b == 0.0 and c_b == 0.0
    assert c_n < 4.5


def test_flags_defaults_and_overrides(monkeypatch: pytest.MonkeyPatch):
    for key in ("PII_DESKEW", "PII_DESKEW_MIN_DEG", "PII_DESKEW_MAX_DEG", "PII_DESKEW_SEARCH_DEG"):
        monkeypatch.delenv(key, raising=False)
    assert not deskew_enabled()
    assert deskew_min_deg() == DEFAULT_MIN_DEG == 3.0
    assert deskew_max_deg() == DEFAULT_MAX_DEG == 20.0
    assert deskew_search_deg() == DEFAULT_SEARCH_DEG == 25.0
    assert DEFAULT_MAX_OCR_DIFF == 1.5

    monkeypatch.setenv("PII_DESKEW", "1")
    monkeypatch.setenv("PII_DESKEW_MIN_DEG", "2.7")
    monkeypatch.setenv("PII_DESKEW_MAX_DEG", "18.0")
    assert deskew_enabled()
    assert deskew_min_deg() == 2.7
    assert deskew_max_deg() == 18.0
    assert deskew_search_deg() == 25.0


def test_disabled_flag_never_imports_deskew_module(monkeypatch: pytest.MonkeyPatch):
    """при PII_DESKEW=0 модуль pii.pages.deskew вообще не импортируется."""
    import sys

    monkeypatch.setenv("PII_DESKEW", "0")
    monkeypatch.delitem(sys.modules, "pii.pages.deskew", raising=False)

    reader = object.__new__(PageReader)
    reader.file_number = 0
    reader._reset_orientation()
    reader.ocr = lambda _img, allow_cpu_fallback=True: _make_ocr_lines_at_angle(0.0, n_lines=2)

    img = _make_synthetic_page(400, 500, n_lines=4)
    page = reader._scan(0, img)
    assert "pii.pages.deskew" not in sys.modules
    assert reader.last_deskew["applied"] is False and reader.last_deskew["reason"] == "disabled"
    assert getattr(page.text, "reading_glyphs", None) is None


@pytest.mark.parametrize("angle_cw", [-35.0, -25.0, 23.0, 25.0, 35.0])
def test_out_of_range_and_edge_peak_rejected(angle_cw: float, monkeypatch: pytest.MonkeyPatch):
    """Углы > max_deg (20°) и на краю сетки поиска (25°+) безопасно отклоняются."""
    monkeypatch.setenv("PII_DESKEW", "1")
    tilted, _ = _tilt_clockwise(_make_synthetic_page(), angle_cw)
    base_lines = _make_ocr_lines_at_angle(angle_cw)
    calls = []

    def spy_ocr(img, allow_cpu_fallback=True):
        calls.append(1)
        return _make_ocr_lines_at_angle(0.0)

    out_img, out_lines, matrix, info = maybe_deskew(spy_ocr, tilted, base_lines)
    assert matrix is None and info["applied"] is False
    assert info["reason"] in ("edge_peak", "above_max", "ocr_disagree", "ocr_unconfirmed", "low_confidence")
    assert out_img is tilted and out_lines is base_lines
    assert not calls


def test_independent_ocr_quad_confirmation_and_disagreement(monkeypatch: pytest.MonkeyPatch):
    """Радон и 4-угольники OCR должны соглашаться; при косой сетке поверх прямого текста — отказ."""
    monkeypatch.setenv("PII_DESKEW", "1")
    tilted, _ = _tilt_clockwise(_make_synthetic_page(), 8.0)

    def ok_ocr(_img, allow_cpu_fallback=True):
        return _make_ocr_lines_at_angle(0.0, n_lines=4, conf=0.98)

    # 1) Согласие: оба оценщика видят ~8° -> выравнивание применяется
    agree_lines = _make_ocr_lines_at_angle(8.0, n_lines=4, conf=0.95)
    out_img, _, matrix, info = maybe_deskew(ok_ocr, tilted, agree_lines)
    assert info["applied"] is True and info["reason"] == "deskewed"
    assert abs(info["angle"] - 8.0) <= 0.5
    assert info["ocr_angle"] is not None and abs(info["ocr_angle"] - 8.0) <= 0.1
    assert matrix is not None and out_img is not tilted

    # 2) Расхождение: профиль видит 8°, но 4-угольники текста горизонтальные (0°) -> отказ!
    disagree_lines = _make_ocr_lines_at_angle(0.0, n_lines=4, conf=0.95)
    out_img2, _, matrix2, info2 = maybe_deskew(ok_ocr, tilted, disagree_lines)
    assert info2["applied"] is False and info2["reason"] == "ocr_disagree"
    assert matrix2 is None and out_img2 is tilted

    # 3) Нет 4-угольников -> отказ ocr_unconfirmed
    no_quad = [("Строка", _Boxes([(10, 10, 20, 25)] * 6))]
    _, _, matrix3, info3 = maybe_deskew(ok_ocr, tilted, no_quad)
    assert info3["applied"] is False and info3["reason"] == "ocr_unconfirmed"
    assert matrix3 is None


def test_halves_disagree_rejects_split_document(monkeypatch: pytest.MonkeyPatch):
    """Две части листа с разным наклоном (+9° сверху, -7° снизу) отклоняются."""
    monkeypatch.setenv("PII_DESKEW", "1")
    top_src = _make_synthetic_page(900, 600, n_lines=7)
    bot_src = _make_synthetic_page(900, 600, n_lines=7)
    top_rot, _ = _tilt_clockwise(top_src, 9.0)
    bot_rot, _ = _tilt_clockwise(bot_src, -7.0)
    w = max(top_rot.shape[1], bot_rot.shape[1])
    canvas = np.full((top_rot.shape[0] + bot_rot.shape[0] + 40, w, 3), 255, dtype=np.uint8)
    canvas[: top_rot.shape[0], : top_rot.shape[1]] = top_rot
    canvas[top_rot.shape[0] + 40 :, : bot_rot.shape[1]] = bot_rot

    _, _, matrix, info = maybe_deskew(
        lambda _img, allow_cpu_fallback=True: _make_ocr_lines_at_angle(0.0),
        canvas,
        _make_ocr_lines_at_angle(9.0),
        require_ocr=False,
    )
    assert matrix is None and info["applied"] is False
    assert info["reason"] in ("halves_disagree", "below_threshold", "low_confidence")


def test_degraded_ocr_triggers_rollback(monkeypatch: pytest.MonkeyPatch):
    """Без округления вниз, при пропаже уверенности и при потере рамок после unproject -> откат."""
    monkeypatch.setenv("PII_DESKEW", "1")
    tilted, _ = _tilt_clockwise(_make_synthetic_page(), 7.0)
    base_lines = _make_ocr_lines_at_angle(7.0, n_lines=10, conf=0.95)

    # 1) 1 строка вместо 10
    _, out1, m1, info1 = maybe_deskew(
        lambda _img, allow_cpu_fallback=True: _make_ocr_lines_at_angle(0.0, n_lines=1, conf=0.99),
        tilted,
        base_lines,
    )
    assert m1 is None and info1["reason"] == "ocr_degraded" and out1 is base_lines

    # 2) Без округления вниз: из 2 строк нельзя оставить 1 (1 < 2*0.70=1.4), из 4 символов нельзя оставить 3 (3 < 3.2)
    two_lines = _make_ocr_lines_at_angle(0.0, n_lines=2, conf=0.95)
    one_line = _make_ocr_lines_at_angle(0.0, n_lines=1, conf=0.95)
    assert ocr_quality_ok(two_lines, one_line)[0] is False
    four_chars = [_make_ocr_line("АБВГ", (10, 10, 90, 30), 0.0, 0.95)]
    three_chars = [_make_ocr_line("АБВ", (10, 10, 70, 30), 0.0, 0.95)]
    assert ocr_quality_ok(four_chars, three_chars)[0] is False

    # 3) Исчезновение оценок уверенности (None вместо валидных) -> непройдено!
    no_conf_line = _make_ocr_line("АБВГ", (10, 10, 90, 30), 0.0, 0.95)
    no_conf_line[1].confidence = None
    assert ocr_quality_ok(four_chars, [no_conf_line])[0] is False

    # 4) Непустые строки, но без пригодных рамок
    bad_boxes = [("Текст без рамок", _Boxes([None] * 15)) for _ in range(10)]
    _, out2, m2, info2 = maybe_deskew(lambda _img, allow_cpu_fallback=True: bad_boxes, tilted, base_lines)
    assert m2 is None and info2["reason"] == "ocr_degraded" and out2 is base_lines

    # 5) Обвал уверенности (> max_conf_drop)
    low_conf = _make_ocr_lines_at_angle(0.0, n_lines=10, conf=0.72)
    _, out3, m3, info3 = maybe_deskew(lambda _img, allow_cpu_fallback=True: low_conf, tilted, base_lines)
    assert m3 is None and info3["reason"] == "ocr_degraded" and out3 is base_lines

    # 6) Потеря рамок в None ПОСЛЕ unproject_page (без исключения!) -> откат к базе
    empty_glyphs_page = Page(0, 900, 1200, "АБВГ", [None, None, None, None])
    assert page_quality_ok(four_chars, four_chars, empty_glyphs_page) is False

    monkeypatch.setattr("pii.pages.deskew.unproject_page", lambda page, *_a: Page(0, 900, 1200, page.text, [None] * len(page.text)))
    page_out, info_u = apply_deskew_page(
        lambda _img, allow_cpu_fallback=True: _make_ocr_lines_at_angle(0.0, n_lines=10, conf=0.96),
        tilted,
        base_lines,
        lambda img, lns: Page(0, img.shape[1], img.shape[0], "Текст", [Glyph((10, 10, 20, 25), 0, 0, "ocr")] * 5),
    )
    assert page_out is None and info_u["applied"] is False and info_u["reason"] == "unproject_degraded"

    ok_flag, _ = ocr_quality_ok(base_lines, _make_ocr_lines_at_angle(0.0, n_lines=10, conf=0.95))
    assert ok_flag is True


def test_canvas_area_cap_rejects_huge_banner(monkeypatch: pytest.MonkeyPatch):
    """Узкий длинный лист, дающий после поворота > MAX_DESKEW_PIXELS, отклоняется до warpAffine."""
    monkeypatch.setenv("PII_DESKEW", "1")
    # 8192 x 732 при 18° -> площадь > 25 млн пикселей > MAX_DESKEW_PIXELS
    banner = np.full((732, 8192, 3), 255, dtype=np.uint8)
    monkeypatch.setattr("pii.pages.deskew._extract_points", lambda _g: (np.ones(200, np.float32), np.ones(200, np.float32), 700, 62))
    monkeypatch.setattr("pii.pages.deskew._estimate_from_points", lambda *_a, **_k: (18.0, 20.0, False))

    _, _, matrix, info = maybe_deskew(
        lambda _img, allow_cpu_fallback=True: (_ for _ in ()).throw(AssertionError("warp/ocr must not run")),
        banner,
        _make_ocr_lines_at_angle(18.0),
        max_half_diff=0.0,
    )
    assert MAX_DESKEW_PIXELS == 12_000_000
    assert matrix is None and info["reason"] == "canvas_too_large"


@pytest.mark.parametrize(
    ("stage", "expected_reason"),
    [
        ("estimate", "branch_error"),
        ("rotate", "branch_error"),
        ("ocr", "ocr_failed"),
        ("compose", "branch_error"),
        ("unproject", "branch_error"),
    ],
)
def test_full_five_stage_branch_rollback_matches_off(stage: str, expected_reason: str, monkeypatch: pytest.MonkeyPatch):
    """каждый из 5 подставных сбоев реально достигнут (calls==1) и возвращает ответ OFF."""
    tilted, _ = _tilt_clockwise(_make_synthetic_page(800, 1000, n_lines=10), 8.0)
    base_lines = _make_ocr_lines_at_angle(8.0, n_lines=4, conf=0.96)

    def make_reader(ocr_fn):
        r = object.__new__(PageReader)
        r.file_number = 0
        r._reset_orientation()
        r.ocr = ocr_fn
        return r

    monkeypatch.delenv("PII_DESKEW", raising=False)
    ref = make_reader(lambda _img, allow_cpu_fallback=True: base_lines)._scan(0, tilted)

    monkeypatch.setenv("PII_DESKEW", "1")
    monkeypatch.setenv("PII_DESKEW_MAX_HALF_DIFF", "0")
    ocr_calls = {"n": 0}
    fault_hits = {"n": 0}

    def flaky_ocr(_img, allow_cpu_fallback=True):
        ocr_calls["n"] += 1
        if ocr_calls["n"] == 1:
            return base_lines
        if stage == "ocr":
            fault_hits["n"] += 1
            raise RuntimeError("transient deskew OCR failure")
        return _make_ocr_lines_at_angle(0.0, n_lines=4, conf=0.98)

    if stage == "estimate":
        def boom_est(*_a):
            fault_hits["n"] += 1
            raise RuntimeError("est")
        monkeypatch.setattr("pii.pages.deskew._extract_points", boom_est)
    elif stage == "rotate":
        def boom_rot(*_a):
            fault_hits["n"] += 1
            raise RuntimeError("rot")
        monkeypatch.setattr("pii.pages.deskew.rotate_image", boom_rot)
    elif stage == "unproject":
        def boom_unp(*_a):
            fault_hits["n"] += 1
            raise RuntimeError("unp")
        monkeypatch.setattr("pii.pages.deskew.unproject_page", boom_unp)
    elif stage == "compose":
        orig_apply = apply_deskew_page

        def failing_build_apply(ocr, img, lines, build_page):
            def boom_build(*_a):
                fault_hits["n"] += 1
                raise RuntimeError("compose fail")
            return orig_apply(ocr, img, lines, boom_build)

        monkeypatch.setattr("pii.pages.deskew.apply_deskew_page", failing_build_apply)

    reader = make_reader(flaky_ocr)
    got = reader._scan(0, tilted)
    # Доказательство, что подставной сбой действительно был достигнут!
    assert fault_hits["n"] == 1, f"stage={stage} fault was not triggered!"
    assert reader.last_deskew["applied"] is False
    assert reader.last_deskew["reason"] == expected_reason
    assert (got.width, got.height, got.text) == (ref.width, ref.height, ref.text)
    assert got.glyphs == ref.glyphs


def test_optional_ocr_typeerror_does_not_flip_gpu_and_next_page_stays_on_gpu(monkeypatch: pytest.MonkeyPatch):
    """TypeError внутри движка на необязательной пробе НЕ переводит GPU->CPU и не ломает след. страницу."""
    monkeypatch.setenv("PII_DESKEW", "1")
    monkeypatch.setenv("PII_DESKEW_MAX_HALF_DIFF", "0")
    tilted, _ = _tilt_clockwise(_make_synthetic_page(800, 1000, n_lines=8), 8.0)
    base_lines = _make_ocr_lines_at_angle(8.0, n_lines=4, conf=0.96)

    ocr = OCR("models", "small", gpu=True)
    # 1-й вызов (необязательный deskew): TypeError внутри движка; 2-й вызов (следующая страница): штатный GPU-ответ
    good_res = MagicMock()
    good_res.txts = ["Следующая страница"]
    good_res.boxes = [[[10, 10], [300, 10], [300, 35], [10, 35]]]
    good_res.word_results = [[]]
    good_res.scores = [0.99]

    fake_engine = MagicMock(side_effect=[TypeError("internal engine TypeError"), good_res])
    ocr.engine = fake_engine

    out_img, out_lines, matrix, info = maybe_deskew(ocr, tilted, base_lines)
    assert matrix is None and info["reason"] == "ocr_failed"
    assert out_img is tilted and out_lines is base_lines
    # Не было повторного вызова с allow_cpu_fallback=True!
    assert fake_engine.call_count == 1
    assert ocr.gpu is True
    assert ocr.engine is fake_engine

    # Следующая страница пакета штатно отрабатывает на том же GPU-движке
    next_lines = list(ocr(np.full((400, 400, 3), 255, dtype=np.uint8), refine_edges=False))
    assert len(next_lines) == 1 and next_lines[0][0] == "Следующая страница"
    assert ocr.gpu is True and ocr.engine is fake_engine


@pytest.mark.parametrize("angle_cw", [-20.0, -15.0, -7.0, -3.0, 3.0, 7.0, 15.0, 20.0])
def test_unproject_box_and_span_roundtrip(angle_cw: float, monkeypatch: pytest.MonkeyPatch):
    """Точный обратный пересчёт 4 углов (вкл. края и клин вне листа) и pipeline.project."""
    monkeypatch.delenv("PII_OCR_BOX_PAD", raising=False)
    w_orig, h_orig = 901, 1201
    orig_l, orig_t, orig_r, orig_b = 180.0, 420.0, 540.0, 452.0

    m_tilt = cv2.getRotationMatrix2D((w_orig / 2.0, h_orig / 2.0), -angle_cw, 1.0)
    page_corners = np.array(
        [[0.0, 0.0, 1.0], [w_orig, 0.0, 1.0], [w_orig, h_orig, 1.0], [0.0, h_orig, 1.0]], dtype=np.float64
    )
    rot_page = page_corners @ m_tilt.T
    m_tilt[0, 2] -= float(rot_page[:, 0].min())
    m_tilt[1, 2] -= float(rot_page[:, 1].min())
    w_tilted = int(math.ceil(rot_page[:, 0].max() - rot_page[:, 0].min()))
    h_tilted = int(math.ceil(rot_page[:, 1].max() - rot_page[:, 1].min()))

    box_corners = np.array(
        [[orig_l, orig_t, 1.0], [orig_r, orig_t, 1.0], [orig_r, orig_b, 1.0], [orig_l, orig_b, 1.0]], dtype=np.float64
    )
    tilted_corners = box_corners @ m_tilt.T
    expected_aabb = (
        float(tilted_corners[:, 0].min()),
        float(tilted_corners[:, 1].min()),
        float(tilted_corners[:, 0].max()),
        float(tilted_corners[:, 1].max()),
    )

    from pii.pages.deskew import deskew_matrix

    m_deskew, w_desk, h_desk = deskew_matrix(w_tilted, h_tilted, angle_cw)
    tilted_h = np.hstack([tilted_corners, np.ones((4, 1), dtype=np.float64)])
    deskewed_corners = tilted_h @ m_deskew.T
    dl, dt = float(deskewed_corners[:, 0].min()), float(deskewed_corners[:, 1].min())
    dr, db = float(deskewed_corners[:, 0].max()), float(deskewed_corners[:, 1].max())
    assert abs((dr - dl) - (orig_r - orig_l)) < 1e-6
    assert abs((db - dt) - (orig_b - orig_t)) < 1e-6

    inv = cv2.invertAffineTransform(m_deskew)
    recovered = unproject_box((dl, dt, dr, db), inv, w_tilted, h_tilted)
    assert recovered is not None
    for got, exp in zip(recovered, expected_aabb):
        assert abs(got - exp) < 1e-5

    # Проверка клина: рамка целиком в пустом углу расширенного холста (вне исходного листа) -> None
    wedge_box = (0.0, 0.0, 8.0, 8.0)
    if abs(angle_cw) >= 7.0:
        assert unproject_box(wedge_box, inv, w_tilted, h_tilted) is None

    text = "0123456789"
    step = (dr - dl) / len(text)
    glyphs = [Glyph((dl + i * step, dt, dl + (i + 1) * step, db), line_id=0, block_id=0, source="ocr") for i in range(len(text))]
    page = Page(0, w_desk, h_desk, text, glyphs)
    unprojected = unproject_page(page, m_deskew, w_tilted, h_tilted)
    boxes = pipeline.project(Span(0, len(text), "ИНН_ФЛ", 0.99), unprojected)
    assert len(boxes) == 1
    for got, exp in zip(boxes[0].bbox, expected_aabb):
        assert abs(got - exp) < 1e-5


@pytest.mark.parametrize("pad", [None, "0.02,0.02"])
@pytest.mark.parametrize("exif_orient", [3, 6, 8])
def test_exif_plus_tilt_exact_pixel_coordinates(exif_orient: int, pad, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """EXIF 3/6/8 + наклон 7° -> точные координаты до 1 px в исходном JPEG.
    С поправкой рамок OCR: EXIF 6/8 меняют оси, рамка та же; EXIF 3 оси не меняет, рамка растёт."""
    if pad is None:
        monkeypatch.delenv("PII_OCR_BOX_PAD", raising=False)
    else:
        monkeypatch.setenv("PII_OCR_BOX_PAD", pad)
    monkeypatch.setenv("PII_DESKEW", "1")
    monkeypatch.setenv("PII_DESKEW_MAX_HALF_DIFF", "0")
    monkeypatch.setattr("pii.pages.fit_ocr_lines", lambda page, pixels, before_refinement=None: None)

    # Строим наклонённое (upright + 7°) изображение и известную точку-рамку в нём
    base = _make_synthetic_page(700, 900, n_lines=10)
    tilted_upright, _ = _tilt_clockwise(base, 7.0)
    uh, uw = tilted_upright.shape[:2]
    # Сохраняем JPEG в «сырой» ориентации (обратной к EXIF), чтобы read_image вернул tilted_upright
    rgb_up = Image.fromarray(cv2.cvtColor(tilted_upright, cv2.COLOR_BGR2RGB))
    inv_transpose = {
        3: Image.Transpose.ROTATE_180,
        6: Image.Transpose.ROTATE_90,   # read_image делает ROTATE_270 для EXIF=6
        8: Image.Transpose.ROTATE_270,  # read_image делает ROTATE_90 для EXIF=8
    }[exif_orient]
    raw_pil = rgb_up.transpose(inv_transpose)
    raw_w, raw_h = raw_pil.size
    exif = raw_pil.getexif()
    exif[274] = exif_orient
    jpg_path = tmp_path / f"exif_{exif_orient}.jpg"
    raw_pil.save(jpg_path, format="JPEG", quality=95, exif=exif)

    # Фиксируем точную оценку угла = 7.0°, чтобы сравнить геометрию до < 1 px без шума угла
    monkeypatch.setattr("pii.pages.deskew._estimate_from_points", lambda *_a, **_k: (7.0, 25.0, False))
    from pii.pages.deskew import deskew_matrix

    m_desk, _, _ = deskew_matrix(uw, uh, 7.0)
    inv_m = cv2.invertAffineTransform(m_desk)
    desk_box = (220.0, 300.0, 480.0, 330.0)
    # Независимый эталон: deskewed -> tilted_upright -> raw JPEG (обратный EXIF)
    up_box = unproject_box(desk_box, inv_m, uw, uh)
    assert up_box is not None
    l, t, r, b = up_box
    if exif_orient == 3:
        exp_raw = (uw - r, uh - b, uw - l, uh - t)
    elif exif_orient == 6:
        # read_image делал ROTATE_270 (90° CW): (x_raw, y_raw) -> (H_raw - y_raw, x_raw) => inv: (y_up, H_raw - x_up)
        exp_raw = (t, raw_h - r, b, raw_h - l)
    elif exif_orient == 8:
        # read_image делал ROTATE_90 (90° CCW): (x_raw, y_raw) -> (y_raw, W_raw - x_raw) => inv: (W_raw - y_up, x_up)
        exp_raw = (raw_w - b, l, raw_w - t, r)

    calls = {"n": 0}

    def fake_ocr(_img, allow_cpu_fallback=True):
        calls["n"] += 1
        if calls["n"] == 1:
            return _make_ocr_lines_at_angle(7.0, n_lines=2, conf=0.97)
        return [
            _make_ocr_line("ТЕСТ012345ДЛИННАЯСТР", desk_box, 0.0, 0.99),
            _make_ocr_line("ВТОРАЯСТРОКАТЕСТА123", (220.0, 380.0, 500.0, 410.0), 0.0, 0.99),
        ]

    reader = object.__new__(PageReader)
    reader.file_number = 0
    reader._reset_orientation()
    reader.ocr = fake_ocr

    pages = list(reader.read_pages(str(jpg_path)))
    assert len(pages) == 1
    page = pages[0]
    assert reader.last_deskew["applied"] is True
    assert (page.width, page.height) == (raw_w, raw_h)
    idx = page.text.index("ТЕСТ012345ДЛИННАЯСТР")
    boxes = pipeline.project(Span(idx, idx + 20, "ИНН_ФЛ", 0.99), page)
    assert len(boxes) == 1
    assert page.axes_swapped is (exif_orient in (6, 8))
    if pad and exif_orient == 3:
        # Поворот на 180° оси не меняет: строка горизонтальна, рамка выше и ниже на 2 % высоты.
        h = exp_raw[3] - exp_raw[1]
        exp_raw = (exp_raw[0], exp_raw[1] - 0.02 * h, exp_raw[2], exp_raw[3] + 0.02 * h)
    for got, exp in zip(boxes[0].bbox, exp_raw):
        assert abs(got - exp) <= 1.0, f"exif={exif_orient} got={boxes[0].bbox} exp={exp_raw}"


@pytest.mark.parametrize("pdf_rot", [90, 270])
def test_pdf_scan_rotate_plus_tilt_exact_coordinates(pdf_rot: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """PDF-скан с /Rotate 90/270 + наклон 7° -> точные координаты при 150 DPI."""
    monkeypatch.delenv("PII_OCR_BOX_PAD", raising=False)
    monkeypatch.setenv("PII_DESKEW", "1")
    monkeypatch.setenv("PII_DESKEW_MAX_HALF_DIFF", "0")
    monkeypatch.setattr("pii.pages.fit_ocr_lines", lambda page, pixels, before_refinement=None: None)
    monkeypatch.setattr("pii.pages.deskew._estimate_from_points", lambda *_a, **_k: (7.0, 25.0, False))

    base = _make_synthetic_page(600, 800, n_lines=8)
    tilted, _ = _tilt_clockwise(base, 7.0)
    # В PDF кладем картинку, которую /Rotate развернет в tilted
    raw_img = cv2.rotate(tilted, cv2.ROTATE_90_COUNTERCLOCKWISE if pdf_rot == 90 else cv2.ROTATE_90_CLOCKWISE)
    pdf_path = tmp_path / f"scan_rot_{pdf_rot}.pdf"
    _make_scan_pdf_with_rotate(pdf_path, raw_img, rotate=pdf_rot)

    uh, uw = tilted.shape[:2]
    from pii.pages.deskew import deskew_matrix

    m_desk, _, _ = deskew_matrix(uw, uh, 7.0)
    inv_m = cv2.invertAffineTransform(m_desk)
    desk_box = (180.0, 260.0, 420.0, 290.0)
    exp_box = unproject_box(desk_box, inv_m, uw, uh)
    assert exp_box is not None

    calls = {"n": 0}

    def fake_ocr(_img, allow_cpu_fallback=True):
        calls["n"] += 1
        if calls["n"] == 1:
            return _make_ocr_lines_at_angle(7.0, n_lines=2, conf=0.97)
        return [
            _make_ocr_line("PDFТЕСТ123ДЛИННАЯСТР", desk_box, 0.0, 0.99),
            _make_ocr_line("СТРОКАДВА1ДЛИННАЯСТР", (180.0, 340.0, 420.0, 370.0), 0.0, 0.99),
        ]

    reader = object.__new__(PageReader)
    reader.file_number = 0
    reader._reset_orientation()
    reader.ocr = fake_ocr

    pages = list(reader.read_pages(str(pdf_path)))
    assert len(pages) == 1
    page = pages[0]
    assert reader.last_deskew["applied"] is True
    idx = page.text.index("PDFТЕСТ123ДЛИННАЯСТР")
    boxes = pipeline.project(Span(idx, idx + 20, "ИНН_ФЛ", 0.99), page)
    assert len(boxes) == 1
    # Допуск 1.5 px учитывает округление MediaBox PDFium 72 <-> 150 DPI
    for got, exp in zip(boxes[0].bbox, exp_box):
        assert abs(got - exp) <= 1.5, f"pdf_rot={pdf_rot} got={boxes[0].bbox} exp={exp_box}"


@pytest.mark.parametrize("pad", [None, "0.02,0.02"])
@pytest.mark.parametrize("rot_turn", [90, 270])
def test_scan_quarter_turn_plus_tilt_exact_coordinates(rot_turn: int, pad, monkeypatch: pytest.MonkeyPatch):
    """Дополнительный поворот 90/270° в read_oriented + наклон 8° -> точные координаты <= 1 px.
    Поправка рамок OCR на повёрнутой странице не применяется: рамка та же и с флагом."""
    if pad is None:
        monkeypatch.delenv("PII_OCR_BOX_PAD", raising=False)
    else:
        monkeypatch.setenv("PII_OCR_BOX_PAD", pad)
    monkeypatch.setenv("PII_DESKEW", "1")
    monkeypatch.setenv("PII_DESKEW_MAX_HALF_DIFF", "0")
    monkeypatch.setattr("pii.pages.fit_ocr_lines", lambda page, pixels, before_refinement=None: None)
    monkeypatch.setattr("pii.pages.deskew._estimate_from_points", lambda *_a, **_k: (8.0, 25.0, False))

    base = _make_synthetic_page(700, 900, n_lines=8)
    tilted_up, _ = _tilt_clockwise(base, 8.0)
    uh, uw = tilted_up.shape[:2]
    # Входной скан повёрнут так, чтобы read_oriented применил поворот rot_turn CW
    in_rot_code = cv2.ROTATE_90_COUNTERCLOCKWISE if rot_turn == 90 else cv2.ROTATE_90_CLOCKWISE
    sideways = cv2.rotate(tilted_up, in_rot_code)
    sh, sw = sideways.shape[:2]

    from pii.pages.deskew import deskew_matrix

    m_desk, _, _ = deskew_matrix(uw, uh, 8.0)
    inv_m = cv2.invertAffineTransform(m_desk)
    desk_box = (200.0, 260.0, 440.0, 290.0)
    up_box = unproject_box(desk_box, inv_m, uw, uh)
    assert up_box is not None
    l, t, r, b = up_box
    if rot_turn == 90:
        # read_oriented повернул на 90° CW -> обратно 270° CW: (t, uw - r, b, uw - l)
        exp_in = (t, uw - r, b, uw - l)
    else:
        # read_oriented повернул на 270° CW -> обратно 90° CW: (uh - b, l, uh - t, r)
        exp_in = (uh - b, l, uh - t, r)

    calls = {"n": 0}

    def fake_ocr(img, allow_cpu_fallback=True):
        calls["n"] += 1
        h, w = img.shape[:2]
        if calls["n"] == 1:
            return [
                _make_ocr_line("Строка один", (100.0, 50.0, 120.0, 350.0), 0.0, 0.90),
                _make_ocr_line("Строка два", (180.0, 50.0, 200.0, 350.0), 0.0, 0.90),
            ]
        # Проба в read_oriented: правильный угол — тот, который вернул портрет (w == uw, h == uh)
        if (w, h) == (uw, uh):
            # Различаем 90° и 270° по первому пикселю (или просто возвращаем уверенный текст на правильном повороте)
            # Если пробуется неправильный из пары (90/270), отличим по среднему яркости верхней полосы
            if np.array_equal(img, tilted_up):
                return _make_ocr_lines_at_angle(8.0, n_lines=3, conf=0.98)
            return _make_ocr_lines_at_angle(8.0, n_lines=3, conf=0.60)
        # Повторный OCR уже на выровненном холсте
        return [
            _make_ocr_line("КВАРТ01234ДЛИННАЯСТР", desk_box, 0.0, 0.99),
            _make_ocr_line("ВТОРАЯСТР1ДЛИННАЯСТР", (200.0, 340.0, 440.0, 370.0), 0.0, 0.99),
            _make_ocr_line("ТРЕТЬЯСТР2ДЛИННАЯСТР", (200.0, 420.0, 440.0, 450.0), 0.0, 0.99),
        ]

    reader = object.__new__(PageReader)
    reader.file_number = 0
    reader._reset_orientation()
    reader.ocr = fake_ocr

    page = reader._scan(0, sideways)
    assert reader.last_orientation["angle"] == rot_turn
    assert reader.last_deskew["applied"] is True
    assert (page.width, page.height) == (sw, sh)
    idx = page.text.index("КВАРТ01234ДЛИННАЯСТР")
    boxes = pipeline.project(Span(idx, idx + 20, "ИНН_ФЛ", 0.99), page)
    assert len(boxes) == 1
    for got, exp in zip(boxes[0].bbox, exp_in):
        assert abs(got - exp) <= 1.0, f"rot={rot_turn} got={boxes[0].bbox} exp={exp_in}"
    assert page.axes_swapped is True


def test_native_pdf_not_touched_by_deskew(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """PDF с текстовым слоем не проходит через deskew даже при PII_DESKEW=1."""
    monkeypatch.setenv("PII_DESKEW", "1")
    pdf_path = tmp_path / "native.pdf"
    _make_minimal_text_pdf(pdf_path)

    reader = object.__new__(PageReader)
    reader.file_number = 0
    reader._reset_orientation()

    def forbidden_ocr(_img, allow_cpu_fallback=True):
        raise AssertionError("OCR не должен вызываться для PDF с чистым текстовым слоем")

    reader.ocr = forbidden_ocr
    pages = list(reader.read_pages(str(pdf_path)))
    assert len(pages) == 1
    assert "Synthetic PDF" in pages[0].text
    assert reader.last_deskew["applied"] is False
    assert reader.last_deskew["reason"] == "skipped"


def test_rotate_image_preserves_border_background():
    gray_paper = np.full((400, 300, 3), 232, dtype=np.uint8)
    cv2.rectangle(gray_paper, (50, 50), (250, 350), (30, 30, 30), 2)
    warped, matrix = rotate_image(gray_paper, 10.0)
    assert matrix.shape == (2, 3)
    assert int(warped[0, 0, 0]) == 232


def test_estimate_ocr_skew_weights_long_lines_and_rejects_mixed():
    """Согласные длинные строки дают точный угол; одна длинная наклонная строка при несогласии остальных отклоняется."""
    lines = [
        _make_ocr_line("Длинная строка документа номер один", (50.0, 100.0, 650.0, 124.0), 7.5, 0.97),
        _make_ocr_line("Длинная строка документа номер два", (50.0, 160.0, 650.0, 184.0), 7.4, 0.97),
        _make_ocr_line("№1", (50.0, 220.0, 110.0, 240.0), 0.0, 0.95),
    ]
    ang, cnt = estimate_ocr_skew(lines)
    assert cnt == 2
    assert ang is not None and abs(ang - 7.45) <= 0.1

    # Смешанные направления: 1 очень длинная строка под +10° и 3 горизонтальных под 0° -> отказ!
    mixed = [
        _make_ocr_line("Очень длинная косая строка заголовка на всю страницу", (20.0, 80.0, 780.0, 104.0), 10.0, 0.98),
        _make_ocr_line("Горизонтальная строка 1", (50.0, 200.0, 280.0, 224.0), 0.0, 0.98),
        _make_ocr_line("Горизонтальная строка 2", (50.0, 260.0, 280.0, 284.0), 0.0, 0.98),
        _make_ocr_line("Горизонтальная строка 3", (50.0, 320.0, 280.0, 344.0), 0.0, 0.98),
    ]
    ang_m, cnt_m = estimate_ocr_skew(mixed)
    assert ang_m is None and cnt_m == 1


def test_halves_low_conf_telemetry_recorded(monkeypatch: pytest.MonkeyPatch):
    """При пустой нижней половине листа записывается half_status='half_low_conf' без ложного 0°."""
    monkeypatch.setenv("PII_DESKEW", "1")
    img = np.full((1000, 800, 3), 255, dtype=np.uint8)
    for i in range(5):
        cv2.putText(img, f"Top half only line {i}: 0123456789", (60, 80 + i * 55), cv2.FONT_HERSHEY_SIMPLEX, 0.75, (20, 20, 20), 2)
    tilted, _ = _tilt_clockwise(img, 8.0)
    _, _, matrix, info = maybe_deskew(
        lambda _i, allow_cpu_fallback=True: _make_ocr_lines_at_angle(0.0, n_lines=4, conf=0.98),
        tilted,
        _make_ocr_lines_at_angle(8.0, n_lines=4, conf=0.96),
    )
    assert info["half_status"] == "half_low_conf"
    assert matrix is not None and info["applied"] is True


def test_downscaled_large_raster_plus_tilt_exact_coordinates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Растр > 6M px (уменьшение в read_image) + наклон 7° -> точные координаты до 1.5 px."""
    monkeypatch.delenv("PII_OCR_BOX_PAD", raising=False)
    monkeypatch.setenv("PII_DESKEW", "1")
    monkeypatch.setenv("PII_DESKEW_MAX_HALF_DIFF", "0")
    monkeypatch.setattr("pii.pages.fit_ocr_lines", lambda page, pixels, before_refinement=None: None)
    monkeypatch.setattr("pii.pages.deskew._estimate_from_points", lambda *_a, **_k: (7.0, 25.0, False))

    # 3000 x 3000 = 9M px (> MAX_PIXELS=6M) -> read_image уменьшит по scale = sqrt(6/9)
    raw_w, raw_h = 3000, 3000
    img = np.full((raw_h, raw_w, 3), 255, dtype=np.uint8)
    for i in range(6):
        cv2.putText(img, f"Large raster line {i}", (300, 400 + i * 220), cv2.FONT_HERSHEY_SIMPLEX, 2.0, (20, 20, 20), 4)
    png_path = tmp_path / "large_9m.png"
    cv2.imwrite(str(png_path), img)

    from pii.pages.deskew import deskew_matrix
    from pii.pages.raster import ratio

    scale = ratio(raw_w, raw_h)
    sw, sh = int(raw_w * scale), int(raw_h * scale)
    m_desk, _, _ = deskew_matrix(sw, sh, 7.0)
    inv_m = cv2.invertAffineTransform(m_desk)
    desk_box = (600.0, 800.0, 1200.0, 860.0)
    small_box = unproject_box(desk_box, inv_m, sw, sh)
    assert small_box is not None
    sx, sy = raw_w / sw, raw_h / sh
    exp_full = (small_box[0] * sx, small_box[1] * sy, small_box[2] * sx, small_box[3] * sy)

    calls = {"n": 0}

    def fake_ocr(_img, allow_cpu_fallback=True):
        calls["n"] += 1
        if calls["n"] == 1:
            return _make_ocr_lines_at_angle(7.0, n_lines=2, conf=0.97)
        return [
            _make_ocr_line("РАСТР01234ДЛИННАЯСТР", desk_box, 0.0, 0.99),
            _make_ocr_line("ВТОРАЯСТР1ДЛИННАЯСТР", (600.0, 960.0, 1200.0, 1020.0), 0.0, 0.99),
        ]

    reader = object.__new__(PageReader)
    reader.file_number = 0
    reader._reset_orientation()
    reader.ocr = fake_ocr

    pages = list(reader.read_pages(str(png_path)))
    assert len(pages) == 1
    page = pages[0]
    assert reader.last_deskew["applied"] is True
    assert (page.width, page.height) == (raw_w, raw_h)
    idx = page.text.index("РАСТР01234ДЛИННАЯСТР")
    boxes = pipeline.project(Span(idx, idx + 20, "ИНН_ФЛ", 0.99), page)
    assert len(boxes) == 1
    for got, exp in zip(boxes[0].bbox, exp_full):
        assert abs(got - exp) <= 1.5, f"got={boxes[0].bbox} exp={exp_full}"


@pytest.mark.parametrize(("rot_turn", "angle_cw"), [(0, 0.0), (0, 20.0), (0, -20.0), (90, 15.0), (180, 15.0), (270, 15.0)])
def test_scope_continues_house_holds_at_tilts_and_quarter_turns(rot_turn: int, angle_cw: float, monkeypatch: pytest.MonkeyPatch):
    """Правило продолжения адреса работает в координатах чтения на 0°, ±20° и 90/180/270°+15°."""
    from pii.pages import _attach_reading_glyphs, _orient
    from pii.pages.deskew import deskew_matrix
    from pii.rules.scope import _continues_house

    l1, l2 = "ул. Ленина, д. 10", "кв. 42"
    text = f"{l1}\n{l2}"
    if angle_cw != 0.0:
        m, w, h = deskew_matrix(900, 1200, angle_cw)
    else:
        m, w, h = None, 900, 1200
    x0, y0 = w * 0.4, h * 0.45
    gs: list[Glyph | None] = []
    for i, ch in enumerate(l1):
        gs.append(Glyph((x0 + i * 14, y0, x0 + (i + 1) * 14, y0 + 24), 0, 0, "ocr") if not ch.isspace() else None)
    gs.append(None)
    for i, ch in enumerate(l2):
        gs.append(Glyph((x0 + i * 14, y0 + 34, x0 + (i + 1) * 14, y0 + 58), 1, 0, "ocr") if not ch.isspace() else None)
    page = Page(0, w, h, text, gs)
    reading_boxes = [g.bbox if g is not None else None for g in page.glyphs]
    if m is not None:
        page = unproject_page(page, m, 900, 1200)
    if rot_turn or angle_cw:
        _attach_reading_glyphs(page, reading_boxes)
    if rot_turn:
        page = _orient(page, 1, rot_turn)
    selected = [Span(0, 10, "УЛИЦА", 0.99), Span(12, 17, "ДОМ_КВАРТИРА", 0.99)]
    cand = Span(18, 24, "ДОМ_КВАРТИРА", 0.95)
    assert _continues_house(page, cand, selected) is True

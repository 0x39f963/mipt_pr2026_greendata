"""Поправка высоты рамок из OCR: только строки из OCR, PDF и смешанные строки без изменений."""

import os
import unittest
from unittest import mock

from pii import pipeline
from pii.contracts import Glyph, Page, Span


def _page(sources, top=10.0, bottom=30.0, height=100):
    text = "ab cd"
    glyphs = []
    for i, ch in enumerate(text):
        line = 0 if i < 3 else 1
        y = 0.0 if line == 0 else 40.0
        glyphs.append(Glyph((10.0 * i, top + y, 10.0 * i + 8, bottom + y), line, 0, sources[line]))
    return Page(0, 200, height, text, glyphs)


class OcrBoxPadTest(unittest.TestCase):
    def project(self, page, pad):
        env = {"PII_OCR_BOX_PAD": pad} if pad is not None else {}
        with mock.patch.dict(os.environ, env, clear=False):
            if pad is None:
                os.environ.pop("PII_OCR_BOX_PAD", None)
            return [b.bbox for b in pipeline.project(Span(0, 5, "ИМЯ", 0.9), page)]

    def test_off_by_default(self):
        page = _page(("ocr", "ocr"))
        self.assertEqual(self.project(page, None), [(0.0, 10.0, 28.0, 30.0), (30.0, 50.0, 48.0, 70.0)])

    def test_ocr_lines_grow(self):
        boxes = self.project(_page(("ocr", "ocr")), "0.02,0.02")
        self.assertEqual([tuple(round(v, 6) for v in b) for b in boxes],
                         [(0.0, 9.6, 28.0, 30.4), (30.0, 49.6, 48.0, 70.4)])

    def test_pdf_line_unchanged(self):
        boxes = self.project(_page(("pdf", "ocr")), "0.02,0.02")
        self.assertEqual(boxes[0], (0.0, 10.0, 28.0, 30.0))
        self.assertAlmostEqual(boxes[1][1], 49.6)

    def test_mixed_line_unchanged(self):
        page = _page(("ocr", "ocr"))
        page.glyphs[1] = Glyph(page.glyphs[1].bbox, 0, 0, "pdf")
        self.assertEqual(self.project(page, "0.02,0.02")[0], (0.0, 10.0, 28.0, 30.0))

    def test_clipped_to_page(self):
        page = _page(("ocr", "ocr"), top=0.5, bottom=59.0, height=100)
        boxes = self.project(page, "0.1,0.1")
        self.assertEqual(boxes[0][1], 0.0)
        self.assertEqual(boxes[1][3], 100.0)

    def test_bad_values_disable(self):
        page = _page(("ocr", "ocr"))
        base = self.project(page, None)
        for raw in ("x", "0.02", "-0.01,0.02", "0.5,0.02", "nan,0.02", "0,02,0,02"):
            self.assertEqual(self.project(page, raw), base, raw)

    def test_asymmetric(self):
        boxes = self.project(_page(("ocr", "ocr")), "0.01,0.04")
        self.assertEqual(tuple(round(v, 6) for v in boxes[0]), (0.0, 9.8, 28.0, 30.8))

    def test_type_and_confidence_kept(self):
        with mock.patch.dict(os.environ, {"PII_OCR_BOX_PAD": "0.02,0.02"}):
            boxes = pipeline.project(Span(0, 5, "EMAIL", 0.37), _page(("ocr", "ocr")))
        self.assertEqual({(b.type, b.confidence) for b in boxes}, {("EMAIL", 0.37)})

    def test_pdf_caption_ocr_value_grows(self):
        # В одной физической строке подпись из слоя PDF, значение из OCR:
        # проверяются только символы значения, рамка значения растёт.
        text = "Ab cd"
        glyphs = [Glyph((10.0 * i, 10.0, 10.0 * i + 8, 30.0), 0, 0, "pdf" if i < 3 else "ocr") for i in range(5)]
        page = Page(0, 200, 100, text, glyphs)
        # Вся строка целиком смешанная: без изменений.
        self.assertEqual(self.project(page, "0.02,0.02"), [(0.0, 10.0, 48.0, 30.0)])
        with mock.patch.dict(os.environ, {"PII_OCR_BOX_PAD": "0.02,0.02"}):
            value = [b.bbox for b in pipeline.project(Span(3, 5, "ИМЯ", 0.9), page)]
            caption = [b.bbox for b in pipeline.project(Span(0, 2, "ИМЯ", 0.9), page)]
        self.assertEqual([tuple(round(v, 6) for v in b) for b in value], [(30.0, 9.6, 48.0, 30.4)])
        self.assertEqual(caption, [(0.0, 10.0, 18.0, 30.0)])

    def test_space_without_box_ignored(self):
        page = _page(("ocr", "ocr"))
        page.glyphs[2] = None
        boxes = self.project(page, "0.02,0.02")
        self.assertEqual(tuple(round(v, 6) for v in boxes[0]), (0.0, 9.6, 18.0, 30.4))

    def test_rotated_page_unchanged(self):
        # После обратного поворота на 90/270° высота рамки страницы не высота строки.
        page = _page(("ocr", "ocr"))
        page.axes_swapped = True
        self.assertEqual(self.project(page, "0.02,0.02"), self.project(page, None))


if __name__ == "__main__":
    unittest.main()

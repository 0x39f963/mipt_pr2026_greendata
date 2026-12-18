"""Сбои на границе JSONL и конвейера. Только вымышленные документы и заглушки."""

import io
import json
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, Mock, patch

import predict
from pii.contracts import Box, Glyph, Page, Span


def doc(i, text="пример"):
    return json.dumps({"id": f"скрытый-{i}", "text": text}, ensure_ascii=False).encode()


class FailureTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.src = Path(temp.name)
        self.dst = self.src / "out"
        self.search = Mock()
        self.reader = Mock()
        self.build = Mock(return_value=self.search)
        self.detectors = Mock(return_value=[])

    def check_run(self, lines, expected, images=()):
        if lines is not None:
            (self.src / "text_input.jsonl").write_bytes(b"\n".join(lines))
        if images:
            (self.src / "images").mkdir()
            for name in images:
                (self.src / "images" / name).touch()
        stream = io.StringIO()
        with (patch.object(predict, "build_detectors", self.detectors),
              patch.object(predict, "build_reader", return_value=self.reader),
              patch("experiments.upgrade.build", self.build),
              redirect_stdout(stream), redirect_stderr(stream)):
            status = predict.main(["--input", str(self.src), "--output", str(self.dst)])
        self.assertEqual(status, expected)
        self.log = stream.getvalue()
        self.assertNotIn("скрытый", self.log)
        self.assertNotIn("пример", self.log)
        self.assertEqual({p.name for p in self.dst.iterdir()}, {"text_pred.jsonl", "img_pred.jsonl"})
        return [[json.loads(line) for line in (self.dst / filename).read_bytes().splitlines()]
                for filename in ("text_pred.jsonl", "img_pred.jsonl")]

    def test_recover_short_batch_without_duplicates(self):
        self.search.detect_many.side_effect = [[[]], [[]], [[]]]
        texts, images = self.check_run([doc(1), doc(2)], 0)
        self.assertEqual([r["id"] for r in texts], ["скрытый-1", "скрытый-2"])
        self.assertEqual(self.search.detect_many.call_count, 3)
        self.assertEqual(images, [])

    def test_bad_document_and_later_batch(self):
        def detect(texts):
            if "скрытый" in texts:
                raise RuntimeError("скрытый")
            return [[Span(0, 1, "ИМЯ", .86436)] for _ in texts]

        self.search.detect_many.side_effect = detect
        lines = [doc(i) for i in range(200)]
        lines[130] = doc(130, "скрытый")
        rows, _ = self.check_run(lines, 1)
        self.assertEqual([row["id"] for row in rows], [f"скрытый-{i}" for i in range(200)])
        self.assertEqual([i for i, row in enumerate(rows) if not row["entities"]], [130])
        self.assertEqual(rows[-1]["entities"][0]["confidence"], .8644)
        self.assertIn("Всего ошибок: 1", self.log)

    def test_damaged_input(self):
        self.search.detect_many.side_effect = lambda texts: [[] for _ in texts]
        rows, _ = self.check_run([doc(1), b'{"id":', b'\xff', b'{}', b'{"id": 4}', doc(5, None), doc(6)], 1)
        self.assertEqual([row["id"] for row in rows], ["скрытый-1", 4, "скрытый-5", "скрытый-6"])
        self.assertIn("Всего ошибок: 5", self.log)

    def test_addon_error_keeps_basic_detection(self):
        self.detectors.return_value = [Mock()]
        self.search.detect_many.side_effect = ValueError("дополнительная модель")
        with patch.object(predict.pipeline, "detect_many",
                          return_value=[[Span(0, 1, "ИМЯ", .82)]]) as core:
            rows, _ = self.check_run([doc(1)], 1)
        self.assertEqual(rows[0]["entities"][0]["type"], "ИМЯ")
        self.assertEqual(core.call_count, 1)

    def test_optional_model_failed_load(self):
        self.detectors.return_value = [Mock()]
        self.build.side_effect = ValueError("нет весов")
        with patch.object(predict.pipeline, "detect_many",
                          return_value=[[Span(0, 1, "ИМЯ", .82)]]):
            rows, _ = self.check_run([doc(2)], 1)
        self.assertEqual(rows[0]["entities"][0]["type"], "ИМЯ")
        self.assertIn("загрузка добавок", self.log)

    def test_pages_and_files_after_errors(self):
        self.build.side_effect = RuntimeError("скрытый")
        self.reader.read_pages.side_effect = [
            RuntimeError("скрытый"), [Page(0, 1, 1), Page(1, 0, 0), Page(2, 1, 1)], [Page(0, 1, 1)]
        ]
        with (patch.object(predict.pipeline, "detect_page", return_value=[Span(0, 1, "ИМЯ", .8)]),
              patch.object(predict.pipeline, "project", side_effect=[
                  RuntimeError("скрытый"), [Box((0, 0, 1, 1), "ИМЯ", .8)], []
              ])):
            texts, pages = self.check_run([doc(1)], 1, ["a.pdf", "b.pdf", "скрытый.jpg", "скрытый.png"])
        self.assertEqual(texts, [])
        self.assertEqual([row["page"] for row in pages], [0, 1, 2, 0])
        self.assertEqual([len(row["entities"]) for row in pages], [0, 0, 1, 0])
        self.assertIn("находок без места на странице: 1", self.log)
        self.assertIn("Всего ошибок: 6", self.log)

    def test_detector_init(self):
        self.detectors.side_effect = RuntimeError("скрытый")
        self.assertEqual(self.check_run([doc(1)], 1), [[], []])
        self.assertIn("Всего ошибок: 1", self.log)

    def test_no_false_success_if_projection_lost(self):
        self.reader.read_pages.return_value = [Page(0, 10, 10, "Я", [None])]
        with patch.object(predict.pipeline, "detect_page", return_value=[Span(0, 1, "ИМЯ", .9)]):
            _, rows = self.check_run(None, 1, ["a.jpg"])
        self.assertEqual(rows[0]["entities"], [])
        self.assertIn("находок без места на странице: 1", self.log)

    def test_duplicate_id_returns_error(self):
        self.search.detect_many.return_value = [[], []]
        texts, _ = self.check_run([doc(1), doc(1, "другая запись")], 1)
        self.assertEqual(len(texts), 2)
        self.assertIn("повтор идентификатора текста: 1", self.log)

    def test_one_output_fails(self):
        self.search.detect_many.return_value = [[]]
        self.reader.read_pages.return_value = [Page(0, 1, 1)]
        replace = predict.os.replace

        def fail_text(src, dst):
            if dst.name == "text_pred.jsonl":
                raise OSError("скрытый")
            replace(src, dst)

        with (patch.object(predict.os, "replace", side_effect=fail_text),
              patch.object(predict.pipeline, "detect_page", return_value=[])):
            texts, pages = self.check_run([doc(1)], 1, ["b.jpg"])
        self.assertEqual(texts, [])
        self.assertEqual(pages, [{"id": "b", "page": 0, "entities": []}])
        self.assertIn("Всего ошибок: 1", self.log)

    def test_detector_failure_preserves_other_answers_and_resets(self):
        broken = Mock()
        broken.detect_many.side_effect = RuntimeError("скрытый")
        broken.detect.side_effect = [RuntimeError("скрытый"), [], [], []]
        good = Mock()
        good.detect_many.return_value = [[Span(0, 1, "ИМЯ", .8)]] * 2
        self.search.detect_many.side_effect = lambda texts: predict.pipeline._collect(texts, [broken, good])
        lines = [doc(1), doc(2)]
        partial, _ = self.check_run(lines, 1)
        self.assertEqual([len(row["entities"]) for row in partial], [1, 1])
        self.assertIn("отказы детекторов: 1", self.log)
        recovered, _ = self.check_run(lines, 0)
        self.assertEqual(recovered, partial)
        self.assertNotIn("отказы детекторов", self.log)

    def test_detector_failure_in_discarded_batch(self):
        detector = Mock()
        detector.detect_many.side_effect = RuntimeError("скрытый")
        detector.detect.side_effect = [RuntimeError("скрытый"), [], [], []]

        def detect(texts):
            rows = predict.pipeline._safe(detector, texts)
            if len(texts) > 1:
                raise RuntimeError("скрытый")
            return rows

        self.search.detect_many.side_effect = detect
        rows, _ = self.check_run([doc(1), doc(2)], 0)
        self.assertEqual(len(rows), 2)
        self.assertNotIn("отказы детекторов", self.log)

    def test_page_detector_failure(self):
        detector = Mock()
        detector.detect_many.side_effect = RuntimeError("скрытый")
        detector.detect.side_effect = RuntimeError("скрытый")
        self.detectors.return_value = [detector]
        self.reader.read_pages.return_value = [Page(0, 1, 1)]
        _, pages = self.check_run([], 1, ["a.pdf"])
        self.assertEqual(pages, [{"id": "a", "page": 0, "entities": []}])
        self.assertIn("отказы детекторов: 1", self.log)

    def test_missing_input_before_nested_output(self):
        self.src = self.src / "скрытый"
        self.dst = self.src / "out"
        self.assertEqual(self.check_run(None, 1), [[], []])
        self.detectors.assert_not_called()
        self.assertIn("нет входного каталога: 1", self.log)

    def test_images_only(self):
        self.reader.read_pages.return_value = [Page(0, 10, 10)]
        texts, pages = self.check_run(None, 0, ["a.png"])
        self.build.assert_not_called()
        self.assertEqual(texts, [])
        self.assertEqual(pages, [{"id": "a", "page": 0, "entities": []}])

    def test_partial_ocr_keeps_text_and_counts_once(self):
        # Загружаем только сам PageReader. PDFium, OCR и обработку пикселей заменяем.
        path = Path(predict.__file__).parent / "pii/pages/__init__.py"
        spec = spec_from_file_location("_test_pages", path)
        pages = module_from_spec(spec)
        stubs = {f"_test_pages.{name}": Mock() for name in (
            "layout", "line_metrics", "ocr", "raster", "rotation", "tables"
        )}
        stubs.update({"pypdfium2": Mock(), "pypdfium2.raw": Mock()})
        with patch.dict(sys.modules, stubs):
            spec.loader.exec_module(pages)

        pdf_page = Mock()
        pdf_page.get_bbox.return_value = (0, 0, 48, 48)
        pdf_page.get_rotation.return_value = 0
        pdf_page.get_objects.return_value = [object()]
        pdf_page.get_textpage.return_value.count_chars.return_value = 1
        pixels = MagicMock(shape=(100, 100))
        pixels.min.return_value, pixels.max.return_value = 0, 255
        pdf_page.render.return_value.to_numpy.return_value = pixels
        document = MagicMock()
        document.__enter__.side_effect = [[pdf_page, pdf_page], [pdf_page]]
        pages.pdf.PdfDocument.return_value = document
        pages.ratio.return_value = 1
        pages._grid = Mock(return_value=False)
        fragment = Mock(ink=(1, 1, 3, 3), text="Я")
        pages._native = Mock(side_effect=lambda *args: ([fragment], 0, False))
        pages.from_ocr.return_value = []
        pages.compose.side_effect = lambda n, w, h, parts, grid: Page(
            n, w, h, parts[0].text, [Glyph(parts[0].ink, 0)]
        )
        self.reader = pages.PageReader()
        self.reader.ocr.side_effect = [RuntimeError("скрытый"), [], []]
        self.search.detect_many.return_value = [[]]
        with patch.object(predict.pipeline, "detect_page", side_effect=lambda page, _: [
            Span(0, 1, "ИМЯ", .9)] if page.text == "Я" else []):
            texts, rows = self.check_run([doc(1)], 1, ["a.pdf", "b.pdf"])
        self.assertEqual(len(texts), 1)
        self.assertEqual([(r["id"], r["page"]) for r in rows], [("a", 0), ("a", 1), ("b", 0)])
        self.assertEqual([r["entities"][0]["bbox"] for r in rows], [[1, 1, 3, 3]] * 3)
        self.assertIn("неполный OCR: 1", self.log)
        self.assertIn("Всего ошибок: 1", self.log)

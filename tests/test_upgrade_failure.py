"""Сбои на границе JSONL, конфигурации, загрузки моделей и конвейера. Только вымышленные документы."""

import io
import json
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, Mock, patch

import cv2
import numpy as np

import predict
from pii.contracts import Box, Glyph, Page, ResourceLoadError, Span
from pii.pages import PageReader
from pii.pages.rotation import read_oriented


def doc(i, text="пример"):
    return json.dumps({"id": f"скрытый-{i}", "text": text}, ensure_ascii=False).encode()


def _write_png(path: Path) -> None:
    img = np.full((64, 160, 3), 255, dtype=np.uint8)
    cv2.putText(img, "DEMO", (10, 42), cv2.FONT_HERSHEY_SIMPLEX, 1.0, (0, 0, 0), 2)
    ok = cv2.imwrite(str(path), img)
    assert ok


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

    def _clean_env(self, overrides=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith("PII_")}
        if overrides:
            env.update(overrides)
        return env

    def check_run(self, lines, expected, images=(), *, expect_outputs=True, env=None):
        if lines is not None:
            (self.src / "text_input.jsonl").write_bytes(b"\n".join(lines))
        if images:
            (self.src / "images").mkdir(exist_ok=True)
            for name in images:
                (self.src / "images" / name).touch()
        stream = io.StringIO()
        env_patch = patch.dict(os.environ, self._clean_env(env), clear=True)
        with (env_patch,
              patch.object(predict, "build_detectors", self.detectors),
              patch.object(predict, "build_reader", return_value=self.reader),
              patch("experiments.upgrade.build", self.build),
              redirect_stdout(stream), redirect_stderr(stream)):
            status = predict.main(["--input", str(self.src), "--output", str(self.dst)])
        self.assertEqual(status, expected)
        self.log = stream.getvalue()
        self.assertNotIn("скрытый", self.log)
        self.assertNotIn("пример", self.log)
        if expect_outputs:
            self.assertEqual({p.name for p in self.dst.iterdir()}, {"text_pred.jsonl", "img_pred.jsonl"})
            return [[json.loads(line) for line in (self.dst / filename).read_bytes().splitlines()]
                    for filename in ("text_pred.jsonl", "img_pred.jsonl")]
        for name in ("text_pred.jsonl", "img_pred.jsonl"):
            self.assertFalse((self.dst / name).exists(), f"Не должен публиковаться {name}")
        return [[], []]

    def test_recover_short_batch_without_duplicates(self):
        self.search.detect_many.side_effect = [[[]], [[]], [[]]]
        texts, images = self.check_run([doc(1), doc(2)], 0)
        self.assertEqual([r["id"] for r in texts], ["скрытый-1", "скрытый-2"])
        self.assertEqual(self.search.detect_many.call_count, 3)
        self.assertEqual(images, [])

    def test_bad_document_and_later_batch_warning_rc0(self):
        """Повреждённые записи (включая одиночный суррогат Unicode) с 3 детекторами -> warning, rc=0."""
        self.detectors.return_value = [Mock(), Mock(), Mock()]
        self.search.detect_many.side_effect = lambda texts: [[Span(0, 1, "ИМЯ", .86436)] for _ in texts]
        lines = [doc(i) for i in range(200)]
        # Одиночный суррогат Unicode, валидный на уровне JSON, но невалидный в UTF-8.
        lines[130] = b'{"id": "\xd1\x81\xd0\xba\xd1\x80\xd1\x8b\xd1\x82\xd1\x8b\xd0\xb9-130", "text": "\\ud800"}'
        lines[131] = doc(131, None)
        with patch.object(predict.pipeline, "detect_many") as core:
            rows, _ = self.check_run(lines, 0)
        core.assert_not_called()
        self.assertEqual([row["id"] for row in rows], [f"скрытый-{i}" for i in range(200)])
        self.assertEqual([i for i, row in enumerate(rows) if not row["entities"]], [130, 131])
        self.assertEqual(rows[-1]["entities"][0]["confidence"], .8644)
        self.assertIn("Предупреждение — нечитаемые строки: 2", self.log)

    def test_text_input_read_error_preserves_images_warning_rc0(self):
        """Ошибка чтения text_input.jsonl при исправном изображении -> warning, ответ страницы сохранён, rc=0."""
        self.detectors.return_value = [Mock(), Mock(), Mock()]
        self.reader.read_pages.return_value = [Page(0, 10, 10)]
        real_open = Path.open

        def fail_text_open(path_self, *args, **kwargs):
            mode = args[0] if args else kwargs.get("mode", "r")
            if path_self.name == "text_input.jsonl" and "r" in mode:
                raise PermissionError("скрытый")
            return real_open(path_self, *args, **kwargs)

        with (patch.object(Path, "open", fail_text_open),
              patch.object(predict.pipeline, "detect_page", return_value=[])):
            texts, pages = self.check_run([doc(1)], 0, ["ok.png"])
        self.assertEqual(texts, [])
        self.assertEqual(pages, [{"id": "ok", "page": 0, "entities": []}])
        self.assertIn("Предупреждение — чтение текстов: 1", self.log)

    def test_damaged_input_warning_rc0(self):
        self.detectors.return_value = [Mock(), Mock(), Mock()]
        self.search.detect_many.side_effect = lambda texts: [[] for _ in texts]
        rows, _ = self.check_run([doc(1), b'{"id":', b'\xff', b'{}', b'{"id": 4}', doc(5, None), doc(6)], 0)
        self.assertEqual([row["id"] for row in rows], ["скрытый-1", 4, "скрытый-5", "скрытый-6"])
        self.assertIn("Предупреждение — нечитаемые строки: 5", self.log)

    def test_addon_error_keeps_basic_detection_and_returns_error(self):
        self.detectors.return_value = [Mock(), Mock(), Mock()]
        self.search.detect_many.side_effect = ValueError("дополнительная модель")
        with patch.object(predict.pipeline, "detect_many",
                          return_value=[[Span(0, 1, "ИМЯ", .82)]]) as core:
            rows, _ = self.check_run([doc(1)], 1)
        self.assertEqual(rows[0]["entities"][0]["type"], "ИМЯ")
        self.assertEqual(core.call_count, 1)
        self.assertIn("отказ добавки: 1", self.log)

    def test_explicit_missing_resource_stops_any_profile_before_publishing(self):
        """Ошибка загрузки явно заданного ресурса останавливает любой профиль (main, upgrade, candidate, release)."""
        # 1) main с явно заданным отсутствующим PII_CONTEXT или PII_NYM (реальный upgrade.build + TextPipeline)
        guard_wrap = Mock()
        guard_wrap.detector = Mock(threshold=0.95)
        self.detectors.return_value = [Mock(), Mock(), guard_wrap]
        (self.src / "text_input.jsonl").write_bytes(doc(1))
        for env_key, expected_name in (
            ("PII_CONTEXT", "context.npz"),
            ("PII_NYM", "nym-pii-multilingual"),
        ):
            missing = str(self.src / f"missing_{expected_name}")
            stream = io.StringIO()
            with (self.subTest(profile="main", key=env_key),
                  patch.dict(os.environ, self._clean_env({"PII_PROFILE": "main", env_key: missing}), clear=True),
                  patch.object(predict, "build_detectors", self.detectors),
                  patch.object(predict.pipeline, "detect_many") as core,
                  redirect_stdout(stream), redirect_stderr(stream)):
                status = predict.main(["--input", str(self.src), "--output", str(self.dst)])
            log = stream.getvalue()
            self.assertEqual(status, 1)
            core.assert_not_called()
            self.assertFalse((self.dst / "text_pred.jsonl").exists())
            self.assertFalse((self.dst / "img_pred.jsonl").exists())
            self.assertIn(expected_name, log)
            self.assertIn("Переход на резервный поиск отключён", log)

        # 2) upgrade / candidate при сбое upgrade.build также останавливаются до публикации без резерва
        self.build.side_effect = ValueError("нет весов")
        for prof in ("upgrade", "candidate"):
            with (self.subTest(profile=prof),
                  patch.object(predict.pipeline, "detect_many") as core):
                self.check_run([doc(2)], 1, expect_outputs=False, env={"PII_PROFILE": prof})
            core.assert_not_called()
            self.assertIn("Переход на резервный поиск отключён", self.log)

    def test_delivery_mode_stops_before_publishing_on_failed_resource_load(self):
        self.detectors.return_value = [Mock(), Mock(), Mock()]
        self.build.side_effect = ResourceLoadError("fastino", FileNotFoundError("скрытый"))
        self.reader.read_pages.return_value = [Page(0, 1, 1)]
        for extra in ({}, {"PII_PROFILE": "release"}):
            with (self.subTest(env=extra),
                  patch.object(predict.pipeline, "detect_many") as core):
                self.check_run([doc(2)], 1, ["a.png"], expect_outputs=False, env=extra)
            core.assert_not_called()
            self.assertIn(
                "Остановка: ошибка загрузки (ресурсы поставки): ресурс «fastino» не загружен (FileNotFoundError)",
                self.log,
            )
            self.assertIn("Переход на резервный поиск отключён", self.log)
            self.assertIn("загрузка ресурсов поставки: 1", self.log)
            self.assertNotIn("загрузка добавок", self.log)

    def test_delivery_mode_stops_with_real_build_missing_model(self):
        self.detectors.return_value = [Mock()]
        empty_models = self.src / "empty_models"
        empty_models.mkdir()
        (self.src / "text_input.jsonl").write_bytes(doc(1))
        stream = io.StringIO()
        with (patch.dict(os.environ, self._clean_env(), clear=True),
              patch.object(predict, "MODELS", empty_models),
              patch.object(predict, "build_detectors", self.detectors),
              patch.object(predict.pipeline, "detect_many") as core,
              redirect_stdout(stream), redirect_stderr(stream)):
            status = predict.main(["--input", str(self.src), "--output", str(self.dst)])
        log = stream.getvalue()
        self.assertEqual(status, 1)
        core.assert_not_called()
        self.assertFalse((self.dst / "text_pred.jsonl").exists())
        self.assertFalse((self.dst / "img_pred.jsonl").exists())
        self.assertIn("nym-pii-multilingual", log)
        self.assertIn("Переход на резервный поиск отключён", log)

    def test_typo_profile_stops_before_publishing_without_fallback(self):
        """Опечатка в PII_PROFILE не отключает строгую проверку и не переходит на резерв."""
        self.detectors.return_value = [Mock()]
        for bad_profile in ("releaze", "RELEASE", "unknown_mode"):
            with (self.subTest(profile=bad_profile),
                  patch.object(predict.pipeline, "detect_many") as core):
                self.check_run([doc(1)], 1, expect_outputs=False, env={"PII_PROFILE": bad_profile})
            core.assert_not_called()
            self.detectors.assert_not_called()
            self.assertIn("Неизвестный профиль PII_PROFILE", self.log)
            self.assertIn("ошибка конфигурации: 1", self.log)

    def test_image_only_validates_config_and_flags(self):
        """На входе только с изображениями профиль и переключатели проверяются до обработки."""
        self.detectors.return_value = [Mock()]
        self.reader.read_pages.return_value = [Page(0, 10, 10)]
        for bad_env in ({"PII_PROFILE": "bad"}, {"PII_DISABLE_PAN": "maybe"}, {"PII_OCR": "huge"}):
            with self.subTest(env=bad_env):
                self.check_run(None, 1, ["a.png"], expect_outputs=False, env=bad_env)
            self.detectors.assert_not_called()
            self.reader.read_pages.assert_not_called()
            self.assertIn("ошибка конфигурации: 1", self.log)

    def test_reused_output_dir_clears_stale_results_on_load_stop(self):
        """При остановке на загрузке старые файлы результатов в повторном каталоге удаляются."""
        self.dst.mkdir(parents=True, exist_ok=True)
        (self.dst / "text_pred.jsonl").write_text('{"id":"old","entities":[]}\n', encoding="utf-8")
        (self.dst / "img_pred.jsonl").write_text('{"id":"old","page":0,"entities":[]}\n', encoding="utf-8")
        (self.dst / "keep_me.txt").write_text("unrelated", encoding="utf-8")
        self.detectors.side_effect = ResourceLoadError("rubert-base-pii-ner", FileNotFoundError("скрытый"))
        self.check_run([doc(1)], 1, expect_outputs=False)
        self.assertTrue((self.dst / "keep_me.txt").is_file())

    def test_reused_output_dir_reports_cleanup_error(self):
        """Невозможность удалить старые файлы результатов диагностируется явно, без утечки ПДн."""
        self.dst.mkdir(parents=True, exist_ok=True)
        (self.dst / "text_pred.jsonl").write_text('{"id":"old","entities":[]}\n', encoding="utf-8")
        (self.dst / "img_pred.jsonl").write_text('{"id":"old","page":0,"entities":[]}\n', encoding="utf-8")
        stream = io.StringIO()
        with (patch.dict(os.environ, self._clean_env({"PII_PROFILE": "bad"}), clear=True),
              patch.object(Path, "unlink", side_effect=PermissionError("скрытый")),
              redirect_stdout(stream), redirect_stderr(stream)):
            status = predict.main(["--input", str(self.src), "--output", str(self.dst)])
        log = stream.getvalue()
        self.assertEqual(status, 1)
        self.assertNotIn("скрытый", log)
        self.assertIn("Ошибка очистки предыдущего файла результата text_pred.jsonl (PermissionError)", log)
        self.assertIn("Ошибка очистки предыдущего файла результата img_pred.jsonl (PermissionError)", log)
        self.assertIn("очистка предыдущих результатов: 2", log)

    def test_real_page_reader_two_pngs_missing_det_and_rec_models(self):
        """Настоящий PageReader с двумя PNG и отсутствующими весами det/rec останавливается до публикации."""
        self.detectors.return_value = [Mock()]
        img_dir = self.src / "images"
        img_dir.mkdir()
        _write_png(img_dir / "img1.png")
        _write_png(img_dir / "img2.png")

        # Случай 1: пустой каталог моделей -> нет PP-OCRv6_small_det_onnx
        empty_models = self.src / "empty_models"
        empty_models.mkdir()
        stream = io.StringIO()
        with (patch.dict(os.environ, self._clean_env(), clear=True),
              patch.object(predict, "MODELS", empty_models),
              patch.object(predict, "use_gpu", return_value=False),
              patch.object(predict, "build_detectors", self.detectors),
              redirect_stdout(stream), redirect_stderr(stream)):
            status = predict.main(["--input", str(self.src), "--output", str(self.dst)])
        log = stream.getvalue()
        self.assertEqual(status, 1)
        self.assertFalse((self.dst / "img_pred.jsonl").exists())
        self.assertFalse((self.dst / "text_pred.jsonl").exists())
        self.assertIn("PP-OCRv6_small_det_onnx", log)
        self.assertIn("загрузка моделей OCR: 1", log)

        # Случай 2: файл det присутствует, но отсутствует rec -> нет PP-OCRv6_small_rec_cyrillic_onnx
        det_file = empty_models / "PP-OCRv6_small_det_onnx" / "inference.onnx"
        det_file.parent.mkdir(parents=True)
        det_file.write_bytes(b"not-a-valid-onnx")
        stream2 = io.StringIO()
        with (patch.dict(os.environ, self._clean_env(), clear=True),
              patch.object(predict, "MODELS", empty_models),
              patch.object(predict, "use_gpu", return_value=False),
              patch.object(predict, "build_detectors", self.detectors),
              redirect_stdout(stream2), redirect_stderr(stream2)):
            status2 = predict.main(["--input", str(self.src), "--output", str(self.dst)])
        log2 = stream2.getvalue()
        self.assertEqual(status2, 1)
        self.assertFalse((self.dst / "img_pred.jsonl").exists())
        self.assertIn("PP-OCRv6_small_rec_cyrillic_onnx", log2)

        # Случай 3: оба файла присутствуют, но det поврежден -> ошибка загрузки det ONNX до чтения картинок
        rec_file = empty_models / "PP-OCRv6_small_rec_cyrillic_onnx" / "inference.onnx"
        rec_file.parent.mkdir(parents=True)
        rec_file.write_bytes(b"not-a-valid-onnx")
        stream3 = io.StringIO()
        with (patch.dict(os.environ, self._clean_env(), clear=True),
              patch.object(predict, "MODELS", empty_models),
              patch.object(predict, "use_gpu", return_value=False),
              patch.object(predict, "build_detectors", self.detectors),
              redirect_stdout(stream3), redirect_stderr(stream3)):
            status3 = predict.main(["--input", str(self.src), "--output", str(self.dst)])
        log3 = stream3.getvalue()
        self.assertEqual(status3, 1)
        self.assertFalse((self.dst / "img_pred.jsonl").exists())
        self.assertIn("PP-OCRv6_small_det_onnx", log3)

    def test_late_resource_load_error_in_mixed_pdf_and_rotation_and_pipeline(self):
        """Поздняя ResourceLoadError в смешанном PDF, rotation и pipeline._safe останавливает всё."""
        # 1) Смешанный PDF с текстовым слоем: ResourceLoadError из OCR не публикует частичный текстовый слой
        path = Path(predict.__file__).parent / "pii/pages/__init__.py"
        spec = spec_from_file_location("_test_pages_mixed", path)
        pages = module_from_spec(spec)
        stubs = {f"_test_pages_mixed.{name}": Mock() for name in (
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
        document.__enter__.return_value = [pdf_page]
        pages.pdf.PdfDocument.return_value = document
        pages.ratio.return_value = 1
        pages._grid = Mock(return_value=False)
        fragment = Mock(ink=(1, 1, 3, 3), text="Я")
        pages._native = Mock(return_value=([fragment], 0, False))
        reader = pages.PageReader()
        reader.ocr.preload = Mock()
        reader.ocr.side_effect = ResourceLoadError("PP-OCRv6_small_rec_cyrillic_onnx", RuntimeError("скрытый"))

        self.reader = reader
        self.detectors.return_value = [Mock()]
        self.search.detect_many.return_value = [[]]
        self.check_run([doc(1)], 1, ["mixed.pdf"], expect_outputs=False)
        self.assertIn("PP-OCRv6_small_rec_cyrillic_onnx", self.log)
        self.assertIn("загрузка моделей OCR: 1", self.log)

        # 2) rotation.read_oriented не глотает ResourceLoadError на повторной пробе
        img = np.full((100, 200, 3), 255, dtype=np.uint8)
        line_boxes = MagicMock()
        line_boxes.raw_bbox = (0.0, 0.0, 20.0, 100.0)
        line_boxes.confidence = 0.95
        ocr_calls = [0]

        def flaky_ocr(_pixels):
            ocr_calls[0] += 1
            if ocr_calls[0] == 1:
                return [("тест", line_boxes), ("тест", line_boxes)]
            raise ResourceLoadError("PP-OCRv6_small_det_onnx", RuntimeError("скрытый"))

        with self.assertRaises(ResourceLoadError):
            read_oriented(flaky_ocr, img)

        # 3) pipeline._safe и _texts не переходят на резерв при ResourceLoadError внутри detect_many
        broken = Mock()
        broken.detect_many.side_effect = ResourceLoadError("industry.npz", OSError("скрытый"))
        with self.assertRaises(ResourceLoadError):
            predict.pipeline._safe(broken, ["a"])

        self.search.detect_many.side_effect = ResourceLoadError("industry.npz", OSError("скрытый"))
        with patch.object(predict.pipeline, "detect_many") as core:
            self.check_run([doc(1)], 1, expect_outputs=False)
        core.assert_not_called()
        self.assertIn("ресурс «industry.npz» не загружен (OSError)", self.log)

    def test_delivery_mode_stops_on_ocr_load_error(self):
        self.detectors.return_value = [Mock()]
        (self.src / "images").mkdir()
        (self.src / "images" / "a.png").touch()
        stream = io.StringIO()
        with (patch.dict(os.environ, self._clean_env(), clear=True),
              patch.object(predict, "build_detectors", self.detectors),
              patch.object(predict, "build_reader",
                           side_effect=ResourceLoadError("OCR (small)", FileNotFoundError("скрытый"))),
              redirect_stdout(stream), redirect_stderr(stream)):
            status = predict.main(["--input", str(self.src), "--output", str(self.dst)])
        log = stream.getvalue()
        self.assertEqual(status, 1)
        self.assertNotIn("скрытый", log)
        self.assertFalse((self.dst / "img_pred.jsonl").exists())
        self.assertIn("модели OCR", log)
        self.assertIn("OCR (small)", log)
        self.assertIn("загрузка моделей OCR: 1", log)

    def test_delivery_mode_stops_on_core_detector_load_error(self):
        self.detectors.side_effect = ResourceLoadError("rubert-base-pii-ner", FileNotFoundError("скрытый"))
        self.check_run([doc(1)], 1, ["a.png"], expect_outputs=False)
        self.assertIn("основные детекторы", self.log)
        self.assertIn("rubert-base-pii-ner", self.log)
        self.assertIn("загрузка детекторов: 1", self.log)

    def test_single_file_errors_and_lost_coords_warn_and_return_zero(self):
        """Контракт 2(b): ошибка на одном файле и находки без координат (lost > 0) -> warning, rc=0."""
        self.search.detect_many.return_value = [[]]
        self.reader.read_pages.side_effect = [
            RuntimeError("скрытый"), [Page(0, 1, 1), Page(1, 0, 0), Page(2, 1, 1)], [Page(0, 1, 1)]
        ]
        with (patch.object(predict.pipeline, "detect_page", return_value=[Span(0, 1, "ИМЯ", .8)]),
              patch.object(predict.pipeline, "project", side_effect=[
                  RuntimeError("скрытый"), [Box((0, 0, 1, 1), "ИМЯ", .8)], []
              ])):
            texts, pages = self.check_run([doc(1)], 0, ["a.pdf", "b.pdf", "скрытый.jpg", "скрытый.png"])
        self.assertEqual(len(texts), 1)
        self.assertEqual([row["page"] for row in pages], [0, 1, 2, 0])
        self.assertEqual([len(row["entities"]) for row in pages], [0, 0, 1, 0])
        self.assertIn("Предупреждение — находок без места на странице: 1", self.log)
        self.assertIn("Предупреждение — чтение страниц: 1", self.log)
        self.assertIn("Предупреждение — страницы: 2", self.log)
        self.assertIn("Предупреждение — повтор имени изображения: 1", self.log)

    def test_detector_init(self):
        self.detectors.side_effect = RuntimeError("скрытый")
        self.check_run([doc(1)], 1, expect_outputs=False)
        self.assertIn("Всего ошибок: 1", self.log)

    def test_lost_projection_warns_and_keeps_rc0(self):
        self.reader.read_pages.return_value = [Page(0, 10, 10, "Я", [None])]
        with patch.object(predict.pipeline, "detect_page", return_value=[Span(0, 1, "ИМЯ", .9)]):
            _, rows = self.check_run(None, 0, ["a.jpg"])
        self.assertEqual(rows[0]["entities"], [])
        self.assertIn("Предупреждение — находок без места на странице: 1", self.log)

    def test_duplicate_id_warns_and_preserves_rows(self):
        self.search.detect_many.return_value = [[], []]
        texts, _ = self.check_run([doc(1), doc(1, "другая запись")], 0)
        self.assertEqual(len(texts), 2)
        self.assertIn("Предупреждение — повтор идентификатора текста: 1", self.log)

    def test_combined_text_addon_failure_and_page_errors(self):
        """Совместный отказ текстовой добавки и ошибки на страницах (с 3 детекторами)."""
        self.detectors.return_value = [Mock(), Mock(), Mock()]
        self.search.detect_many.side_effect = RuntimeError("скрытый")
        self.reader.read_pages.side_effect = [
            RuntimeError("скрытый"), [Page(0, 1, 1), Page(1, 0, 0), Page(2, 1, 1)], [Page(0, 1, 1)]
        ]
        with (patch.object(predict.pipeline, "detect_many",
                           return_value=[[Span(0, 1, "ИМЯ", .82)]]),
              patch.object(predict.pipeline, "detect_page", return_value=[Span(0, 1, "ИМЯ", .8)]),
              patch.object(predict.pipeline, "project", side_effect=[
                  RuntimeError("скрытый"), [Box((0, 0, 1, 1), "ИМЯ", .8)], []
              ])):
            texts, pages = self.check_run([doc(1)], 1, ["a.pdf", "b.pdf", "скрытый.jpg", "скрытый.png"])
        self.assertEqual(len(texts), 1)
        self.assertEqual(texts[0]["entities"][0]["type"], "ИМЯ")
        self.assertEqual([row["page"] for row in pages], [0, 1, 2, 0])
        self.assertEqual([len(row["entities"]) for row in pages], [0, 0, 1, 0])
        self.assertIn("отказ добавки: 1", self.log)
        self.assertIn("Предупреждение — находок без места на странице: 1", self.log)
        self.assertIn("Предупреждение — чтение страниц: 1", self.log)
        self.assertIn("Предупреждение — страницы: 2", self.log)
        self.assertIn("Предупреждение — повтор имени изображения: 1", self.log)

    def test_one_output_fails(self):
        self.search.detect_many.return_value = [[]]
        self.reader.read_pages.return_value = [Page(0, 1, 1)]
        replace = predict.os.replace

        def fail_text(src, dst):
            if dst.name == "text_pred.jsonl":
                raise OSError("скрытый")
            replace(src, dst)

        (self.src / "text_input.jsonl").write_bytes(doc(1))
        (self.src / "images").mkdir()
        (self.src / "images" / "b.jpg").touch()
        stream = io.StringIO()
        with (patch.dict(os.environ, self._clean_env(), clear=True),
              patch.object(predict, "build_detectors", self.detectors),
              patch.object(predict, "build_reader", return_value=self.reader),
              patch("experiments.upgrade.build", self.build),
              patch.object(predict.os, "replace", side_effect=fail_text),
              patch.object(predict.pipeline, "detect_page", return_value=[]),
              redirect_stdout(stream), redirect_stderr(stream)):
            status = predict.main(["--input", str(self.src), "--output", str(self.dst)])
        log = stream.getvalue()
        self.assertEqual(status, 1)
        self.assertNotIn("скрытый", log)
        self.assertNotIn("пример", log)
        self.assertFalse((self.dst / "text_pred.jsonl").exists())
        pages = [json.loads(line) for line in (self.dst / "img_pred.jsonl").read_bytes().splitlines()]
        self.assertEqual(pages, [{"id": "b", "page": 0, "entities": []}])
        self.assertIn("Всего ошибок: 1", log)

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
        self.check_run(None, 1, expect_outputs=False)
        self.detectors.assert_not_called()
        self.assertIn("нет входного каталога: 1", self.log)

    def test_images_only(self):
        self.reader.read_pages.return_value = [Page(0, 10, 10)]
        texts, pages = self.check_run(None, 0, ["a.png"])
        self.build.assert_not_called()
        self.assertEqual(texts, [])
        self.assertEqual(pages, [{"id": "a", "page": 0, "entities": []}])

    def test_partial_ocr_keeps_text_and_counts_once_warning_rc0(self):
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
        self.reader.ocr.preload = Mock()
        self.reader.ocr.side_effect = [RuntimeError("скрытый"), [], []]
        self.search.detect_many.return_value = [[]]
        with patch.object(predict.pipeline, "detect_page", side_effect=lambda page, _: [
            Span(0, 1, "ИМЯ", .9)] if page.text == "Я" else []):
            texts, rows = self.check_run([doc(1)], 0, ["a.pdf", "b.pdf"])
        self.assertEqual(len(texts), 1)
        self.assertEqual([(r["id"], r["page"]) for r in rows], [("a", 0), ("a", 1), ("b", 0)])
        self.assertEqual([r["entities"][0]["bbox"] for r in rows], [[1, 1, 3, 3]] * 3)
        self.assertIn("Предупреждение — неполный OCR: 1", self.log)
        self.assertNotIn("Всего ошибок", self.log)

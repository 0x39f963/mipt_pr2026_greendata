"""Юнит-тесты инициализации ONNX Runtime CUDAExecutionProvider и CPU-fallback в OCR."""

from __future__ import annotations

import io
import sys
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import Mock, patch

from pii.contracts import ResourceLoadError
from pii.pages import ocr


class OcrCudaInitTests(unittest.TestCase):
    def test_prepare_onnxruntime_gpu_calls_preload_and_sets_severity(self):
        fake_ort = SimpleNamespace(
            set_default_logger_severity=Mock(),
            preload_dlls=Mock(side_effect=lambda: print("noisy preload message")),
        )
        buf = io.StringIO()
        with patch.dict(sys.modules, {"onnxruntime": fake_ort}), redirect_stdout(buf):
            ocr._prepare_onnxruntime(gpu=True)
        fake_ort.set_default_logger_severity.assert_called_once_with(3)
        fake_ort.preload_dlls.assert_called_once_with()
        self.assertEqual(buf.getvalue(), "")

    def test_prepare_onnxruntime_cpu_skips_preload_dlls(self):
        fake_ort = SimpleNamespace(
            set_default_logger_severity=Mock(),
            preload_dlls=Mock(),
        )
        with patch.dict(sys.modules, {"onnxruntime": fake_ort}):
            ocr._prepare_onnxruntime(gpu=False)
        fake_ort.set_default_logger_severity.assert_called_once_with(3)
        fake_ort.preload_dlls.assert_not_called()

    def test_prepare_onnxruntime_preload_error_is_non_fatal(self):
        fake_ort = SimpleNamespace(
            set_default_logger_severity=Mock(),
            preload_dlls=Mock(side_effect=RuntimeError("no cuda libs")),
        )
        with patch.dict(sys.modules, {"onnxruntime": fake_ort}):
            ocr._prepare_onnxruntime(gpu=True)
        fake_ort.preload_dlls.assert_called_once_with()

    def test_preload_keeps_gpu_true_when_both_sessions_use_cuda(self):
        det_sess = SimpleNamespace(get_providers=lambda: ["CUDAExecutionProvider", "CPUExecutionProvider"])
        rec_sess = SimpleNamespace(get_providers=lambda: ["CUDAExecutionProvider", "CPUExecutionProvider"])
        engine = SimpleNamespace(
            text_det=SimpleNamespace(session=SimpleNamespace(session=det_sess)),
            text_rec=SimpleNamespace(session=SimpleNamespace(session=rec_sess)),
        )
        reader = ocr.OCR("/tmp/models", "small", gpu=True)
        with patch.object(ocr, "_engine", return_value=engine):
            reader.preload()
        self.assertTrue(reader.gpu)

    def test_preload_marks_gpu_false_when_ort_fell_back_to_cpu(self):
        det_sess = SimpleNamespace(get_providers=lambda: ["CPUExecutionProvider"])
        rec_sess = SimpleNamespace(get_providers=lambda: ["CPUExecutionProvider"])
        engine = SimpleNamespace(
            text_det=SimpleNamespace(session=SimpleNamespace(session=det_sess)),
            text_rec=SimpleNamespace(session=SimpleNamespace(session=rec_sess)),
        )
        reader = ocr.OCR("/tmp/models", "small", gpu=True)
        with patch.object(ocr, "_engine", return_value=engine):
            reader.preload()
        self.assertFalse(reader.gpu)

    def test_preload_cpu_fallback_on_cuda_resource_load_error(self):
        calls = []

        def fake_engine(root, size, gpu):
            calls.append(gpu)
            if gpu:
                raise ResourceLoadError("OCR (small)", RuntimeError("cuda init failed"))
            return SimpleNamespace()

        reader = ocr.OCR("/tmp/models", "small", gpu=True)
        with patch.object(ocr, "_engine", side_effect=fake_engine):
            reader.preload()
        self.assertEqual(calls, [True, False])
        self.assertFalse(reader.gpu)


if __name__ == "__main__":
    unittest.main()

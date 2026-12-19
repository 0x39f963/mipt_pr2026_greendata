"""Юнит-тесты переключателя PII_FASTINO_GPU (по умолчанию OFF, CPU-fallback без GPU)."""

from __future__ import annotations

import io
import json
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

import predict
from experiments import upgrade


def _clean_env(overrides: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("PII_")}
    if overrides:
        env.update(overrides)
    return env


class _FakeBase:
    def __init__(self, detectors, model_root=None):
        self.detectors = detectors
        self.guard = SimpleNamespace(labels={"industry": "ОТРАСЛЬ"}, threshold=0.85)
        self.nym = SimpleNamespace(
            model=SimpleNamespace(config=SimpleNamespace(label2id={"B-PIN": 1, "B-PASSWORD": 2}))
        )
        self.context = object()


class FastinoGpuTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.models = self.root / "models"
        self.models.mkdir()
        (self.models / "nym-pii-multilingual").mkdir()
        (self.models / "fastino").mkdir()
        (self.models / "context.npz").write_bytes(b"stub")
        (self.models / "captions.json").write_text("[]", encoding="utf-8")
        (self.models / "banks.jsonl").write_text(
            json.dumps({"short": "Примербанк", "name": "АО Примербанк", "variants": []}, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        (self.models / "expiry.json").write_text("{}", encoding="utf-8")
        (self.models / "industry.npz").write_bytes(b"stub")

    def _run_build(self, env_overrides, cuda_available):
        fake_model = MagicMock()
        fake_model.to.return_value = fake_model
        fake_model.eval.return_value = fake_model
        fake_gliner_mod = MagicMock()
        fake_gliner_mod.GLiNER2.from_pretrained.return_value = fake_model
        with (
            patch.dict(os.environ, _clean_env(env_overrides), clear=True),
            patch.dict(sys.modules, {"gliner2": fake_gliner_mod}),
            patch("torch.cuda.is_available", return_value=cuda_available),
            patch("pii.text_pipeline.TextPipeline", _FakeBase),
            patch("experiments.industry.Industry", return_value=Mock()),
            patch("experiments.expiry_runtime.load_filter", return_value=lambda t, s: True),
            patch("experiments.candidate.validate_nym"),
        ):
            upgrade.build([Mock(), Mock(), Mock()], self.models)
        return fake_model.to.call_args[0][0]

    def test_default_off_uses_cpu_even_with_cuda(self):
        self.assertEqual(self._run_build({}, cuda_available=True), "cpu")

    def test_enabled_uses_cuda_when_available(self):
        self.assertEqual(self._run_build({"PII_FASTINO_GPU": "1"}, cuda_available=True), "cuda")

    def test_enabled_falls_back_to_cpu_without_gpu(self):
        self.assertEqual(
            self._run_build({"PII_FASTINO_GPU": "1", "CUDA_VISIBLE_DEVICES": ""}, cuda_available=False),
            "cpu",
        )

    def test_invalid_value_fails_closed_rc1(self):
        src = self.root / "in"
        dst = self.root / "out"
        src.mkdir()
        (src / "text_input.jsonl").write_text(json.dumps({"id": "1", "text": "тест"}) + "\n", encoding="utf-8")
        stream = io.StringIO()
        det = Mock()
        with (
            patch.dict(os.environ, _clean_env({"PII_FASTINO_GPU": "cuda"}), clear=True),
            patch.object(predict, "build_detectors", det),
            redirect_stdout(stream),
            redirect_stderr(stream),
        ):
            rc = predict.main(["--input", str(src), "--output", str(dst)])
        self.assertEqual(rc, 1)
        det.assert_not_called()
        self.assertIn("PII_FASTINO_GPU", stream.getvalue())


if __name__ == "__main__":
    unittest.main()

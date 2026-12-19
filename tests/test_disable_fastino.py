"""Юнит-тесты переключателя PII_DISABLE_FASTINO (по умолчанию выключен)."""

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

    def detect_many(self, texts):
        return [[] for _ in texts]


class DisableFastinoTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.models = self.root / "models"
        self.models.mkdir()
        (self.models / "nym-pii-multilingual").mkdir()
        (self.models / "context.npz").write_bytes(b"stub")
        (self.models / "captions.json").write_text("[]", encoding="utf-8")
        (self.models / "banks.jsonl").write_text(
            json.dumps({"short": "Примербанк", "name": "АО Примербанк", "variants": []}, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        (self.models / "industry.npz").write_bytes(b"stub")
        # Намеренно НЕ создаём fastino/ и expiry.json!

    def test_default_off_requires_fastino(self):
        with patch.dict(os.environ, _clean_env(), clear=True):
            self.assertFalse(upgrade.resolve_disable_fastino())
            self.assertEqual(upgrade.resolve_config(), ("release", "combined", "pan_guard2"))

    def test_false_values_accepted_as_off(self):
        for val in ("", "0", "false", "FALSE", "no", "off", " 0 "):
            with self.subTest(val=val), patch.dict(os.environ, _clean_env({"PII_DISABLE_FASTINO": val}), clear=True):
                self.assertFalse(upgrade.resolve_disable_fastino())
                upgrade.resolve_config()

    def test_true_values_accepted_as_on(self):
        for val in ("1", "true", "TRUE", "yes", "on", " 1 "):
            with self.subTest(val=val), patch.dict(os.environ, _clean_env({"PII_DISABLE_FASTINO": val}), clear=True):
                self.assertTrue(upgrade.resolve_disable_fastino())
                upgrade.resolve_config()

    def test_invalid_value_fails_closed_rc1(self):
        src = self.root / "in"
        dst = self.root / "out"
        src.mkdir()
        dst.mkdir()
        (src / "text_input.jsonl").write_text(json.dumps({"id": "1", "text": "тест"}) + "\n", encoding="utf-8")
        (dst / "text_pred.jsonl").write_text("stale\n", encoding="utf-8")

        for bad in ("2", "maybe", "fastino", "enabled"):
            with self.subTest(bad=bad):
                stream = io.StringIO()
                det_mock = Mock()
                with (
                    patch.dict(os.environ, _clean_env({"PII_DISABLE_FASTINO": bad}), clear=True),
                    patch.object(predict, "build_detectors", det_mock),
                    redirect_stdout(stream),
                    redirect_stderr(stream),
                ):
                    rc = predict.main(["--input", str(src), "--output", str(dst)])
                self.assertEqual(rc, 1)
                det_mock.assert_not_called()
                self.assertIn("PII_DISABLE_FASTINO", stream.getvalue())
                self.assertFalse((dst / "text_pred.jsonl").exists())

    def test_enabled_skips_fastino_load_and_missing_files_ok(self):
        """При PII_DISABLE_FASTINO=1 модель Fastino и expiry.json не загружаются и не требуются на диске."""
        fake_industry = Mock()
        fake_industry.detect_many.side_effect = lambda texts, orig: [[] for _ in texts]
        fake_gliner_mod = MagicMock()
        fake_gliner_mod.GLiNER2.from_pretrained.side_effect = AssertionError("Fastino не должен загружаться")

        with (
            patch.dict(os.environ, _clean_env({"PII_DISABLE_FASTINO": "1", "PII_PROFILE": "release"}), clear=True),
            patch.dict(sys.modules, {"gliner2": fake_gliner_mod}),
            patch("pii.text_pipeline.TextPipeline", _FakeBase),
            patch("experiments.industry.Industry", return_value=fake_industry),
            patch("experiments.candidate.validate_nym"),
            patch("experiments.role_fields.pin_votes", side_effect=lambda texts, nym, strict=True: [[] for _ in texts]),
            patch("experiments.foreign_pass.detect", side_effect=AssertionError("Fastino не должен вызываться")),
        ):
            search = upgrade.build([Mock(), Mock(), Mock()], self.models)
            self.assertNotIn("fastino", search.steps)
            self.assertIsNone(search.fastino)
            self.assertEqual(search.steps, tuple(s for s in upgrade.CANDIDATE if s != "fastino"))
            out = search.detect_many(["Обычный текст без срока карты."])
            self.assertEqual(out, [[]])
            fake_gliner_mod.GLiNER2.from_pretrained.assert_not_called()

    def test_default_off_loads_fastino_and_includes_step(self):
        """По умолчанию (PII_DISABLE_FASTINO выключен) ступень fastino включена и загружается."""
        (self.models / "fastino").mkdir()
        (self.models / "expiry.json").write_text("{}", encoding="utf-8")
        fake_model = MagicMock()
        fake_model.to.return_value = fake_model
        fake_model.eval.return_value = fake_model
        fake_gliner_mod = MagicMock()
        fake_gliner_mod.GLiNER2.from_pretrained.return_value = fake_model
        fake_industry = Mock()

        with (
            patch.dict(os.environ, _clean_env({"PII_PROFILE": "release"}), clear=True),
            patch.dict(sys.modules, {"gliner2": fake_gliner_mod}),
            patch("pii.text_pipeline.TextPipeline", _FakeBase),
            patch("experiments.industry.Industry", return_value=fake_industry),
            patch("experiments.expiry_runtime.load_filter", return_value=lambda t, s: True),
            patch("experiments.candidate.validate_nym"),
        ):
            search = upgrade.build([Mock(), Mock(), Mock()], self.models)
            self.assertIn("fastino", search.steps)
            self.assertIsNotNone(search.fastino)
            fake_gliner_mod.GLiNER2.from_pretrained.assert_called_once()

    def test_works_without_gpu_env(self):
        """Проверка работы без видеокарты (CUDA_VISIBLE_DEVICES='')."""
        fake_industry = Mock()
        fake_industry.detect_many.side_effect = lambda texts, orig: [[] for _ in texts]
        with (
            patch.dict(
                os.environ,
                _clean_env({"PII_DISABLE_FASTINO": "1", "CUDA_VISIBLE_DEVICES": ""}),
                clear=True,
            ),
            patch("torch.cuda.is_available", return_value=False),
            patch("pii.text_pipeline.TextPipeline", _FakeBase),
            patch("experiments.industry.Industry", return_value=fake_industry),
            patch("experiments.candidate.validate_nym"),
            patch("experiments.role_fields.pin_votes", side_effect=lambda texts, nym, strict=True: [[] for _ in texts]),
        ):
            self.assertFalse(predict.use_gpu())
            search = upgrade.build([Mock(), Mock(), Mock()], self.models)
            self.assertNotIn("fastino", search.steps)
            self.assertEqual(search.detect_many(["Текст на CPU"]), [[]])

    def test_cli_flag_disable_fastino(self):
        src = self.root / "in_cli"
        dst = self.root / "out_cli"
        src.mkdir()
        (src / "text_input.jsonl").write_text(json.dumps({"id": "1", "text": "тест"}) + "\n", encoding="utf-8")
        seen_flag = []

        def fake_build(detectors, models_root):
            seen_flag.append(upgrade.resolve_disable_fastino())
            m = Mock()
            m.detect_many.return_value = [[]]
            return m

        with (
            patch.dict(os.environ, _clean_env(), clear=True),
            patch.object(predict, "build_detectors", return_value=[Mock(), Mock(), Mock()]),
            patch("experiments.upgrade.build", side_effect=fake_build),
        ):
            rc = predict.main(["--input", str(src), "--output", str(dst), "--disable-fastino"])
            self.assertEqual(rc, 0)
            self.assertEqual(seen_flag, [True])
            self.assertNotIn("PII_DISABLE_FASTINO", os.environ)


if __name__ == "__main__":
    unittest.main()

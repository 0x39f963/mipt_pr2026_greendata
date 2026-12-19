"""Юнит-тесты переключателя PII_GUARD_SINGLE_PASS (один проход Guard вместо трёх, OFF по умолчанию)."""

from __future__ import annotations

import copy
import io
import json
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

import predict
from experiments import upgrade
from pii.ner.gliner import GlinerDetector


def _clean_env(overrides: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("PII_")}
    if overrides:
        env.update(overrides)
    return env


class _StubModel:
    def __init__(self):
        self.calls = []

    def batch_extract_entities(self, chunks, labels, *, batch_size, threshold, include_spans, include_confidence):
        self.calls.append((list(chunks), float(threshold)))
        out = []
        for chunk in chunks:
            ents = {}
            if "инженер" in chunk and threshold <= 0.96:
                a = chunk.index("инженер")
                ents.setdefault("job_title", []).append({"start": a, "end": a + len("инженер"), "confidence": 0.96})
            if "аналитик" in chunk and threshold <= 0.88:
                a = chunk.index("аналитик")
                ents.setdefault("job_title", []).append({"start": a, "end": a + len("аналитик"), "confidence": 0.88})
            if "логистика" in chunk and threshold <= 0.62:
                a = chunk.index("логистика")
                ents.setdefault("industry", []).append({"start": a, "end": a + len("логистика"), "confidence": 0.62})
            out.append({"entities": ents})
        return out


def _make_guard(model, threshold: float) -> GlinerDetector:
    det = object.__new__(GlinerDetector)
    det.batch_size = 4
    det.threshold = threshold
    det.labels = {"job_title": "ДОЛЖНОСТЬ", "industry": "ОТРАСЛЬ"}
    det.select = None
    det.russian_only = False
    det.model = model
    return det


class GuardSinglePassTests(unittest.TestCase):
    def test_flag_default_off_and_validation(self):
        with patch.dict(os.environ, _clean_env(), clear=True):
            self.assertFalse(upgrade.resolve_guard_single_pass())
            upgrade.resolve_config()
        for val in ("1", "true", "yes", "on"):
            with self.subTest(val=val), patch.dict(os.environ, _clean_env({"PII_GUARD_SINGLE_PASS": val}), clear=True):
                self.assertTrue(upgrade.resolve_guard_single_pass())
                upgrade.resolve_config()

    def test_invalid_flag_fails_closed_rc1(self):
        with TemporaryDirectory() as tmp:
            src = Path(tmp) / "in"
            dst = Path(tmp) / "out"
            src.mkdir()
            (src / "text_input.jsonl").write_text(json.dumps({"id": "1", "text": "тест"}) + "\n", encoding="utf-8")
            stream = io.StringIO()
            det = Mock()
            with (
                patch.dict(os.environ, _clean_env({"PII_GUARD_SINGLE_PASS": "3"}), clear=True),
                patch.object(predict, "build_detectors", det),
                redirect_stdout(stream),
                redirect_stderr(stream),
            ):
                rc = predict.main(["--input", str(src), "--output", str(dst)])
            self.assertEqual(rc, 1)
            det.assert_not_called()
            self.assertIn("PII_GUARD_SINGLE_PASS", stream.getvalue())

    def test_single_pass_calls_model_once_and_matches_three_passes(self):
        texts = ["Должность: инженер и аналитик, отрасль: логистика."]
        m_ref = _StubModel()
        g95_ref = _make_guard(m_ref, 0.95)
        g85_ref = copy.copy(g95_ref)
        g85_ref.threshold = 0.85
        g40_ref = copy.copy(g95_ref)
        g40_ref.threshold = 0.40

        ref_95 = g95_ref.detect_many(texts)
        ref_85 = g85_ref.detect_many(texts)
        ref_40 = g40_ref.detect_many(texts)
        self.assertEqual(len(m_ref.calls), 3)

        m_opt = _StubModel()
        g95_opt = _make_guard(m_opt, 0.95)
        g85_opt = copy.copy(g95_opt)
        g85_opt.threshold = 0.85
        g40_opt = copy.copy(g95_opt)
        g40_opt.threshold = 0.40
        detectors = [Mock(), Mock(), predict.Without(g95_opt, {"ОТРАСЛЬ"})]

        with upgrade.guard_single_pass_scope(detectors, g85_opt, g40_opt, texts):
            opt_95 = g95_opt.detect_many(texts)
            opt_85 = g85_opt.detect_many(texts)
            opt_40 = g40_opt.detect_many(texts)

        self.assertEqual(len(m_opt.calls), 1)
        self.assertAlmostEqual(m_opt.calls[0][1], 0.40)
        self.assertEqual(opt_95, ref_95)
        self.assertEqual(opt_85, ref_85)
        self.assertEqual(opt_40, ref_40)
        self.assertIsNone(getattr(g95_opt, "_single_pass_cache", None))
        self.assertIsNone(getattr(g85_opt, "_single_pass_cache", None))
        self.assertIsNone(getattr(g40_opt, "_single_pass_cache", None))

    def test_cache_cleared_on_exception(self):
        m = _StubModel()
        g95 = _make_guard(m, 0.95)
        g85 = copy.copy(g95)
        g85.threshold = 0.85
        detectors = [Mock(), Mock(), predict.Without(g95, set())]
        with self.assertRaises(RuntimeError):
            with upgrade.guard_single_pass_scope(detectors, g85, None, ["инженер"]):
                raise RuntimeError("boom")
        self.assertIsNone(getattr(g95, "_single_pass_cache", None))
        self.assertIsNone(getattr(g85, "_single_pass_cache", None))


if __name__ == "__main__":
    unittest.main()

"""Развёрнутые веса классификатора контекста не меняют баллы. Данные вымышлены."""
import tempfile
import unittest
from pathlib import Path

import numpy as np

from experiments import r18_context as ctx


class ContextColumnsTest(unittest.TestCase):
    def load(self, labels):
        rng = np.random.default_rng(7)
        rows = 1 if len(labels) == 2 else len(labels)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "context.npz"
            np.savez(path, version=1, labels=np.array(labels),
                     weights=rng.normal(size=(rows, 2**18)).astype(np.float32),
                     bias=rng.normal(size=rows).astype(np.float32))
            return ctx.load_weights(path)

    def test_scores_equal(self):
        text = "Логин: demo_7, город Тверь\nномер 1234"
        inputs = ctx.matrix(features for _, features in ctx.vectors(text))
        for labels in (["O", "ГОРОД"], ["O", "ГОРОД", "ЛОГИН"]):
            model = self.load(labels)
            self.assertEqual(hasattr(model, "coef_columns"), len(labels) > 2)
            expected, actual = model.decision_function(inputs), ctx.decision(model, inputs)
            self.assertEqual(expected.dtype, actual.dtype)
            np.testing.assert_array_equal(expected, actual)

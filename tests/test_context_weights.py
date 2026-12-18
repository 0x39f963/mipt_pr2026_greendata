"""Проверка локальных весов без сетевых запросов и загрузки реальных данных."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import numpy as np

from experiments import r18_context as context
from tools.train_context import examples


class WeightsTest(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "test.npz"

    def test_save_load(self):
        model = context.fit([("А Б", [(0, 1, "ИМЯ"), (2, 3, "ФАМИЛИЯ")])] * 10)
        context.save_weights(model, self.path)
        loaded = context.load_weights(self.path)
        self.assertEqual(context.scored(model, "А Б"), context.scored(loaded, "А Б"))
        with self.assertRaises(FileExistsError):
            context.save_weights(model, self.path)

    def test_reject_ambiguous_version(self):
        for version in (True, 1.0, [1]):
            with self.subTest(version=version):
                np.savez(self.path, version=version)
                with self.assertRaisesRegex(ValueError, "версия"):
                    context.load_weights(self.path)

    def test_no_masked_weights_in_v1(self):
        model = context.fit([("А Б", [(0, 1, "ИМЯ"), (2, 3, "ФАМИЛИЯ")])] * 10, masked=True)
        with self.assertRaisesRegex(ValueError, "скрытыми"):
            context.save_weights(model, self.path)
        self.assertFalse(self.path.exists())

    def test_bad_dimensions(self):
        np.savez(self.path, version=1, labels=["O", "ИМЯ"], weights=[[1.0]], bias=[0.0])
        with self.assertRaises(ValueError):
            context.load_weights(self.path)

    def test_label_outside_document(self):
        self.path.write_text('{"id":1,"text":"А","entities":[{"type":"ИМЯ","start":0,"end":2}]}\n',
                             encoding="utf-8")
        with self.assertRaises(ValueError):
            list(examples(self.path))

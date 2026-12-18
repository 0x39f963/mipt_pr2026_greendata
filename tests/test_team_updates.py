import os
import unittest
from unittest.mock import Mock, patch

from experiments import upgrade


class TeamVariantTests(unittest.TestCase):
    @patch.dict(os.environ, {"PII_PROFILE": "main", "PII_TEAM_VARIANT": "salary"})
    def test_no_silent_fallback(self):
        with self.assertRaisesRegex(ValueError, "PII_TEAM_VARIANT"):
            upgrade.build([], None)

    def test_apply_only_after_base(self):
        base = Mock()
        base.detect_many.return_value = [[]]
        model = upgrade.Upgraded(base, ())
        text = "Код | Оклад, руб.\nА | 80000"
        self.assertEqual(model.detect_many([text]), [[]])
        model.team_variant = "salary"
        result, = model.detect_many([text])
        self.assertEqual([text[s.start:s.end] for s in result], ["80000"])

    def test_combined_separate_batches(self):
        base = Mock()
        base.detect_many.return_value = [[], []]
        model = upgrade.Upgraded(base, ())
        model.team_variant = "combined"
        rows = model.detect_many(["Отдел | Оклад, руб.\nИТ | 90000", "Банк получателя: «Арка»"])
        self.assertEqual([[s.type for s in row] for row in rows], [["ЗАРПЛАТА"], ["БАНК"]])

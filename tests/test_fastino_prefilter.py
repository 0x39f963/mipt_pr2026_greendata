"""Юнит-тесты предфильтра окон Fastino (PII_FASTINO_PREFILTER, по умолчанию OFF)."""

from __future__ import annotations

import io
import json
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

import predict
from experiments import fastino_prefilter, foreign_pass, upgrade


def _clean_env(overrides: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("PII_")}
    if overrides:
        env.update(overrides)
    return env


class FastinoPrefilterTests(unittest.TestCase):
    def test_flag_default_off_and_validation(self):
        with patch.dict(os.environ, _clean_env(), clear=True):
            self.assertFalse(upgrade.resolve_fastino_prefilter())
            upgrade.resolve_config()
        for val in ("1", "true", "yes", "on"):
            with self.subTest(val=val), patch.dict(os.environ, _clean_env({"PII_FASTINO_PREFILTER": val}), clear=True):
                self.assertTrue(upgrade.resolve_fastino_prefilter())
                upgrade.resolve_config()
        for val in ("0", "false", "no", "off", ""):
            with self.subTest(val=val), patch.dict(os.environ, _clean_env({"PII_FASTINO_PREFILTER": val}), clear=True):
                self.assertFalse(upgrade.resolve_fastino_prefilter())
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
                patch.dict(os.environ, _clean_env({"PII_FASTINO_PREFILTER": "invalid"}), clear=True),
                patch.object(predict, "build_detectors", det),
                redirect_stdout(stream),
                redirect_stderr(stream),
            ):
                rc = predict.main(["--input", str(src), "--output", str(dst)])
            self.assertEqual(rc, 1)
            det.assert_not_called()
            self.assertIn("PII_FASTINO_PREFILTER", stream.getvalue())

    def test_positive_expiry_forms_with_card_context(self):
        positives = [
            "Карта 4000 0000 0000 0002, срок действия 08/28.",
            "Оплата картой Visa до 12/2029, CVV 123.",
            "Card ending 4242 valid thru 05-27",
            "Срок карты 09.26 (Mastercard).",
            "Банковская карта годна до 11 28.",
            "Expiry date: 0829 for cardholder.",
            "Карта действует до августа 2028 года.",
            "Debit card expires Oct 2027.",
            "Карта действительна до ноль пять двадцать восемь.",
            "Карта 4276 **** **** 1234, дата окончания 31.12.2028.",
            "Срок действия: 2028-07 (банковская карта).",
            "Срок: 07/28\nБанковский пластик — дебетовый",
            "раздел,фамилия,почта,действует_до\nбанк_карта,Иванов,a@b.test,04/30",
            "Оплачено, действует до 05.28.",
        ]
        for text in positives:
            with self.subTest(text=text):
                self.assertTrue(fastino_prefilter.has_expiry_candidate(text))

    def test_negative_logs_and_non_card_dates_skipped(self):
        negatives = [
            "",
            "2026-03-14 12:00:01 INFO [auth] login=demo_user ip=198.51.100.10 status=200",
            "Договор № 45 от 14.05.2026 между ООО Вектор и поставщиком.",
            "Отчёт за август 2026: расход материалов в норме.",
            "У клиента есть банковская карта, номер и дата не указаны.",
            "Карта клиента" + (" обычный текст без дат и цифр." * 15) + " Встреча назначена на 14.05.2026.",
            "GET /api/v1/08/28/status HTTP/1.1 200 OK",
        ]
        for text in negatives:
            with self.subTest(text=text[:40]):
                self.assertFalse(fastino_prefilter.has_expiry_candidate(text))

    def test_foreign_pass_detect_skips_model_when_no_candidates(self):
        fake_model = Mock()
        fake_model.batch_extract_entities.return_value = [{"entities": {}}]
        texts = [
            "2026-03-14 12:00:01 INFO [http] GET /api/v1/items 200",
            "Договор от 12.05.2026 без банковских реквизитов.",
        ]
        out, n_plan = foreign_pass.detect(
            fake_model, texts, mode="full", batch_size=8, window_filter=fastino_prefilter.has_expiry_candidate
        )
        self.assertEqual(n_plan, 0)
        self.assertEqual(out, [[], []])
        fake_model.batch_extract_entities.assert_not_called()

    def test_foreign_pass_detect_runs_only_candidate_window(self):
        fake_model = Mock()
        fake_model.batch_extract_entities.return_value = [{"entities": {}}]
        texts = [
            "Обычный журнал 2026-03-14 INFO ok",
            "Карта 4000 0000 0000 0002, срок действия 09/28.",
        ]
        out, n_plan = foreign_pass.detect(
            fake_model, texts, mode="full", batch_size=8, window_filter=fastino_prefilter.has_expiry_candidate
        )
        self.assertEqual(n_plan, 1)
        self.assertEqual(len(out), 2)
        fake_model.batch_extract_entities.assert_called_once()
        passed_chunks = fake_model.batch_extract_entities.call_args[0][0]
        self.assertEqual(passed_chunks, [texts[1]])


if __name__ == "__main__":
    unittest.main()

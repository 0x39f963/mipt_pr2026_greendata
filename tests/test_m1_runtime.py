"""Проверки переключателя PII_M1 (дообученная модель на 51 тип, по умолчанию выключена)."""
from __future__ import annotations

import io
import json
import os
import sys
import unittest
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

import numpy as np

import predict
from experiments import m1_runtime, upgrade
from pii.contracts import ResourceLoadError, Span


@contextmanager
def _stub_gliner2(fake_gliner):
    prev = sys.modules.get("gliner2")
    sys.modules["gliner2"] = SimpleNamespace(GLiNER2=fake_gliner)
    try:
        yield
    finally:
        if prev is None:
            sys.modules.pop("gliner2", None)
        else:
            sys.modules["gliner2"] = prev


def _span(text: str, fragment: str, kind: str, source: str = "m1", confidence: float = 0.85) -> Span:
    start = text.index(fragment)
    return Span(start, start + len(fragment), kind, confidence, source)


class M1RuntimeTests(unittest.TestCase):
    def _clean_env(self, overrides=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith("PII_")}
        if overrides:
            env.update(overrides)
        return env

    def test_off_by_default(self):
        with patch.dict(os.environ, self._clean_env({}), clear=True):
            profile, _, _ = upgrade.resolve_config()
            self.assertEqual(profile, "release")
            self.assertIsNone(upgrade.resolve_m1_config(profile))

        base = Mock()
        base.detect_many.return_value = [[]]
        up = upgrade.Upgraded(base, ())
        self.assertIsNone(up.m1_detector)
        out, = up.detect_many(["Обычный текст без добавок"])
        self.assertEqual(out, [])

    def test_fail_closed_invalid_env_and_missing_files(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            weights = root / "m1.pt"
            weights.write_bytes(b"stub")
            thr_ok = root / "thr.json"
            thr_ok.write_text(json.dumps({"ДОЛЖНОСТЬ": 0.7}), encoding="utf-8")
            thr_default = root / "thr_def.json"
            thr_default.write_text(json.dumps({"default": 0.7, "ДОЛЖНОСТЬ": 0.7}), encoding="utf-8")
            thr_low = root / "thr_low.json"
            thr_low.write_text(json.dumps({"ДОЛЖНОСТЬ": 0.4}), encoding="utf-8")
            thr_missing = root / "thr_miss.json"
            thr_missing.write_text(json.dumps({"ЛОГИН": 0.7}), encoding="utf-8")

            bad_envs = [
                # Нет файла весов
                {"PII_M1": str(root / "no_such.pt"), "PII_M1_TYPES": "ДОЛЖНОСТЬ", "PII_M1_THR": str(thr_ok)},
                # Нет PII_M1_TYPES
                {"PII_M1": str(weights), "PII_M1_THR": str(thr_ok)},
                # Нет PII_M1_THR
                {"PII_M1": str(weights), "PII_M1_TYPES": "ДОЛЖНОСТЬ"},
                # Неизвестный тип
                {"PII_M1": str(weights), "PII_M1_TYPES": "НЕИЗВЕСТНЫЙ_ТИП", "PII_M1_THR": str(thr_ok)},
                # Нет файла порогов
                {"PII_M1": str(weights), "PII_M1_TYPES": "ДОЛЖНОСТЬ", "PII_M1_THR": str(root / "no_thr.json")},
                # Запрещённый default в порогах
                {"PII_M1": str(weights), "PII_M1_TYPES": "ДОЛЖНОСТЬ", "PII_M1_THR": str(thr_default)},
                # Порог ниже 0.5
                {"PII_M1": str(weights), "PII_M1_TYPES": "ДОЛЖНОСТЬ", "PII_M1_THR": str(thr_low)},
                # Отсутствует порог для выбранного типа
                {"PII_M1": str(weights), "PII_M1_TYPES": "ДОЛЖНОСТЬ", "PII_M1_THR": str(thr_missing)},
                # Заданы подпеременные без PII_M1
                {"PII_M1_TYPES": "ДОЛЖНОСТЬ"},
                # Неподдерживаемый профиль
                {"PII_PROFILE": "main", "PII_M1": str(weights), "PII_M1_TYPES": "ДОЛЖНОСТЬ", "PII_M1_THR": str(thr_ok)},
                # Несуществующий каталог энкодера
                {
                    "PII_M1": str(weights),
                    "PII_M1_TYPES": "ДОЛЖНОСТЬ",
                    "PII_M1_THR": str(thr_ok),
                    "PII_M1_MODEL_DIR": str(root / "no_encoder"),
                },
            ]
            for env in bad_envs:
                with self.subTest(env=env), patch.dict(os.environ, self._clean_env(env), clear=True):
                    with self.assertRaises(ValueError):
                        upgrade.resolve_config()
                    src = root / "in"
                    dst = root / "out"
                    src.mkdir(exist_ok=True)
                    (src / "text_input.jsonl").write_text(
                        json.dumps({"id": "1", "text": "demo"}) + "\n", encoding="utf-8"
                    )
                    buf = io.StringIO()
                    with redirect_stdout(buf), redirect_stderr(buf):
                        rc = predict.run(src, dst)
                    self.assertEqual(rc, 1)
                    self.assertIn("PII_M1", buf.getvalue())

    def test_corrupted_weights_fail_closed_resource_error(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            bad_pt = root / "broken.pt"
            bad_pt.write_bytes(b"not a valid torch checkpoint")
            thr = root / "thr.json"
            thr.write_text(json.dumps({"ДОЛЖНОСТЬ": 0.7}), encoding="utf-8")
            cfg = m1_runtime.M1Config(bad_pt, ("ДОЛЖНОСТЬ",), {"ДОЛЖНОСТЬ": 0.7})
            with self.assertRaises(ResourceLoadError):
                m1_runtime.load_detector(cfg, device="cpu")

    def test_light_checks_containers_captions_pan_pin_format(self):
        # 1. without_captions: подпись «ФИО» снимается
        t1 = "ФИО: Соколов"
        r1 = m1_runtime.merge_m1_spans(
            t1, [], [_span(t1, "ФИО", "ФАМИЛИЯ", "m1", 0.9), _span(t1, "Соколов", "ФАМИЛИЯ", "m1", 0.8)],
            types={"ФАМИЛИЯ"}, thresholds={"ФАМИЛИЯ": 0.7},
        )
        self.assertEqual([t1[s.start:s.end] for s in r1], ["Соколов"])

        # 2. pan_context: полис ОМС снимается, карта с ключевым словом остаётся
        t2_pol = "Полис ОМС 1234567890123456 оформлен в клинике"
        r2_pol = m1_runtime.merge_m1_spans(
            t2_pol, [], [_span(t2_pol, "1234567890123456", "КАРТА_PAN", "m1", 0.9)],
            types={"КАРТА_PAN"}, thresholds={"КАРТА_PAN": 0.7},
        )
        self.assertEqual(r2_pol, [])
        t2_card = "Оплата по карте 4276123456789012 прошла успешно"
        r2_card = m1_runtime.merge_m1_spans(
            t2_card, [], [_span(t2_card, "4276123456789012", "КАРТА_PAN", "m1", 0.85)],
            types={"КАРТА_PAN"}, thresholds={"КАРТА_PAN": 0.7},
        )
        self.assertEqual([t2_card[s.start:s.end] for s in r2_card], ["4276123456789012"])

        # 3. pin_allowed: домофон снимается, пин карты остаётся
        t3 = "Код домофона 4321; пин-код карты 9876"
        r3 = m1_runtime.merge_m1_spans(
            t3, [],
            [_span(t3, "4321", "КАРТА_PIN", "m1", 0.9), _span(t3, "9876", "КАРТА_PIN", "m1", 0.85)],
            types={"КАРТА_PIN"}, thresholds={"КАРТА_PIN": 0.7},
        )
        self.assertEqual([t3[s.start:s.end] for s in r3], ["9876"])

        # 4. Форматный фильтр (_loose_ok): обрывок UUID не токен, мусорная геолокация и короткий IBAN снимаются
        t4 = "id=123e4567-e89b-12d3-a456-426614174000 geo=abc IBAN=RU12 valid=55.75, 37.61"
        r4 = m1_runtime.merge_m1_spans(
            t4, [],
            [
                _span(t4, "e89b-12d3", "ТОКЕН", "m1", 0.95),
                _span(t4, "abc", "ГЕОЛОКАЦИЯ", "m1", 0.95),
                _span(t4, "RU12", "IBAN", "m1", 0.95),
                _span(t4, "55.75, 37.61", "ГЕОЛОКАЦИЯ", "m1", 0.85),
            ],
            types={"ТОКЕН", "ГЕОЛОКАЦИЯ", "IBAN"},
            thresholds={"ТОКЕН": 0.7, "ГЕОЛОКАЦИЯ": 0.7, "IBAN": 0.7},
        )
        self.assertEqual([(t4[s.start:s.end], s.type) for s in r4], [("55.75, 37.61", "ГЕОЛОКАЦИЯ")])

        # 5. CONTAINERS: вложенный ЛОГИН внутри URL подавляется контейнером URL
        t5 = "https://example.org/user/ivan_demo"
        r5 = m1_runtime.merge_m1_spans(
            t5, [],
            [_span(t5, t5, "URL", "m1", 0.80), _span(t5, "ivan_demo", "ЛОГИН", "m1", 0.95)],
            types={"URL", "ЛОГИН"}, thresholds={"URL": 0.7, "ЛОГИН": 0.7},
        )
        self.assertEqual([(t5[s.start:s.end], s.type) for s in r5], [(t5, "URL")])

    def test_margin_over_threshold_and_free_slots_only(self):
        # При споре двух разных типов за одно место побеждает больший запас над порогом (score - thr[type]).
        t = "Начальник отдела и инженер 1234"
        base = [_span(t, "Начальник отдела", "ДОЛЖНОСТЬ", "base", 0.95)]
        cands = [
            _span(t, "Начальник", "ДОЛЖНОСТЬ", "m1", 0.99),  # пересекает base -> отбрасывается
            _span(t, "инженер", "ДОЛЖНОСТЬ", "m1", 0.76),    # запас +0.26 (0.76 - 0.50) -> побеждает!
            _span(t, "инженер", "ЛОГИН", "m1", 0.90),        # сырой балл выше, но запас +0.05 (0.90 - 0.85)
        ]
        out = m1_runtime.merge_m1_spans(
            t, base, cands,
            types={"ДОЛЖНОСТЬ", "ЛОГИН"},
            thresholds={"ДОЛЖНОСТЬ": 0.50, "ЛОГИН": 0.85},
        )
        self.assertEqual(
            [(t[s.start:s.end], s.type, s.source) for s in out],
            [("Начальник отдела", "ДОЛЖНОСТЬ", "base"), ("инженер", "ДОЛЖНОСТЬ", "m1")],
        )

    def test_cpu_tiny_checkpoint_end_to_end(self):
        """Реальная загрузка и инференс крошечного чекпоинта M1 на CPU без GPU."""
        import torch
        from transformers import AutoTokenizer, BertConfig, BertModel

        # Нужен только токенизатор базовой модели. Путь к нему зависит от машины, поэтому берется из окружения.
        rubert_env = os.environ.get("PII_TEST_RUBERT_DIR")
        if not rubert_env:
            self.skipTest("Не задан PII_TEST_RUBERT_DIR (каталог токенизатора rubert-base-pii-ner)")
        rubert_dir = Path(rubert_env)
        if not rubert_dir.is_dir():
            self.skipTest("Локальный токенизатор rubert-base-pii-ner недоступен")

        with TemporaryDirectory() as folder:
            root = Path(folder)
            tok = AutoTokenizer.from_pretrained(rubert_dir, use_fast=True, local_files_only=True)
            cfg = BertConfig(
                vocab_size=max(int(tok.vocab_size), len(tok)),
                hidden_size=32,
                num_hidden_layers=1,
                num_attention_heads=2,
                intermediate_size=64,
                max_position_embeddings=128,
                pad_token_id=int(tok.pad_token_id or 0),
            )
            enc = BertModel(cfg, add_pooling_layer=False)
            mod = m1_runtime._build_m1_module(enc, len(m1_runtime.TYPES_51), dropout=0.0)
            # Делаем детерминированную голову: высокий логит для ДОЛЖНОСТЬ (inside=+4, start=-4).
            with torch.no_grad():
                mod.head.weight.zero_()
                mod.head.bias.fill_(-6.0)
                idx = m1_runtime.TYPES_51.index("ДОЛЖНОСТЬ")
                mod.head.bias[idx * 2] = 4.0
                mod.head.bias[idx * 2 + 1] = -4.0

            ckpt_path = root / "tiny_m1.pt"
            torch.save(
                {
                    "types": list(m1_runtime.TYPES_51),
                    "max_length": 128,
                    "window_step": 96,
                    "model_meta": {
                        "is_tiny_dummy": True,
                        "model_dir": str(rubert_dir),
                        "hidden_size": 32,
                        "num_layers": 1,
                        "num_heads": 2,
                    },
                    "model_state_dict": mod.state_dict(),
                },
                ckpt_path,
            )
            thr_path = root / "thr.txt"
            thr_path.write_text("ДОЛЖНОСТЬ = 0.70\n", encoding="utf-8")

            m1_cfg = m1_runtime.M1Config(
                weights_path=ckpt_path,
                types=("ДОЛЖНОСТЬ",),
                thresholds=m1_runtime.load_thresholds(thr_path, ("ДОЛЖНОСТЬ",)),
            )
            with patch("torch.cuda.is_available", return_value=False):
                det = m1_runtime.load_detector(m1_cfg)
            self.assertEqual(det.device, "cpu")
            res = det.apply_many(["Ведущий аналитик данных"], [[]])
            self.assertEqual(len(res), 1)
            self.assertTrue(any(s.type == "ДОЛЖНОСТЬ" and s.source == "m1" for s in res[0]))

    def test_parity_with_d0_r1merge_if_present(self):
        # Сверка слияния с эталонной реализацией из подготовки обучающих данных; ее файла в репозитории нет,
        # путь передается через окружение.
        merge_env = os.environ.get("PII_TEST_M1_MERGE_REF")
        if not merge_env:
            self.skipTest("Не задан PII_TEST_M1_MERGE_REF (эталонный r1merge.py)")
        d0_merge = Path(merge_env)
        if not d0_merge.is_file():
            self.skipTest("Эталонный r1merge.py недоступен в этом окружении")
        import importlib.util

        spec = importlib.util.spec_from_file_location("_d0_r1merge_test", d0_merge)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        text = "0123456789 0123456789 0123456789 0123456789 0123456789"
        base_raw = [[0, 5, "EMAIL", 0.99, "base"]]
        add_raw = [
            [10, 14, "КАРТА_PIN", 0.90, "m1"],
            [10, 14, "КАРТА_CVV", 0.75, "m1"],  # больший запас над порогом (+0.25 vs +0.05)
            [20, 25, "ЛОГИН", 0.72, "m1"],
            [22, 28, "ДОЛЖНОСТЬ", 0.80, "m1"],
            [3, 8, "ЛОГИН", 0.99, "m1"],        # пересекает base
        ]
        thr = {"КАРТА_CVV": 0.50, "КАРТА_PIN": 0.85, "ЛОГИН": 0.70, "ДОЛЖНОСТЬ": 0.75}
        ref = mod.merge_doc_spans(base_raw, add_raw, types=set(thr), thr_by_type=thr)
        got = m1_runtime.merge_m1_spans(
            text,
            [Span(a, b, t, c, s) for a, b, t, c, s in base_raw],
            [Span(a, b, t, c, s) for a, b, t, c, s in add_raw],
            types=set(thr),
            thresholds=thr,
            apply_light_checks=False,
        )
        self.assertEqual(
            [[s.start, s.end, s.type, s.confidence, s.source] for s in got],
            ref,
        )

    def test_m1_position_only_release_candidate_mode(self):
        """Режим кандидата в выпуск: ТОЛЬКО ДОЛЖНОСТЬ, строго свободные места, порог 0.7."""
        with TemporaryDirectory() as folder:
            root = Path(folder)
            weights = root / "m1.pt"
            weights.write_bytes(b"stub")

            # 1) Пресет PII_M1_POSITION_ONLY=1
            with patch.dict(
                os.environ,
                self._clean_env({"PII_M1": str(weights), "PII_M1_POSITION_ONLY": "1"}),
                clear=True,
            ):
                profile, _, _ = upgrade.resolve_config()
                cfg = upgrade.resolve_m1_config(profile)
            self.assertIsNotNone(cfg)
            self.assertEqual(cfg.types, ("ДОЛЖНОСТЬ",))
            self.assertEqual(cfg.thresholds, {"ДОЛЖНОСТЬ": 0.7})

            # 2) Явный режим PII_M1=<path> PII_M1_TYPES=ДОЛЖНОСТЬ PII_M1_THR=0.7
            with patch.dict(
                os.environ,
                self._clean_env({"PII_M1": str(weights), "PII_M1_TYPES": "ДОЛЖНОСТЬ", "PII_M1_THR": "0.7"}),
                clear=True,
            ):
                profile, _, _ = upgrade.resolve_config()
                cfg2 = upgrade.resolve_m1_config(profile)
            self.assertEqual(cfg2.types, ("ДОЛЖНОСТЬ",))
            self.assertEqual(cfg2.thresholds, {"ДОЛЖНОСТЬ": 0.7})

            # 3) PII_M1=1 ищет <PII_MODELS>/m1.pt (fail-closed если отсутствует, OK если есть)
            with patch.dict(
                os.environ,
                self._clean_env({"PII_MODELS": str(root), "PII_M1": "1", "PII_M1_POSITION_ONLY": "1"}),
                clear=True,
            ):
                cfg3 = upgrade.resolve_m1_config("release")
            self.assertEqual(cfg3.weights_path, weights)
            self.assertEqual(cfg3.types, ("ДОЛЖНОСТЬ",))
            self.assertEqual(cfg3.thresholds, {"ДОЛЖНОСТЬ": 0.7})

            # 4) Fail-closed: несовместимый PII_M1_TYPES или неверное значение PII_M1_POSITION_ONLY
            for bad in (
                {"PII_M1": str(weights), "PII_M1_POSITION_ONLY": "maybe"},
                {"PII_M1": str(weights), "PII_M1_POSITION_ONLY": "1", "PII_M1_TYPES": "ЛОГИН"},
                {"PII_M1_POSITION_ONLY": "1"},
                {"PII_M1": str(weights), "PII_M1_TYPES": "ДОЛЖНОСТЬ,ЛОГИН", "PII_M1_THR": "0.7"},
            ):
                with self.subTest(bad=bad), patch.dict(os.environ, self._clean_env(bad), clear=True):
                    with self.assertRaises(ValueError):
                        upgrade.resolve_config()

        # 5) Поведение слияния: свободное место -> ДОЛЖНОСТЬ; пересечение -> НЕ добавляется и тип НЕ меняется;
        #    score < 0.7 -> НЕ добавляется; любой другой тип кроме ДОЛЖНОСТЬ -> игнорируется.
        text = "Свободный инженер, занятый логин demo_user, слабый менеджер, чужой пароль secret99."
        existing = [_span(text, "demo_user", "ЛОГИН", "base", 0.92)]
        cands = [
            _span(text, "инженер", "ДОЛЖНОСТЬ", "m1", 0.70),      # свободное место, ровно 0.70 -> добавляется
            _span(text, "demo_user", "ДОЛЖНОСТЬ", "m1", 0.99),    # точное совпадение с existing -> НЕ добавляется/НЕ меняет тип
            _span(text, "логин demo_user", "ДОЛЖНОСТЬ", "m1", 0.98),  # пересечение -> НЕ добавляется
            _span(text, "менеджер", "ДОЛЖНОСТЬ", "m1", 0.699),    # < 0.70 -> НЕ добавляется
            _span(text, "secret99", "ПАРОЛЬ", "m1", 0.99),        # другой тип -> игнорируется
            _span(text, "Свободный", "ОРГАНИЗАЦИЯ", "m1", 0.99),  # другой тип -> игнорируется
        ]
        out = m1_runtime.merge_m1_spans(
            text, existing, cands,
            types=frozenset(cfg.types),
            thresholds=cfg.thresholds,
            apply_light_checks=True,
        )
        self.assertEqual(
            [(text[s.start:s.end], s.type, s.source) for s in out],
            [("инженер", "ДОЛЖНОСТЬ", "m1"), ("demo_user", "ЛОГИН", "base")],
        )

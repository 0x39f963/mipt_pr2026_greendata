"""Проверки необязательного правила границ R2 (PII_R2_GEO_BOUNDS, по умолчанию выключено) и его места в конвейере."""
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

import predict
from experiments import audit_r18, audit_updates, geo_bounds, salary_rule_k, upgrade
from pii.contracts import Span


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


def _span(text: str, fragment: str, kind: str, source: str = "model:rubert", confidence: float = 0.9) -> Span:
    start = text.index(fragment)
    return Span(start, start + len(fragment), kind, confidence, source)


class GeoBoundsR2Tests(unittest.TestCase):
    def _clean_env(self, overrides=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith("PII_")}
        if overrides:
            env.update(overrides)
        return env

    def _build_with_stubs(self, env_overrides=None):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "nym-pii-multilingual").mkdir()
            (root / "context.npz").write_bytes(b"stub")
            (root / "captions.json").write_text("[]", encoding="utf-8")
            (root / "banks.jsonl").write_text(
                '{"short":"Демобанк","name":"Тестовый Демобанк","variants":["Демобанк"]}\n',
                encoding="utf-8",
            )
            (root / "expiry.json").write_text("{}", encoding="utf-8")
            (root / "fastino").mkdir()
            (root / "industry.npz").write_bytes(b"stub")

            cfg = SimpleNamespace(label2id={"B-PIN": 1}, id2label={1: "B-PIN"})
            base = SimpleNamespace(
                guard=SimpleNamespace(threshold=0.85, labels={"industry": "ОТРАСЛЬ"}),
                nym=SimpleNamespace(model=SimpleNamespace(config=cfg)),
                context=SimpleNamespace(),
            )
            fake_gliner = MagicMock()
            fake_gliner.from_pretrained.return_value.to.return_value.eval.return_value = Mock()
            with (
                patch.dict(os.environ, self._clean_env(env_overrides), clear=True),
                _stub_gliner2(fake_gliner),
                patch("pii.text_pipeline.TextPipeline", return_value=base),
                patch("experiments.expiry_runtime.load_filter", return_value=lambda t, s: True),
                patch("experiments.industry.Industry", return_value=Mock()),
            ):
                return upgrade.build([], root)

    def test_off_by_default_exact_parity(self):
        model = self._build_with_stubs({})
        self.assertFalse(model.r2_geo_bounds)

        text = "Адрес: г. Зеленоборск, Вымышленская обл."
        spans = [_span(text, "Зеленоборск", "ГОРОД"), _span(text, "Вымышленская обл", "МЕСТОПОЛОЖЕНИЕ")]
        base = Mock()
        base.detect_many.return_value = [spans]
        up = upgrade.Upgraded(base, ())
        up.team_variant = "combined"
        up.audit_variant = "pan_guard2"
        with patch("experiments.upgrade.geo_bounds.apply") as spy_r2:
            out, = up.detect_many([text])
        spy_r2.assert_not_called()
        self.assertEqual([text[s.start:s.end] for s in out], ["Зеленоборск", "Вымышленская обл"])

    def test_geo_bounds_rules_synthetic(self):
        t1 = "Адрес: г. Зеленоборск, ул. Вымышленная"
        out1 = geo_bounds.apply(t1, [_span(t1, "Зеленоборск", "ГОРОД", "model:rubert", 0.87)])
        self.assertEqual(len(out1), 1)
        self.assertEqual(t1[out1[0].start:out1[0].end], "г. Зеленоборск")
        self.assertEqual((out1[0].confidence, out1[0].source), (0.87, "model:rubert"))

        t2 = "проживает: город п. Тихолесье; г. ст. Новокаменская"
        out2 = geo_bounds.apply(t2, [_span(t2, "Тихолесье", "ГОРОД"), _span(t2, "Новокаменская", "ГОРОД")])
        self.assertEqual([t2[s.start:s.end] for s in out2], ["город п. Тихолесье", "г. ст. Новокаменская"])

        # Подпись поля, окончание слова и перенос строки не захватываются.
        for text, target in (
            ("Город: Зеленоборск", "Зеленоборск"),
            ("Пирог Зеленоборск", "Зеленоборск"),
            ("г.\nЗеленоборск", "Зеленоборск"),
        ):
            with self.subTest(text=text):
                res = geo_bounds.apply(text, [_span(text, target, "ГОРОД")])
                self.assertEqual(text[res[0].start:res[0].end], target)

        # Без пересечения с соседом.
        t3 = "с. Тихолесье"
        other = Span(0, 2, "УЛИЦА", 0.5, "test")
        res3 = geo_bounds.apply(t3, [other, _span(t3, "Тихолесье", "ГОРОД")])
        self.assertEqual(t3[res3[1].start:res3[1].end], "Тихолесье")
        self.assertEqual(res3[0], other)

        # МЕСТОПОЛОЖЕНИЕ: Респ. и точка после обл., но не точка предложения.
        t4 = "Вымышленская обл., Респ. Условия. Живет в Вымышленской области."
        s4 = [
            _span(t4, "Вымышленская обл", "МЕСТОПОЛОЖЕНИЕ"),
            _span(t4, "Условия", "МЕСТОПОЛОЖЕНИЕ"),
            _span(t4, "Вымышленской области", "МЕСТОПОЛОЖЕНИЕ"),
        ]
        res4 = geo_bounds.apply(t4, s4)
        self.assertEqual(
            [t4[s.start:s.end] for s in res4],
            ["Вымышленская обл.", "Респ. Условия", "Вымышленской области"],
        )

    def test_full_b7_order_and_execution(self):
        model = self._build_with_stubs({
            "PII_R18_PS_TOK5": "1",
            "PII_R18_GOSNOMER": "1",
            "PII_R18_PHONE": "1",
            "PII_SALARY_RULE_K": "1",
            "PII_R2_GEO_BOUNDS": "1",
        })
        self.assertEqual(model.r18_variants, ("ps_tok5", "gosnomer", "phone"))
        self.assertTrue(model.salary_rule_k)
        self.assertTrue(model.r2_geo_bounds)

        text = "г. Зеленоборск. log ab123. Предлагаем 120 тыс. руб. в месяц."
        base_spans = [
            _span(text, "Зеленоборск", "ГОРОД", "model:rubert", 0.91),
            _span(text, "ab123", "ТОКЕН", "context", 0.85),
        ]
        base = Mock()
        base.detect_many.return_value = [base_spans]
        up = upgrade.Upgraded(base, ())
        up.team_variant = "combined"
        up.audit_variant = "pan_guard2"
        up.r18_variants = model.r18_variants
        up.salary_rule_k = model.salary_rule_k
        up.r2_geo_bounds = model.r2_geo_bounds

        calls = []
        real_team = upgrade.team_updates.apply
        real_audit = audit_updates.apply
        real_r18 = audit_r18.apply
        real_k = salary_rule_k.apply
        real_r2 = geo_bounds.apply

        with (
            patch("experiments.upgrade.team_updates.apply",
                  side_effect=lambda t, f, v: (calls.append(("team", v)), real_team(t, f, v))[1]),
            patch("experiments.upgrade.audit_updates.apply",
                  side_effect=lambda t, f, v: (calls.append(("audit", v)), real_audit(t, f, v))[1]),
            patch("experiments.upgrade.audit_r18.apply",
                  side_effect=lambda t, f, v: (calls.append(("r18", v)), real_r18(t, f, v))[1]),
            patch("experiments.upgrade.salary_rule_k.apply",
                  side_effect=lambda t, f: (calls.append(("salary_k", True)), real_k(t, f))[1]),
            patch("experiments.upgrade.geo_bounds.apply",
                  side_effect=lambda t, f: (calls.append(("r2", True)), real_r2(t, f))[1]),
        ):
            out, = up.detect_many([text])

        self.assertEqual(
            calls,
            [
                ("team", "combined"),
                ("audit", "pan_guard2"),
                ("r18", "ps_tok5"),
                ("r18", "gosnomer"),
                ("r18", "phone"),
                ("salary_k", True),
                ("r2", True),
            ],
        )
        self.assertEqual(
            [(text[s.start:s.end], s.type) for s in out],
            [("г. Зеленоборск", "ГОРОД"), ("120 тыс. руб. в месяц", "ЗАРПЛАТА")],
        )

    def test_cli_flag_and_invalid_env_fail_closed(self):
        with TemporaryDirectory() as folder:
            src = Path(folder) / "in"
            dst = Path(folder) / "out"
            src.mkdir()
            (src / "text_input.jsonl").write_text(
                json.dumps({"id": "1", "text": "demo"}) + "\n", encoding="utf-8"
            )
            seen = []

            def fake_build(detectors, root):
                profile, _, _ = upgrade.resolve_config()
                seen.append(upgrade.resolve_r2_geo_bounds(profile))
                s = Mock()
                s.detect_many.return_value = [[]]
                return s

            stream = io.StringIO()
            with (
                patch.dict(os.environ, self._clean_env({}), clear=True),
                patch.object(predict, "build_detectors", return_value=[Mock(), Mock(), Mock()]),
                patch("experiments.upgrade.build", side_effect=fake_build),
                redirect_stdout(stream), redirect_stderr(stream),
            ):
                rc0 = predict.main(["--input", str(src), "--output", str(dst)])
                rc1 = predict.main(["--input", str(src), "--output", str(dst), "--r2-geo-bounds"])
                rc2 = predict.main(["--input", str(src), "--output", str(dst)])
            self.assertEqual([rc0, rc1, rc2], [0, 0, 0])
            self.assertEqual(seen, [False, True, False])

        for env in (
            {"PII_R2_GEO_BOUNDS": "maybe"},
            {"PII_R2_GEO_BOUNDS": "2"},
            {"PII_PROFILE": "main", "PII_R2_GEO_BOUNDS": "1"},
            {"PII_PROFILE": "upgrade", "PII_R2_GEO_BOUNDS": "1"},
        ):
            with self.subTest(env=env), patch.dict(os.environ, self._clean_env(env), clear=True):
                with self.assertRaises(ValueError):
                    upgrade.resolve_config()
                with TemporaryDirectory() as folder:
                    src = Path(folder) / "in"
                    dst = Path(folder) / "out"
                    src.mkdir()
                    (src / "text_input.jsonl").write_text(
                        json.dumps({"id": "1", "text": "demo"}) + "\n", encoding="utf-8"
                    )
                    buf = io.StringIO()
                    with redirect_stdout(buf), redirect_stderr(buf):
                        rc = predict.run(src, dst)
                    self.assertEqual(rc, 1)
                    self.assertIn("PII_R2_GEO_BOUNDS", buf.getvalue())

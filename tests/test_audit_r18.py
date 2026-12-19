"""Проверки опциональных фильтров audit_r18 (ps_tok5, gosnomer, phone): все выключены по умолчанию."""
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
from experiments import audit_r18, audit_updates, upgrade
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


def _span(text: str, fragment: str, kind: str, source: str = "context", confidence: float = 0.9) -> Span:
    start = text.index(fragment)
    return Span(start, start + len(fragment), kind, confidence, source)


class AuditR18Tests(unittest.TestCase):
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

    def test_all_off_by_default_exact_baseline_parity(self):
        model = self._build_with_stubs({})
        self.assertEqual(model.r18_variants, ())

        text = "log --- x ab123 noplate 12345"
        spans = [
            _span(text, "---", "ПАРОЛЬ", "context"),
            _span(text, "ab123", "ТОКЕН", "context"),
            _span(text, "noplate", "ГОСНОМЕР", "context"),
            _span(text, "12345", "ТЕЛЕФОН", "context"),
        ]
        base = Mock()
        base.detect_many.return_value = [spans]
        up = upgrade.Upgraded(base, ())
        up.team_variant = "combined"
        up.audit_variant = "pan_guard2"
        self.assertEqual(up.r18_variants, ())
        with patch("experiments.upgrade.audit_r18.apply") as spy:
            out, = up.detect_many([text])
        spy.assert_not_called()
        self.assertEqual(out, spans)

    def test_each_flag_individually(self):
        text = "err --- ab123 ZZZ 12345 А123ВС77 +7 900 123 45 67 secret_long_token"
        spans = [
            _span(text, "---", "ПАРОЛЬ", "context"),
            _span(text, "ab123", "ТОКЕН", "context"),
            _span(text, "ZZZ", "ГОСНОМЕР", "context"),
            _span(text, "12345", "ТЕЛЕФОН", "context"),
            _span(text, "А123ВС77", "ГОСНОМЕР", "context"),
            _span(text, "+7 900 123 45 67", "ТЕЛЕФОН", "context"),
            _span(text, "secret_long_token", "ТОКЕН", "context"),
            _span(text, "ZZZ", "ГОСНОМЕР", "rules"),
        ]

        # 1) Только ps_tok5
        m_ps = self._build_with_stubs({"PII_R18_PS_TOK5": "1"})
        self.assertEqual(m_ps.r18_variants, ("ps_tok5",))
        base = Mock()
        base.detect_many.return_value = [spans]
        up = upgrade.Upgraded(base, ())
        up.r18_variants = m_ps.r18_variants
        out_ps, = up.detect_many([text])
        self.assertEqual(
            [(text[s.start:s.end], s.type, s.source) for s in out_ps],
            [
                ("ZZZ", "ГОСНОМЕР", "context"),
                ("12345", "ТЕЛЕФОН", "context"),
                ("А123ВС77", "ГОСНОМЕР", "context"),
                ("+7 900 123 45 67", "ТЕЛЕФОН", "context"),
                ("secret_long_token", "ТОКЕН", "context"),
                ("ZZZ", "ГОСНОМЕР", "rules"),
            ],
        )

        # 2) Только gosnomer (не трогает source != "context")
        m_g = self._build_with_stubs({"PII_R18_GOSNOMER": "1"})
        self.assertEqual(m_g.r18_variants, ("gosnomer",))
        up.r18_variants = m_g.r18_variants
        out_g, = up.detect_many([text])
        self.assertNotIn(_span(text, "ZZZ", "ГОСНОМЕР", "context"), out_g)
        self.assertIn(_span(text, "А123ВС77", "ГОСНОМЕР", "context"), out_g)
        self.assertIn(_span(text, "ZZZ", "ГОСНОМЕР", "rules"), out_g)
        self.assertIn(_span(text, "ab123", "ТОКЕН", "context"), out_g)

        # 3) Только phone
        m_ph = self._build_with_stubs({"PII_R18_PHONE": "1"})
        self.assertEqual(m_ph.r18_variants, ("phone",))
        up.r18_variants = m_ph.r18_variants
        out_ph, = up.detect_many([text])
        self.assertNotIn(_span(text, "12345", "ТЕЛЕФОН", "context"), out_ph)
        self.assertIn(_span(text, "+7 900 123 45 67", "ТЕЛЕФОН", "context"), out_ph)
        self.assertIn(_span(text, "ZZZ", "ГОСНОМЕР", "context"), out_ph)

    def test_all_three_flags_combined_and_strict_order(self):
        model = self._build_with_stubs({
            "PII_R18_PHONE": "1",
            "PII_R18_GOSNOMER": "1",
            "PII_R18_PS_TOK5": "1",
        })
        self.assertEqual(model.r18_variants, ("ps_tok5", "gosnomer", "phone"))

        text = "err --- ab123 ZZZ 12345 А123ВС77 +7 900 123 45 67"
        spans = [
            _span(text, "---", "ПАРОЛЬ", "context"),
            _span(text, "ab123", "ТОКЕН", "context"),
            _span(text, "ZZZ", "ГОСНОМЕР", "context"),
            _span(text, "12345", "ТЕЛЕФОН", "context"),
            _span(text, "А123ВС77", "ГОСНОМЕР", "context"),
            _span(text, "+7 900 123 45 67", "ТЕЛЕФОН", "context"),
        ]
        base = Mock()
        base.detect_many.return_value = [spans]
        up = upgrade.Upgraded(base, ())
        up.team_variant = "combined"
        up.audit_variant = "pan_guard2"
        up.r18_variants = model.r18_variants

        calls = []
        real_team = upgrade.team_updates.apply
        real_audit = audit_updates.apply
        real_r18 = audit_r18.apply

        with (
            patch("experiments.upgrade.team_updates.apply",
                  side_effect=lambda t, f, v: (calls.append(("team", v)), real_team(t, f, v))[1]),
            patch("experiments.upgrade.audit_updates.apply",
                  side_effect=lambda t, f, v: (calls.append(("audit", v)), real_audit(t, f, v))[1]),
            patch("experiments.upgrade.audit_r18.apply",
                  side_effect=lambda t, f, v: (calls.append(("r18", v)), real_r18(t, f, v))[1]),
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
            ],
        )
        self.assertEqual(
            [(text[s.start:s.end], s.type) for s in out],
            [("А123ВС77", "ГОСНОМЕР"), ("+7 900 123 45 67", "ТЕЛЕФОН")],
        )

    def test_cli_flags_enable_and_restore_environment(self):
        with TemporaryDirectory() as folder:
            src = Path(folder) / "in"
            dst = Path(folder) / "out"
            src.mkdir()
            (src / "text_input.jsonl").write_text(
                json.dumps({"id": "1", "text": "demo"}) + "\n", encoding="utf-8"
            )
            seen_variants = []

            def fake_build(detectors, root):
                profile, _, _ = upgrade.resolve_config()
                seen_variants.append(upgrade.resolve_r18_variants(profile))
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
                rc1 = predict.main(["--input", str(src), "--output", str(dst), "--r18-ps-tok5"])
                rc2 = predict.main(["--input", str(src), "--output", str(dst), "--r18-phone", "--r18-gosnomer"])
                # После вызовов CLI переменные не должны протечь в окружение.
                rc3 = predict.main(["--input", str(src), "--output", str(dst)])
            self.assertEqual([rc0, rc1, rc2, rc3], [0, 0, 0, 0])
            self.assertEqual(
                seen_variants,
                [(), ("ps_tok5",), ("gosnomer", "phone"), ()],
            )

    def test_invalid_r18_flag_or_profile_raises(self):
        for env in (
            {"PII_R18_PS_TOK5": "maybe"},
            {"PII_R18_GOSNOMER": "2"},
            {"PII_PROFILE": "main", "PII_R18_PHONE": "1"},
            {"PII_PROFILE": "upgrade", "PII_R18_PS_TOK5": "1"},
        ):
            with self.subTest(env=env), patch.dict(os.environ, self._clean_env(env), clear=True):
                with self.assertRaises(ValueError):
                    upgrade.resolve_config()

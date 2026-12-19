"""Проверки опционального правила зарплаты K (по умолчанию OFF) и полного порядка пайплайна."""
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
from experiments import audit_r18, audit_updates, salary_rule_k, upgrade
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


class SalaryRuleKTests(unittest.TestCase):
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
        self.assertFalse(model.salary_rule_k)

        text = "Сотрудник получает 120 тыс. руб. в месяц"
        base = Mock()
        base.detect_many.return_value = [[]]
        up = upgrade.Upgraded(base, ())
        up.team_variant = "combined"
        up.audit_variant = "pan_guard2"
        with (
            patch("experiments.upgrade.audit_r18.apply") as spy_r18,
            patch("experiments.upgrade.salary_rule_k.apply") as spy_k,
        ):
            out, = up.detect_many([text])
        spy_r18.assert_not_called()
        spy_k.assert_not_called()
        self.assertEqual(out, [])

    def test_rule_k_logic_and_t5_fixes(self):
        # 1) Исправленная ошибка: «множитель + валюта» не обрезается на «тыс.»
        t1 = "Его оклад составляет 120 тыс. руб."
        out1 = salary_rule_k.propose(t1)
        self.assertEqual([(t1[s.start:s.end], s.type, s.source) for s in out1],
                         [("120 тыс. руб.", "ЗАРПЛАТА", "check:salary-k")])

        # 2) Исправленная ошибка: «тысяч» не даёт ложного периода (граница \bч\b)
        t2 = "Оформлен кредит на 50 тысяч рублей."
        self.assertEqual(salary_rule_k.propose(t2), [])

        # 3) Отличие K от J: при чужом слове (neg) и слове об оплате (pos) без периода K отвергает сумму
        t3 = "Оклад и премия составили 95 000 руб."
        self.assertEqual(salary_rule_k.propose(t3), [])

        # 4) При чужом слове + оплата + период K принимает
        t4 = "Оклад и премия: 95 000 руб. в месяц."
        out4 = salary_rule_k.propose(t4)
        self.assertEqual([t4[s.start:s.end] for s in out4], ["95 000 руб. в месяц"])

        # 5) Период без чужого слова и без pos принимается
        t5 = "Предлагаем 85 000 руб./мес."
        out5 = salary_rule_k.propose(t5)
        self.assertEqual([t5[s.start:s.end] for s in out5], ["85 000 руб./мес."])

        # 6) Не перезаписывает уже занятый интервал
        occupied = _span(t1, "120 тыс. руб.", "СЧЕТ", "rules")
        merged = salary_rule_k.apply(t1, [occupied])
        self.assertEqual(merged, [occupied])

    def test_salary_rule_k_flag_individually(self):
        model = self._build_with_stubs({"PII_SALARY_RULE_K": "1"})
        self.assertEqual(model.r18_variants, ())
        self.assertTrue(model.salary_rule_k)

        text = "Инженер получает 120 тыс. руб. в месяц, log ab123"
        base_spans = [_span(text, "ab123", "ТОКЕН", "context")]
        base = Mock()
        base.detect_many.return_value = [base_spans]
        up = upgrade.Upgraded(base, ())
        up.team_variant = "combined"
        up.audit_variant = "pan_guard2"
        up.salary_rule_k = True
        out, = up.detect_many([text])
        # audit_r18 выключен -> ab123 остался; salary_rule_k включён -> зарплата добавлена.
        self.assertEqual(
            [(text[s.start:s.end], s.type) for s in out],
            [("120 тыс. руб. в месяц", "ЗАРПЛАТА"), ("ab123", "ТОКЕН")],
        )

    def test_full_pipeline_order_all_flags_enabled(self):
        """Строгий порядок: combined -> PAN_GUARD2 -> audit_r18 (ps_tok5 -> gosnomer -> phone) -> зарплата K."""
        model = self._build_with_stubs({
            "PII_SALARY_RULE_K": "1",
            "PII_R18_PHONE": "1",
            "PII_R18_GOSNOMER": "1",
            "PII_R18_PS_TOK5": "1",
        })
        self.assertEqual(model.r18_variants, ("ps_tok5", "gosnomer", "phone"))
        self.assertTrue(model.salary_rule_k)

        text = "Полис ОМС 1234567890123456. log --- ab123 ZZZ 12345. Предлагаем 120 тыс. руб. в месяц."
        base_spans = [
            _span(text, "1234567890123456", "КАРТА_PAN", "rules"),
            _span(text, "---", "ПАРОЛЬ", "context"),
            _span(text, "ab123", "ТОКЕН", "context"),
            _span(text, "ZZZ", "ГОСНОМЕР", "context"),
            _span(text, "12345", "ТЕЛЕФОН", "context"),
        ]
        base = Mock()
        base.detect_many.return_value = [base_spans]
        up = upgrade.Upgraded(base, ())
        up.team_variant = "combined"
        up.audit_variant = "pan_guard2"
        up.r18_variants = model.r18_variants
        up.salary_rule_k = model.salary_rule_k

        calls = []
        real_team = upgrade.team_updates.apply
        real_audit = audit_updates.apply
        real_r18 = audit_r18.apply
        real_k = salary_rule_k.apply

        with (
            patch("experiments.upgrade.team_updates.apply",
                  side_effect=lambda t, f, v: (calls.append(("team", v)), real_team(t, f, v))[1]),
            patch("experiments.upgrade.audit_updates.apply",
                  side_effect=lambda t, f, v: (calls.append(("audit", v)), real_audit(t, f, v))[1]),
            patch("experiments.upgrade.audit_r18.apply",
                  side_effect=lambda t, f, v: (calls.append(("r18", v)), real_r18(t, f, v))[1]),
            patch("experiments.upgrade.salary_rule_k.apply",
                  side_effect=lambda t, f: (calls.append(("salary_k", True)), real_k(t, f))[1]),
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
            ],
        )
        # Все шумовые находки сняты (PAN и R18), зарплата K добавлена на свободный интервал.
        self.assertEqual(
            [(text[s.start:s.end], s.type) for s in out],
            [("120 тыс. руб. в месяц", "ЗАРПЛАТА")],
        )

    def test_cli_flag_and_invalid_env(self):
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
                seen.append((upgrade.resolve_r18_variants(profile), upgrade.resolve_salary_rule_k(profile)))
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
                rc1 = predict.main(["--input", str(src), "--output", str(dst), "--salary-rule-k"])
                rc2 = predict.main([
                    "--input", str(src), "--output", str(dst),
                    "--r18-ps-tok5", "--r18-gosnomer", "--r18-phone", "--salary-rule-k",
                ])
                rc3 = predict.main(["--input", str(src), "--output", str(dst)])
            self.assertEqual([rc0, rc1, rc2, rc3], [0, 0, 0, 0])
            self.assertEqual(
                seen,
                [
                    ((), False),
                    ((), True),
                    (("ps_tok5", "gosnomer", "phone"), True),
                    ((), False),
                ],
            )

        for env in (
            {"PII_SALARY_RULE_K": "maybe"},
            {"PII_PROFILE": "main", "PII_SALARY_RULE_K": "1"},
            {"PII_PROFILE": "upgrade", "PII_SALARY_RULE_K": "1"},
        ):
            with self.subTest(env=env), patch.dict(os.environ, self._clean_env(env), clear=True):
                with self.assertRaises(ValueError):
                    upgrade.resolve_config()

"""Проверки единой цепочки принятых правил (experiments/accepted_chain.py)."""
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

import predict
from experiments import accepted_chain, upgrade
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


class AcceptedChainTests(unittest.TestCase):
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

    def test_all_off_by_default_and_no_external_refs(self):
        model = self._build_with_stubs({})
        self.assertEqual(model.accepted_rules, ())
        self.assertEqual(model.r18_variants, ())
        self.assertFalse(model.salary_rule_k)
        self.assertFalse(model.r2_geo_bounds)

        # Все 53 модуля на месте, без дублей флагов, и ни один не ссылается на абсолютные пути машины разработки:
        # в образе поставки таких путей нет. Префиксы собраны по частям, чтобы их не было в самом тесте.
        self.assertEqual(len(accepted_chain.ALL_RULES), 53)
        self.assertEqual(len(accepted_chain.RULES_BY_ID), 53)
        self.assertEqual(len(accepted_chain.RULES_BY_ENV), 53)
        rules_dir = Path(accepted_chain.__file__).resolve().parent / "accepted_rules"
        server_prefixes = tuple("/" + part + "/" for part in ("mnt", "srv", "home"))
        for py in rules_dir.rglob("*.py"):
            src = py.read_text(encoding="utf-8")
            for prefix in server_prefixes:
                self.assertNotIn(prefix, src, f"External path in {py}")

    def test_master_tiers_and_individual_overrides(self):
        for flag, expected_len in (
            ("PII_B19_ALL", 36),
            ("PII_B20_ALL", 42),
            ("PII_B21_ALL", 44),
            ("PII_B22_ALL", 45),
            ("PII_B25_ALL", 48),
            ("PII_B28_ALL", 51),
            ("PII_B30_ALL", 53),
            ("PII_ACCEPTED_ALL", 53),
        ):
            with self.subTest(flag=flag):
                model = self._build_with_stubs({flag: "1"})
                self.assertEqual(len(model.accepted_rules), expected_len)
                # Общие флаги включают и предварительные фильтры: R18, правило оклада K и границы R2.
                self.assertEqual(model.r18_variants, ("ps_tok5", "gosnomer", "phone"))
                self.assertTrue(model.salary_rule_k)
                self.assertTrue(model.r2_geo_bounds)

        # Одно правило можно выключить внутри общего флага, как и отдельный предварительный фильтр.
        model_ov = self._build_with_stubs({
            "PII_ACCEPTED_ALL": "1",
            "PII_B19_VIN": "0",
            "PII_R2_GEO_BOUNDS": "0",
        })
        self.assertEqual(len(model_ov.accepted_rules), 52)
        self.assertNotIn("PII_B19_VIN", [m.ENV_FLAG for m in model_ov.accepted_rules])
        self.assertFalse(model_ov.r2_geo_bounds)

        # Одно правило без общего флага не тянет за собой предварительные фильтры.
        model_one = self._build_with_stubs({"PII_B19_VIN": "1"})
        self.assertEqual([m.ENV_FLAG for m in model_one.accepted_rules], ["PII_B19_VIN"])
        self.assertEqual(model_one.r18_variants, ())
        self.assertFalse(model_one.salary_rule_k)
        self.assertFalse(model_one.r2_geo_bounds)

    def test_fail_closed_invalid_values_and_profiles(self):
        bad_envs = [
            {"PII_B19_ALL": "maybe"},
            {"PII_B22_ALL": "2"},
            {"PII_ACCEPTED_ALL": "invalid"},
            {"PII_B19_R3": "yep"},
            {"PII_B20_PASSWORD_FP": "bad"},
            {"PII_PROFILE": "main", "PII_ACCEPTED_ALL": "1"},
            {"PII_PROFILE": "upgrade", "PII_B19_ALL": "1"},
            {"PII_PROFILE": "main", "PII_B19_VIN": "1"},
        ]
        for env in bad_envs:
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
                    self.assertIn("PII_", buf.getvalue())

    def test_end_to_end_apply_b22_synthetic_cpu(self):
        """Цепочка под PII_B22_ALL на вымышленном примере без видеокарты."""
        text = "Пароль --- ; г. Зеленоборск; код подразделения 770-001; индекс 123456; VIN XTA210990Y2766389"
        base_spans = [
            Span(text.index("---"), text.index("---") + 3, "ПАРОЛЬ", 0.8, "context"),
            Span(text.index("Зеленоборск"), text.index("Зеленоборск") + len("Зеленоборск"), "ГОРОД", 0.9, "model:rubert"),
        ]
        base = Mock()
        base.detect_many.return_value = [base_spans]
        up = upgrade.Upgraded(base, ())
        up.r18_variants = ("ps_tok5", "gosnomer", "phone")
        up.salary_rule_k = True
        up.r2_geo_bounds = True
        up.accepted_rules = accepted_chain.ALL_RULES

        out, = up.detect_many([text])
        got = {(text[s.start:s.end], s.type) for s in out}
        self.assertNotIn(("---", "ПАРОЛЬ"), got)
        self.assertIn(("г. Зеленоборск", "ГОРОД"), got)
        self.assertIn(("770-001", "ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ"), got)
        self.assertIn(("123456", "ИНДЕКС"), got)
        self.assertIn(("XTA210990Y2766389", "VIN"), got)

    def test_cli_master_flags(self):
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
                mods, master_on = upgrade.resolve_accepted_rules(profile)
                seen.append((len(mods), master_on))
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
                rcs = [
                    predict.main(["--input", str(src), "--output", str(dst)]),
                    predict.main(["--input", str(src), "--output", str(dst), "--b19-all"]),
                    predict.main(["--input", str(src), "--output", str(dst), "--b22-all"]),
                    predict.main(["--input", str(src), "--output", str(dst), "--b25-all"]),
                    predict.main(["--input", str(src), "--output", str(dst), "--b28-all"]),
                    predict.main(["--input", str(src), "--output", str(dst), "--b30-all"]),
                    predict.main(["--input", str(src), "--output", str(dst), "--accepted-all"]),
                    predict.main(["--input", str(src), "--output", str(dst), "--reserve-all"]),
                    predict.main(["--input", str(src), "--output", str(dst), "--accepted-all", "--reserve-all"]),
                    predict.main(["--input", str(src), "--output", str(dst), "--b32-all"]),
                    predict.main(["--input", str(src), "--output", str(dst), "--b34-all"]),
                    predict.main(["--input", str(src), "--output", str(dst)]),
                ]
            self.assertEqual(rcs, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
            self.assertEqual(
                seen,
                [(0, False), (36, True), (45, True), (48, True), (51, True), (53, True), (53, True), (6, False), (59, True), (62, True), (65, True), (0, False)],
            )

    def test_reserve_orthogonal_order_overrides_and_fail_closed(self):
        # 1) PII_ACCEPTED_ALL=1 включает 53 принятых правила и R2_geo, без резерва.
        m_acc = self._build_with_stubs({"PII_ACCEPTED_ALL": "1"})
        self.assertEqual(len(m_acc.accepted_rules), 53)
        self.assertFalse(any(m.ENV_FLAG.startswith("PII_RESERVE_") for m in m_acc.accepted_rules))

        # 2) PII_RESERVE_ALL=1 БЕЗ PII_ACCEPTED_ALL включает ровно 6 чистых резервных правил
        #    и не включает предварительные фильтры и принятую цепочку.
        m_res_only = self._build_with_stubs({"PII_RESERVE_ALL": "1"})
        expected_reserve_envs = [
            "PII_RESERVE_ORGANIZATION_FP",
            "PII_RESERVE_CARD_EXPIRY_FN",
            "PII_RESERVE_CARD_CVV_FN",
            "PII_RESERVE_PASSWORD_FN",
            "PII_RESERVE_BIRTH_DATE_FN",
            "PII_RESERVE_CARD_PAN_FN",
        ]
        self.assertEqual([m.ENV_FLAG for m in m_res_only.accepted_rules], expected_reserve_envs)
        self.assertEqual(m_res_only.r18_variants, ())
        self.assertFalse(m_res_only.salary_rule_k)
        self.assertFalse(m_res_only.r2_geo_bounds)

        # 3) PII_ACCEPTED_ALL=1 + PII_RESERVE_ALL=1 -> 53 принятых, затем 6 резервных (59 и R2_geo, всего 60).
        m_both = self._build_with_stubs({"PII_ACCEPTED_ALL": "1", "PII_RESERVE_ALL": "1"})
        self.assertEqual(len(m_both.accepted_rules), 59)
        self.assertEqual([m.ENV_FLAG for m in m_both.accepted_rules[-6:]], expected_reserve_envs)
        self.assertEqual(m_both.r18_variants, ("ps_tok5", "gosnomer", "phone"))
        self.assertTrue(m_both.salary_rule_k)
        self.assertTrue(m_both.r2_geo_bounds)

        # 4) Индивидуальное отключение/включение внутри резерва.
        m_res_ov = self._build_with_stubs({"PII_RESERVE_ALL": "1", "PII_RESERVE_CARD_CVV_FN": "0"})
        self.assertEqual(len(m_res_ov.accepted_rules), 5)
        self.assertNotIn("PII_RESERVE_CARD_CVV_FN", [m.ENV_FLAG for m in m_res_ov.accepted_rules])
        m_res_one = self._build_with_stubs({"PII_RESERVE_PASSWORD_FN": "1"})
        self.assertEqual([m.ENV_FLAG for m in m_res_one.accepted_rules], ["PII_RESERVE_PASSWORD_FN"])

        # 5) Fail-closed на неверные значения и неподдерживаемые профили.
        for bad_env in (
            {"PII_RESERVE_ALL": "maybe"},
            {"PII_RESERVE_CARD_PAN_FN": "2"},
            {"PII_PROFILE": "main", "PII_RESERVE_ALL": "1"},
            {"PII_PROFILE": "upgrade", "PII_RESERVE_PASSWORD_FN": "1"},
        ):
            with self.subTest(env=bad_env), patch.dict(os.environ, self._clean_env(bad_env), clear=True):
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
                    self.assertIn("PII_", buf.getvalue())

    def test_b32_candidate_tc3_order_overrides_and_fail_closed(self):
        # 1) PII_ACCEPTED_ALL=1 по-прежнему дает 53 правила и R2_geo, без резерва и без tc3.
        m_acc = self._build_with_stubs({"PII_ACCEPTED_ALL": "1"})
        self.assertEqual(len(m_acc.accepted_rules), 53)
        self.assertFalse(any(m.ENV_FLAG.startswith(("PII_RESERVE_", "PII_TC3_")) for m in m_acc.accepted_rules))

        # 2) PII_B32_ALL=1 включает цепочку без группы b34 (53 + 6 + 3 = 62 и R2_geo).
        expected_tc3_envs = [
            "PII_TC3_LOGIN_FN",
            "PII_TC3_TECH_FP",
            "PII_TC3_PASSWORD_FN",
        ]
        m_b32 = self._build_with_stubs({"PII_B32_ALL": "1"})
        self.assertEqual(len(m_b32.accepted_rules), 62)
        self.assertEqual([m.ENV_FLAG for m in m_b32.accepted_rules[-3:]], expected_tc3_envs)
        self.assertTrue(all(m.ENV_FLAG.startswith("PII_RESERVE_") for m in m_b32.accepted_rules[-9:-3]))
        self.assertEqual(m_b32.r18_variants, ("ps_tok5", "gosnomer", "phone"))
        self.assertTrue(m_b32.salary_rule_k)
        self.assertTrue(m_b32.r2_geo_bounds)

        # 3) Переопределение PII_B32_ALL=1 PII_TC3_PASSWORD_FN=0 -> 61 правило + R2_geo.
        m_no_pwd = self._build_with_stubs({"PII_B32_ALL": "1", "PII_TC3_PASSWORD_FN": "0"})
        self.assertEqual(len(m_no_pwd.accepted_rules), 61)
        self.assertNotIn("PII_TC3_PASSWORD_FN", [m.ENV_FLAG for m in m_no_pwd.accepted_rules])
        self.assertEqual([m.ENV_FLAG for m in m_no_pwd.accepted_rules[-2:]], ["PII_TC3_LOGIN_FN", "PII_TC3_TECH_FP"])

        # 4) Одно правило tc3 без общего флага, независимо от остальных групп.
        m_one_tc3 = self._build_with_stubs({"PII_TC3_TECH_FP": "1"})
        self.assertEqual([m.ENV_FLAG for m in m_one_tc3.accepted_rules], ["PII_TC3_TECH_FP"])
        self.assertEqual(m_one_tc3.r18_variants, ())
        self.assertFalse(m_one_tc3.salary_rule_k)
        self.assertFalse(m_one_tc3.r2_geo_bounds)

        # 5) Fail-closed на неверные значения и неподдерживаемые профили.
        for bad_env in (
            {"PII_B32_ALL": "maybe"},
            {"PII_TC3_LOGIN_FN": "2"},
            {"PII_TC3_TECH_FP": "invalid"},
            {"PII_TC3_PASSWORD_FN": "yep"},
            {"PII_PROFILE": "main", "PII_B32_ALL": "1"},
            {"PII_PROFILE": "upgrade", "PII_TC3_PASSWORD_FN": "1"},
        ):
            with self.subTest(env=bad_env), patch.dict(os.environ, self._clean_env(bad_env), clear=True):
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
                    self.assertIn("PII_", buf.getvalue())

    def test_b34_clean_composition_order_overrides_and_fail_closed(self):
        import hashlib

        # 1) PII_B34_ALL=0 (по умолчанию) не включает 3 правила группы b34.
        m_b32 = self._build_with_stubs({"PII_B32_ALL": "1"})
        self.assertEqual(len(m_b32.accepted_rules), 62)
        self.assertFalse(any(m.ENV_FLAG.startswith("PII_B34_") for m in m_b32.accepted_rules))

        # 2) Физическое отсутствие 5 удаленных файлов и в tc3_tech_fp осталось 21 подправило.
        repo_root = Path(accepted_chain.__file__).resolve().parents[1]
        for purged in (
            "experiments/accepted_rules/g1/r_cookie.py",
            "experiments/accepted_rules/g2/r_salary.py",
            "experiments/accepted_rules/g5/r_position.py",
            "experiments/accepted_rules/g6/r_salary_tc2.py",
            "experiments/accepted_rules/reserve/r_position_fp.py",
        ):
            self.assertFalse((repo_root / purged).exists(), f"Purged file still exists: {purged}")

        # 3) PII_B34_ALL=1: 65 модулей accepted_rules и R2_geo, всего 66 правил.
        m_b34 = self._build_with_stubs({"PII_B34_ALL": "1"})
        rule_ids = [m.RULE_ID for m in m_b34.accepted_rules]
        env_flags = [m.ENV_FLAG for m in m_b34.accepted_rules]
        self.assertEqual(len(m_b34.accepted_rules), accepted_chain.B34_CHAIN_LEN)
        self.assertEqual(len(m_b34.accepted_rules), 65)
        self.assertEqual(m_b34.r18_variants, ("ps_tok5", "gosnomer", "phone"))
        self.assertTrue(m_b34.salary_rule_k)
        self.assertTrue(m_b34.r2_geo_bounds)

        # Добор COOKIE из g6 остается на своем месте.
        self.assertIn("cookie_fn", rule_ids)
        self.assertIn("PII_B23_COOKIE_FN", env_flags)

        # В tc3_tech_fp ровно 21 подправило.
        tech_mod = next(m for m in m_b34.accepted_rules if m.RULE_ID == "tc3_tech_fp")
        self.assertEqual(len(tech_mod.DEFAULT_RULES), 21)
        self.assertEqual(len(tech_mod.RULES), 21)

        # Порядок хвоста: tc3, затем COOKIE, ЗАРПЛАТА и ОТРАСЛЬ из b34.
        self.assertEqual(
            rule_ids[-6:],
            [
                "tc3_login_fn",
                "tc3_tech_fp",
                "tc3_password_fn",
                "b34_clean_cookie",
                "b34_clean_salary",
                "b34_v1_industry",
            ],
        )
        # Отклоненного правила tc3 для ТОКЕН нет.
        self.assertFalse(any("token" in m.RULE_ID.lower() for m in m_b34.accepted_rules if m.ENV_FLAG.startswith("PII_TC3_")))

        # 4) Локальный model.npz для правила ОТРАСЛЬ существует и совпадает по SHA-256.
        v1_mod = m_b34.accepted_rules[-1]
        self.assertTrue(v1_mod.DEFAULT_MODEL_PATH.is_file())
        actual_sha = hashlib.sha256(v1_mod.DEFAULT_MODEL_PATH.read_bytes()).hexdigest()
        self.assertEqual(actual_sha, "1a09f4a8f7606f233bfc2cd1042ec2968027e51a06a422b9c3dfb43c4149c3d5")
        bundle = v1_mod.load_model()
        self.assertEqual(len(bundle["w"]), len(bundle["feature_names"]))

        # 5) Индивидуальные переопределения и ортогональный вызов.
        m_b34_no_tech = self._build_with_stubs({"PII_B34_ALL": "1", "PII_TC3_TECH_FP": "0"})
        self.assertEqual(len(m_b34_no_tech.accepted_rules), 64)
        self.assertNotIn("tc3_tech_fp", [m.RULE_ID for m in m_b34_no_tech.accepted_rules])

        m_b34_no_pwd = self._build_with_stubs({"PII_B34_ALL": "1", "PII_TC3_PASSWORD_FN": "0"})
        self.assertEqual(len(m_b34_no_pwd.accepted_rules), 64)
        self.assertNotIn("tc3_password_fn", [m.RULE_ID for m in m_b34_no_pwd.accepted_rules])

        m_one_b34 = self._build_with_stubs({"PII_B34_V1_INDUSTRY": "1"})
        self.assertEqual([m.RULE_ID for m in m_one_b34.accepted_rules], ["b34_v1_industry"])
        self.assertFalse(m_one_b34.r2_geo_bounds)

        # 6) Fail-closed на неверные значения, неподдерживаемые профили и одновременные PII_B32_ALL и PII_B34_ALL.
        for bad_env in (
            {"PII_B34_ALL": "maybe"},
            {"PII_B34_CLEAN_COOKIE": "2"},
            {"PII_B34_CLEAN_SALARY": "invalid"},
            {"PII_B34_V1_INDUSTRY": "yep"},
            {"PII_B32_ALL": "1", "PII_B34_ALL": "1"},
            {"PII_PROFILE": "main", "PII_B34_ALL": "1"},
            {"PII_PROFILE": "upgrade", "PII_B34_V1_INDUSTRY": "1"},
        ):
            with self.subTest(env=bad_env), patch.dict(os.environ, self._clean_env(bad_env), clear=True):
                with self.assertRaises(ValueError):
                    upgrade.resolve_config()

    def test_b34_adapters_behavior_synthetic_cpu(self):
        """Поведение tc3_tech_fp и правил COOKIE, ЗАРПЛАТА, ОТРАСЛЬ из b34 на вымышленных примерах."""
        from experiments.accepted_rules.b34 import (
            r_clean_cookie,
            r_clean_salary,
            r_v1_industry,
        )
        from experiments.accepted_rules.tc3 import r_tc3_tech_fp

        # 1) tc3_tech_fp (21 подправило): короткий key=1234 сохраняется, а UPPER_SNAKE=val (C3) снимается.
        short_log = "2026-12-20 10:00:00 INFO auth sid=1234\n2026-12-20 10:00:01 INFO done status=200\n"
        s_pos = short_log.index("sid=1234")
        s_span = [Span(s_pos, s_pos + len("sid=1234"), "COOKIE", 0.9, "test")]
        self.assertEqual(r_tc3_tech_fp.apply_spans(short_log, s_span), s_span)
        c3_log = "2026-12-20 10:00:00 INFO env APP_MODE=production\n2026-12-20 10:00:01 INFO done status=200\n"
        c3_pos = c3_log.index("APP_MODE=production")
        c3_span = [Span(c3_pos, c3_pos + len("APP_MODE=production"), "COOKIE", 0.9, "test")]
        self.assertEqual(r_tc3_tech_fp.apply_spans(c3_log, c3_span), [])

        # 2) COOKIE из b34: снимает явный FP (атрибут RFC) и чинит правую границу COOKIE.
        ck_text = "Cookie: sid=abc123456789; Path=/app"
        p_sid = ck_text.index("sid=abc123")
        p_path = ck_text.index("Path=/app")
        ck_out = r_clean_cookie.apply_spans(ck_text, [
            Span(p_sid, p_sid + len("sid=abc123"), "COOKIE", 0.9, "test"),
            Span(p_path, p_path + len("Path=/app"), "COOKIE", 0.9, "test"),
        ])
        self.assertEqual([(ck_text[s.start:s.end], s.type) for s in ck_out], [("sid=abc123456789", "COOKIE")])

        # 3) ЗАРПЛАТА из b34: добирает явную зарплату и не трогает чужой спан.
        sal_text = "Компания Альфа предлагает зарплату 150 000 руб. в месяц."
        org_s = sal_text.index("Альфа")
        sal_out = r_clean_salary.apply_spans(sal_text, [Span(org_s, org_s + len("Альфа"), "ОРГАНИЗАЦИЯ", 0.9, "test")])
        sal_types = {(sal_text[s.start:s.end], s.type) for s in sal_out}
        self.assertIn(("Альфа", "ОРГАНИЗАЦИЯ"), sal_types)
        self.assertTrue(any(t == "ЗАРПЛАТА" and "150 000" in val for val, t in sal_types))

        # 4) ОТРАСЛЬ из b34 только добавляет ответы на свободных местах с локальным model.npz.
        ind_text = "Профиль компании ООО Вектор. Отрасль: информационные технологии и программное обеспечение."
        v_s = ind_text.index("ООО Вектор")
        base_ind = [Span(v_s, v_s + len("ООО Вектор"), "ОРГАНИЗАЦИЯ", 0.9, "test")]
        ind_out = r_v1_industry.apply_spans(ind_text, base_ind)
        self.assertIn(base_ind[0], ind_out)
        self.assertTrue(all(s.type in ("ОРГАНИЗАЦИЯ", "ОТРАСЛЬ") for s in ind_out))
        self.assertTrue(any(s.type == "ОТРАСЛЬ" for s in ind_out))

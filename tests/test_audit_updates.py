"""Проверки PAN, GUARD2, режима поставки release и переключателя резерва на вымышленных примерах."""
import os
import sys
import unittest
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

from experiments import audit_updates, upgrade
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


def _span(text, fragment, kind, source="rules", confidence=0.95):
    start = text.index(fragment)
    return Span(start, start + len(fragment), kind, confidence, source)


class AuditUpdatesLogicTests(unittest.TestCase):
    def test_pan_context_drops_policy_and_short_without_card_word(self):
        policy_text = "Полис ОМС 1234567890123456 выдан в 2024 году"
        policy_span = _span(policy_text, "1234567890123456", "КАРТА_PAN")
        self.assertEqual(audit_updates.pan_context(policy_text, [policy_span]), [])

        short_text = "Реквизит договора 123456789012345 подтверждён"
        short_span = _span(short_text, "123456789012345", "КАРТА_PAN")
        self.assertEqual(audit_updates.pan_context(short_text, [short_span]), [])

    def test_pan_context_keeps_valid_cards_and_masked_and_other_types(self):
        card16 = "Оплата 4111 2222 3333 4444 прошла успешно"
        s16 = _span(card16, "4111 2222 3333 4444", "КАРТА_PAN")
        self.assertEqual(audit_updates.pan_context(card16, [s16]), [s16])

        card_short = "Карта 123456789012345 активна"
        s_short = _span(card_short, "123456789012345", "КАРТА_PAN")
        self.assertEqual(audit_updates.pan_context(card_short, [s_short]), [s_short])

        masked = "Полис и маска 4111 **** 1111 проверены"
        s_masked = _span(masked, "4111 **** 1111", "КАРТА_PAN")
        self.assertEqual(audit_updates.pan_context(masked, [s_masked]), [s_masked])

        card_after_policy = "Полис ОМС оплачен, карта Visa 1234567890123456"
        s_after = _span(card_after_policy, "1234567890123456", "КАРТА_PAN")
        self.assertEqual(audit_updates.pan_context(card_after_policy, [s_after]), [s_after])

        other = "Полис ОМС 1234567890123456"
        s_other = _span(other, "1234567890123456", "СЧЕТ")
        self.assertEqual(audit_updates.pan_context(other, [s_other]), [s_other])

    def test_context_guard_only_checks_context_source(self):
        text = "timestamp 123456 KB"
        from_rules = _span(text, "123456", "ГЕОЛОКАЦИЯ", source="rules")
        from_ctx = _span(text, "123456", "ГЕОЛОКАЦИЯ", source="context")
        self.assertEqual(audit_updates.context_guard_loose(text, [from_rules, from_ctx]), [from_rules])

    def test_context_guard_loose_formats(self):
        geo_ok = "Точка 55.7558, 37.6173 отмечена"
        s_geo_ok = _span(geo_ok, "55.7558, 37.6173", "ГЕОЛОКАЦИЯ", source="context")
        self.assertEqual(audit_updates.context_guard_loose(geo_ok, [s_geo_ok]), [s_geo_ok])

        geo_bad = "ts=1734567890.123456"
        s_geo_bad = _span(geo_bad, "123456", "ГЕОЛОКАЦИЯ", source="context")
        self.assertEqual(audit_updates.context_guard_loose(geo_bad, [s_geo_bad]), [])

        cookie_ok = "Header: session_id=abc123; path=/"
        s_cookie_ok = _span(cookie_ok, "session_id=abc123", "COOKIE", source="context")
        self.assertEqual(audit_updates.context_guard_loose(cookie_ok, [s_cookie_ok]), [s_cookie_ok])

        cookie_bad = "Header: session_id"
        s_cookie_bad = _span(cookie_bad, "session_id", "COOKIE", source="context")
        self.assertEqual(audit_updates.context_guard_loose(cookie_bad, [s_cookie_bad]), [])

        uuid_text = "req=550e8400-e29b-41d4-a716-446655440000"
        s_part = _span(uuid_text, "550e8400", "ТОКЕН", source="context")
        s_full = _span(uuid_text, "550e8400-e29b-41d4-a716-446655440000", "ТОКЕН", source="context")
        self.assertEqual(audit_updates.context_guard_loose(uuid_text, [s_part, s_full]), [s_full])

    def test_guard_vs_guard2_iban_and_mac(self):
        # Нестандартный IBAN без валидной контрольной суммы, но длиной >= 14 с 2 буквами в начале
        iban_text = "IBAN DE00 1234 5678 9012 34"
        s_iban = _span(iban_text, "DE00 1234 5678 9012 34", "IBAN", source="context")
        self.assertEqual(audit_updates.context_guard(iban_text, [s_iban]), [])
        self.assertEqual(audit_updates.context_guard_loose(iban_text, [s_iban]), [s_iban])

        iban_short = "Size KB"
        s_iban_short = _span(iban_short, "KB", "IBAN", source="context")
        self.assertEqual(audit_updates.context_guard_loose(iban_short, [s_iban_short]), [])

        # Нестандартный MAC (12 hex-символов с пробелами)
        mac_text = "MAC AA BB CC DD EE FF"
        s_mac = _span(mac_text, "AA BB CC DD EE FF", "MAC", source="context")
        self.assertEqual(audit_updates.context_guard(mac_text, [s_mac]), [])
        self.assertEqual(audit_updates.context_guard_loose(mac_text, [s_mac]), [s_mac])

        mac_bad = "Год 2026"
        s_mac_bad = _span(mac_bad, "2026", "MAC", source="context")
        self.assertEqual(audit_updates.context_guard_loose(mac_bad, [s_mac_bad]), [])

    def test_variants_order_and_apply(self):
        self.assertEqual(
            audit_updates.VARIANTS["pan_guard2"],
            (audit_updates.pan_context, audit_updates.context_guard_loose),
        )
        self.assertEqual(
            audit_updates.VARIANTS["guard2"],
            (audit_updates.context_guard_loose,),
        )
        text = "Полис ОМС 1234567890123456, ts 999999"
        spans = [
            _span(text, "1234567890123456", "КАРТА_PAN", source="rules"),
            _span(text, "999999", "ГЕОЛОКАЦИЯ", source="context"),
        ]
        self.assertEqual(audit_updates.apply(text, spans, "pan"), [spans[1]])
        self.assertEqual(audit_updates.apply(text, spans, "guard2"), [spans[0]])
        self.assertEqual(audit_updates.apply(text, spans, "pan_guard2"), [])


class DeliveryModeSwitchTests(unittest.TestCase):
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

    def test_default_without_env_matches_explicit_release(self):
        default_model = self._build_with_stubs({})
        explicit_model = self._build_with_stubs({"PII_PROFILE": "release"})
        for model in (default_model, explicit_model):
            self.assertEqual(model.steps, upgrade.CANDIDATE)
            self.assertEqual(model.team_variant, "combined")
            self.assertEqual(model.audit_variant, "pan_guard2")
        with patch.dict(os.environ, self._clean_env({}), clear=True):
            self.assertEqual(upgrade.current_profile(), "release")
            self.assertTrue(upgrade.is_delivery_profile())

    def test_disable_pan_switches_to_reserve_f30_guard2(self):
        for flag in ("1", "true", "TRUE"):
            with self.subTest(flag=flag):
                model = self._build_with_stubs({"PII_DISABLE_PAN": flag})
                self.assertEqual(model.steps, upgrade.CANDIDATE)
                self.assertEqual(model.team_variant, "combined")
                self.assertEqual(model.audit_variant, "guard2")
        model_on = self._build_with_stubs({"PII_PROFILE": "release", "PII_DISABLE_PAN": "0"})
        self.assertEqual(model_on.audit_variant, "pan_guard2")

    def test_invalid_flag_combinations_raise(self):
        bad_envs = [
            {"PII_DISABLE_PAN": "maybe"},
            {"PII_PROFILE": "candidate", "PII_DISABLE_PAN": "1"},
            {"PII_PROFILE": "main", "PII_DISABLE_PAN": "1"},
            {"PII_PROFILE": "release", "PII_TEAM_VARIANT": "combined"},
            {"PII_PROFILE": "release", "PII_AUDIT_VARIANT": "guard2"},
            {"PII_PROFILE": "main", "PII_AUDIT_VARIANT": "pan_guard2"},
            {"PII_PROFILE": "candidate", "PII_AUDIT_VARIANT": "unknown"},
        ]
        for env in bad_envs:
            with self.subTest(env=env), patch.dict(os.environ, self._clean_env(env), clear=True):
                with self.assertRaises(ValueError):
                    upgrade.build([], Path("."))

    def test_candidate_allows_explicit_audit_variant(self):
        model = self._build_with_stubs({
            "PII_PROFILE": "candidate",
            "PII_TEAM_VARIANT": "combined",
            "PII_AUDIT_VARIANT": "pan_guard2",
        })
        self.assertEqual(model.steps, upgrade.CANDIDATE)
        self.assertEqual(model.team_variant, "combined")
        self.assertEqual(model.audit_variant, "pan_guard2")

    def test_detect_many_applies_team_then_audit_and_toggle(self):
        text = "Код | Оклад, руб.\nА | 80000\nПолис ОМС 1234567890123456\nts 123456"
        base_spans = [
            _span(text, "1234567890123456", "КАРТА_PAN", source="rules"),
            _span(text, "123456", "ГЕОЛОКАЦИЯ", source="context"),
        ]
        base = Mock()
        base.detect_many.return_value = [base_spans]
        model = upgrade.Upgraded(base, ())
        model.team_variant = "combined"
        model.audit_variant = "pan_guard2"
        full_out, = model.detect_many([text])
        self.assertEqual([(text[s.start:s.end], s.type) for s in full_out], [("80000", "ЗАРПЛАТА")])

        model.audit_variant = "guard2"
        reserve_out, = model.detect_many([text])
        self.assertEqual(
            [(text[s.start:s.end], s.type) for s in reserve_out],
            [("80000", "ЗАРПЛАТА"), ("1234567890123456", "КАРТА_PAN")],
        )

    def test_detect_many_order_team_strictly_before_audit(self):
        """Проверяет порядок team_updates -> audit_updates (перестановка меняет результат и порядок вызовов)."""
        text = "Полис ОМС 1234567890123456"
        pan_span = _span(text, "1234567890123456", "КАРТА_PAN", source="rules")
        base = Mock()
        base.detect_many.return_value = [[]]
        model = upgrade.Upgraded(base, ())
        model.team_variant = "combined"
        model.audit_variant = "pan_guard2"

        calls = []

        def fake_team(t, found, variant):
            calls.append(("team", variant))
            # Имитируем добавление кандидата, который должен быть проверен на следующем шаге audit_updates.
            return list(found) + [pan_span]

        real_audit = audit_updates.apply

        def tracked_audit(t, found, variant):
            calls.append(("audit", variant))
            return real_audit(t, found, variant)

        with (
            patch("experiments.upgrade.team_updates.apply", side_effect=fake_team),
            patch("experiments.upgrade.audit_updates.apply", side_effect=tracked_audit),
        ):
            out, = model.detect_many([text])
        # Если бы audit шёл до team, pan_span остался бы в ответе; при team -> audit он снят pan_context.
        self.assertEqual(calls, [("team", "combined"), ("audit", "pan_guard2")])
        self.assertEqual(out, [])

    def test_missing_resource_raises_resource_load_error_with_name(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            with patch.dict(os.environ, self._clean_env({}), clear=True):
                with self.assertRaises(upgrade.ResourceLoadError) as ctx:
                    upgrade.build([], root)
                self.assertIn("nym-pii-multilingual", ctx.exception.public_message)

            (root / "nym-pii-multilingual").mkdir()
            with patch.dict(os.environ, self._clean_env({}), clear=True):
                with self.assertRaises(upgrade.ResourceLoadError) as ctx:
                    upgrade.build([], root)
                self.assertIn("context.npz", ctx.exception.public_message)

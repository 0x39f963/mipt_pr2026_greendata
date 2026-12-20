"""Проверки переключателя внешних файлов правил PII_TC_RULES (по умолчанию выключен)."""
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
from experiments import tc_rules, upgrade
from pii.contracts import ResourceLoadError, Span


class TCRulesTests(unittest.TestCase):
    def _clean_env(self, overrides=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith("PII_")}
        if overrides:
            env.update(overrides)
        return env

    def test_off_by_default(self):
        with patch.dict(os.environ, self._clean_env({}), clear=True):
            profile, _, _ = upgrade.resolve_config()
            self.assertEqual(upgrade.resolve_tc_specs(profile), ())

    def test_attr_style_and_tuple_style_rules_cpu_only(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            # Правило в стиле атрибутов (s.start/s.end/s.type), удаляет ответ
            r_attr = root / "drop_short.py"
            r_attr.write_text(
                "def apply(text, spans):\n"
                "    return [s for s in spans if not (s.type == 'ТОКЕН' and (s.end - s.start) <= 3)]\n",
                encoding="utf-8",
            )
            # Правило в стиле индексов (s[0]/s[1]/s[2]), добавляет 3-кортеж
            r_idx = root / "add_div.py"
            r_idx.write_text(
                "import re\n"
                "def rule_div(text, spans):\n"
                "    out = [list(s) for s in spans]\n"
                "    m = re.search(r'\\d{3}-\\d{3}', text)\n"
                "    if m and not any(m.start() < s[1] and s[0] < m.end() for s in out):\n"
                "        out.append([m.start(), m.end(), 'ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ'])\n"
                "    return out\n",
                encoding="utf-8",
            )

            env_val = f"{r_attr},{r_idx}:rule_div"
            with patch.dict(os.environ, self._clean_env({"PII_TC_RULES": env_val}), clear=True):
                profile, _, _ = upgrade.resolve_config()
                specs = upgrade.resolve_tc_specs(profile)
            loaded = tc_rules.load_rules(specs)

            text = "Код подразделения 770-001, токен abc, логин demo_user"
            sp_tok = Span(text.index("abc"), text.index("abc") + 3, "ТОКЕН", 0.8, "context")
            sp_log = Span(text.index("demo_user"), text.index("demo_user") + 9, "ЛОГИН", 0.92, "model:rubert")

            base = Mock()
            base.detect_many.return_value = [[sp_tok, sp_log]]
            up = upgrade.Upgraded(base, ())
            up.tc_rules = loaded

            out, = up.detect_many([text])
            self.assertEqual(
                [(text[s.start:s.end], s.type) for s in out],
                [("demo_user", "ЛОГИН"), ("770-001", "ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ")],
            )
            # Неизменённый спан сохранил точные confidence и source
            self.assertEqual(out[0], sp_log)
            self.assertTrue(out[1].source.startswith("tc:"))

    def test_fail_closed_invalid_specs_and_missing_func(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            no_fn = root / "empty_mod.py"
            no_fn.write_text("VALUE = 1\n", encoding="utf-8")

            for env in (
                {"PII_TC_RULES": str(root / "missing.py")},
                {"PII_TC_RULES": f"{no_fn},"},
                {"PII_TC_RULES": f"{no_fn}:123bad"},
                {"PII_PROFILE": "main", "PII_TC_RULES": str(no_fn)},
            ):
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
                    self.assertIn("PII_TC_RULES", buf.getvalue())

            # Файл существует, но функции apply нет -> ResourceLoadError при загрузке
            specs = tc_rules.parse_tc_specs(str(no_fn))
            with self.assertRaises(ResourceLoadError):
                tc_rules.load_rules(specs)

    def test_smoke_r3_and_r4_rules_if_present(self):
        # Два настоящих внешних файла правил (стиль атрибутов и стиль индексов). В репозиторий они не входят,
        # пути передаются через окружение.
        r3_env = os.environ.get("PII_TEST_R3_RULES")
        r4_env = os.environ.get("PII_TEST_R4_RULES")
        if not (r3_env and r4_env):
            self.skipTest("Не заданы PII_TEST_R3_RULES и PII_TEST_R4_RULES")
        r3 = Path(r3_env)
        r4 = Path(r4_env)
        if not (r3.is_file() and r4.is_file()):
            self.skipTest("Внешние файлы R3/R4 недоступны в этом окружении")
        specs = tc_rules.parse_tc_specs(f"{r3},{r4}:rule_division_code")
        loaded = tc_rules.load_rules(specs)
        text = "Пароль --- не секрет; код подразделения 500-123."
        s_bad = Span(text.index("---"), text.index("---") + 3, "ПАРОЛЬ", 0.8, "context")
        out = tc_rules.apply(text, [s_bad], loaded)
        self.assertEqual([(text[s.start:s.end], s.type) for s in out], [("500-123", "ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ")])

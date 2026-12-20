"""Проверка состава и публикации контекста без Docker и рабочих ресурсов."""
import hashlib
import json
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tools import stage_upgrade as build


class StageUpgradeTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.private = self.root / "private"
        self.private.mkdir(mode=0o700)

    def stub(self, name):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
        return path

    def test_profile_files(self):
        # Проверяется план. Размеры и содержимое весов здесь не требуются.
        for model in json.loads((build.CODE / "tools/models-base.json").read_text()):
            for item in model["files"]:
                self.stub(Path("models", Path(model["repo"]).name, item["path"]))
        lines = []
        for digest, name in build.EXTRA.items():
            path = self.stub(Path("extras", name))
            for sidecar in build.SIDECARS.get(path.parent.name, {}):
                self.stub(path.parent / sidecar)
            lines.append(f"{digest}  {path}\n")
        manifest = self.root / "manifest"
        manifest.write_text("".join(lines))
        wheels = self.stub("packages/wheels/SHA256SUMS")
        with wheels.open("w") as out:
            for pin in (build.CODE / "requirements.txt").read_text().splitlines():
                package, digest = pin.split(" --hash=sha256:")
                name, version = package.split("==")
                wheel = self.stub(wheels.parent / f"{name.replace('-', '_')}-{version}-py3-none-any.whl")
                out.write(f"{digest}  {wheel.name}\n")

        # Имитируем две версии дерева исходников, до добавления фильтра и после.
        tree = self.root / "src"
        for name in ("tools/models-base.json", "requirements.txt"):
            self.stub(tree / name).write_bytes((build.CODE / name).read_bytes())
        self.stub(tree / "predict.py")
        for folder, names in build.MODULES.items():
            for name in names.split():
                self.stub(tree / folder / f"{name}.py")
        self.stub(tree / "experiments/accepted_rules/b34/model.npz")
        for name in ("expiry_runtime", "features_card", "oeg_fields"):
            self.stub(tree / "experiments" / f"{name}.py")
        with patch.object(build, "CODE", tree):
            with self.assertRaisesRegex(FileNotFoundError, "industry.py"):
                build.plan("candidate", self.root, manifest)
            self.stub(tree / "experiments/industry.py")
            plans = {p: set(build.plan(p, self.root, manifest)) for p in build.PROFILES}

        self.assertEqual(plans["candidate"], plans["balanced"] | {"experiments/industry.py", "models/industry.npz"})
        self.assertEqual(plans["release"], plans["candidate"])
        self.assertIn("experiments/audit_updates.py", plans["release"])
        self.assertIn("experiments/audit_r18.py", plans["release"])
        self.assertIn("experiments/salary_rule_k.py", plans["release"])
        self.assertIn("experiments/geo_bounds.py", plans["release"])
        self.assertIn("experiments/m1_runtime.py", plans["release"])
        self.assertIn("experiments/tc_rules.py", plans["release"])
        self.assertIn("experiments/accepted_chain.py", plans["release"])
        self.assertIn("experiments/accepted_rules/g5/r_password_fp.py", plans["release"])
        self.assertIn("experiments/accepted_rules/g6/r_cookie_fn.py", plans["release"])
        self.assertIn("experiments/accepted_rules/g6/r_vu_fn.py", plans["release"])
        self.assertIn("experiments/accepted_rules/g6/r_index_fn.py", plans["release"])
        self.assertIn("experiments/accepted_rules/b34/r_clean_cookie.py", plans["release"])
        self.assertIn("experiments/accepted_rules/b34/r_clean_salary.py", plans["release"])
        self.assertIn("experiments/accepted_rules/b34/r_v1_industry.py", plans["release"])
        self.assertIn("experiments/accepted_rules/b34/model.npz", plans["release"])
        self.assertIn("experiments/candidate.py", plans["balanced"])
        self.assertEqual(plans["balanced"], plans["fastino"])
        self.assertIn("models/expiry.json", plans["candidate"])
        self.assertNotIn("models/expiry.json", plans["upgrade"])
        self.assertEqual(plans["full"], plans["focused"])
        self.assertIn("models/oeg-pii-ru-lite/model.safetensors", plans["full"])
        self.assertNotIn("models/oeg-pii-ru-lite/model.safetensors", plans["candidate"])

    def test_publication_and_hashes(self):
        src = self.stub("payload")
        digest = hashlib.sha256(b"").hexdigest()
        files = {name: (src, digest, self.root)
                 for name in ("experiments/candidate.py", "wheels/test.whl")}
        target = self.private / "docker-candidate"
        src.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            build.stage("candidate", files, self.private)
        self.assertEqual(list(self.private.iterdir()), [])

        src.write_bytes(b"")
        with redirect_stdout(StringIO()):
            build.stage("candidate", files, self.private)
        self.assertIn("PII_PROFILE=candidate ", (target / "Dockerfile").read_text())
        rules = (target / ".dockerignore").read_text().splitlines()
        self.assertEqual([r for r in rules if not r.startswith("#")],
                         ["**", "!SHA256SUMS", "!experiments/candidate.py", "!wheels/test.whl"])
        self.assertEqual((target / "SHA256SUMS").read_text(), f"{digest}  experiments/candidate.py\n")
        with self.assertRaises(FileExistsError):
            build.stage("candidate", files, self.private)

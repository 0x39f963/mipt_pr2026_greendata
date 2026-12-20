"""Скачивает и проверяет публичные веса моделей при сборке образа по SHA-256."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import tempfile
import time
import urllib.request
from http.client import HTTPException
from pathlib import Path

BASE = os.environ.get("MODELS_URL", "https://huggingface.co").rstrip("/")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as src:
        while block := src.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def fetch(url: str, dst: Path, sha256: str) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.is_file() and sha256_file(dst) == sha256:
        return
    # Пишем во временный файл рядом с целью и атомарно заменяем только после проверки SHA-256.
    for attempt in range(5):
        partial = None
        try:
            digest = hashlib.sha256()
            req = urllib.request.Request(url, headers={"User-Agent": "greendata-pii-fetcher/1.0"})
            with urllib.request.urlopen(req, timeout=120) as src, tempfile.NamedTemporaryFile(
                dir=dst.parent, delete=False
            ) as out:
                partial = Path(out.name)
                while block := src.read(1 << 20):
                    digest.update(block)
                    out.write(block)
            if digest.hexdigest() == sha256:
                partial.replace(dst)
                return
            error = "контрольная сумма не совпала"
        except (OSError, HTTPException) as exc:
            error = f"{type(exc).__name__}: {exc}"
        finally:
            if partial is not None:
                partial.unlink(missing_ok=True)
        if attempt < 4:
            time.sleep(3 * (attempt + 1))
    raise SystemExit(f"не удалось скачать {dst.name} из {url}: {error}")


def verify_dir(root: Path, manifest_path: Path) -> None:
    root_resolved = root.resolve()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for model in manifest:
        target = model.get("target") or model["repo"].split("/")[1]
        for spec in model["files"]:
            dst = root / target / spec["path"]
            if not dst.resolve().is_relative_to(root_resolved):
                raise ValueError(f"путь в манифесте выходит за пределы каталога моделей: {dst}")
            if not dst.is_file():
                raise SystemExit(f"отсутствует файл модели: {dst}")
            actual = sha256_file(dst)
            if actual != spec["sha256"]:
                raise SystemExit(f"SHA-256 не совпал для {dst}: {actual} != {spec['sha256']}")
        print(f"{target}: SHA-256 OK ({len(model['files'])} files)", flush=True)


def main(root: Path, manifest_path: Path, verify_only: bool) -> None:
    if verify_only:
        verify_dir(root, manifest_path)
        return
    root.mkdir(parents=True, exist_ok=True)
    root_resolved = root.resolve()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for model in manifest:
        target = model.get("target") or model["repo"].split("/")[1]
        for spec in model["files"]:
            dst = root / target / spec["path"]
            if not dst.resolve().is_relative_to(root_resolved):
                raise ValueError(f"путь в манифесте выходит за пределы каталога моделей: {dst}")
            url = f"{BASE}/{model['repo']}/resolve/{model['revision']}/{spec['path']}"
            fetch(url, dst, spec["sha256"])
        print(f"{target}: готова ({len(model['files'])} files)", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="каталог для проверенных файлов моделей")
    parser.add_argument(
        "--manifest",
        type=Path,
        default=Path(__file__).parent / "models.json",
        help="путь к models.json",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="только проверить уже существующие файлы по SHA-256 без скачивания",
    )
    args = parser.parse_args()
    main(args.root, args.manifest, args.verify_only)

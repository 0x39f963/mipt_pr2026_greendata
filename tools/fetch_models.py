"""Скачивает веса при сборке образа и сверяет контрольные суммы."""

import argparse
import hashlib
from http.client import HTTPException
import json
import os
import tempfile
import time
import urllib.request
from pathlib import Path

BASE = os.environ.get("MODELS_URL", "https://huggingface.co")


def fetch(url: str, dst: Path, sha256: str) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    # Пишем рядом с целью, чтобы заменить ее одним действием только после проверки SHA-256.
    for attempt in range(5):
        partial = None
        try:
            digest = hashlib.sha256()
            with urllib.request.urlopen(url, timeout=60) as src, tempfile.NamedTemporaryFile(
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
        except (OSError, HTTPException) as e:
            error = type(e).__name__
        finally:
            if partial is not None:
                partial.unlink(missing_ok=True)
        if attempt < 4:
            time.sleep(3 * (attempt + 1))
    raise SystemExit(f"не удалось скачать {dst.name}: {error}")


def main(root: Path) -> None:
    for model in json.loads((Path(__file__).parent / "models.json").read_text(encoding="utf-8")):
        name = model["repo"].split("/")[1]
        for f in model["files"]:
            dst = root / name / f["path"]
            if not dst.resolve().is_relative_to(root.resolve()):
                raise ValueError("путь в манифесте выходит за пределы папки моделей")
            url = f"{BASE}/{model['repo']}/resolve/{model['revision']}/{f['path']}"
            fetch(url, dst, f["sha256"])
        print(name, "готова", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="каталог для проверенных файлов моделей")
    main(parser.parse_args().root)

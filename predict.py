"""Точка входа: python predict.py --input /data/input --output /data/output"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from pii import pipeline, predict_text  # noqa: F401 (функция того же имени, что в примере заказчика)
from pii.labels import CLASS_TO_CATEGORY

IMAGE_SUFFIXES = {".pdf", ".png", ".jpg", ".jpeg"}


MODELS = Path(os.environ.get("PII_MODELS", Path(__file__).parent / "models"))
BATCH = 64  # текстов за один проход, чтобы память не зависела от размера теста
# Модель дает по этим типам слишком много лишнего, включать после независимой проверки.
SKIP_FROM_GLINER = {"ОТРАСЛЬ", "МЕСТО_РОЖДЕНИЯ"}


class Without:
    """Убирает из ответа детектора отключенные типы."""

    def __init__(self, detector, types):
        self.detector, self.types = detector, types

    def detect_many(self, texts):
        return [[s for s in spans if s.type not in self.types] for spans in self.detector.detect_many(texts)]

    def detect(self, text):
        return self.detect_many([text])[0]


def use_gpu() -> bool:
    import torch

    return torch.cuda.is_available()


def build_detectors() -> list:
    from pii.ner import GlinerDetector, RubertDetector
    from pii.rules import RuleDetector

    device = "cuda" if use_gpu() else "cpu"
    return [
        RuleDetector(),
        RubertDetector(str(MODELS / "rubert-base-pii-ner"), device=device),
        Without(GlinerDetector(str(MODELS / "gliner-guard-omni"), device=device), SKIP_FROM_GLINER),
    ]


def build_reader():
    from pii.pages import PageReader

    return PageReader(str(MODELS), size=os.environ.get("PII_OCR", "small"), use_gpu=use_gpu())


def batched(items, size):
    chunk = []
    for x in items:
        chunk.append(x)
        if len(chunk) == size:
            yield chunk
            chunk = []
    if chunk:
        yield chunk


def image_files(root: Path) -> list[Path]:
    """Каталог по регламенту images, в открытом примере он назван imgs."""
    found: dict[str, Path] = {}
    # images задан в спецификации. Синоним imgs нужен только для старого примера.
    folder = root / "images"
    if not folder.is_dir():
        folder = root / "imgs"
    for path in sorted(folder.glob("*")):
        if not path.is_file() or path.suffix.lower() not in IMAGE_SUFFIXES:
            continue
        if path.stem in found:
            raise ValueError("два файла с одинаковым именем без расширения")
        found[path.stem] = path
    return [found[k] for k in sorted(found)]


def entity(kind: str, confidence: float) -> dict:
    return {"type": kind, "category": CLASS_TO_CATEGORY[kind], "confidence": round(confidence, 4)}


def box_coordinates(box):
    """Сохраняем исходную точность, если округление схлопнуло бы узкую рамку."""
    rounded = [round(value, 3) for value in box.bbox]
    if rounded[0] >= rounded[2] or rounded[1] >= rounded[3]:
        return [float(value) for value in box.bbox]
    return rounded


def run(src: Path, dst: Path) -> None:
    dst.mkdir(parents=True, exist_ok=True)
    detectors = build_detectors()
    texts = src / "text_input.jsonl"
    with open(dst / "text_pred.jsonl", "w", encoding="utf-8", newline="\n") as out:
        if texts.exists():
            from pii.text_pipeline import TextPipeline
            search = TextPipeline(detectors)
            with open(texts, encoding="utf-8", newline="\n") as lines:
                # После чтения JSON не меняем текст: пробелы и переводы строк входят в смещения.
                docs = (json.loads(line) for line in lines if line.strip())
                for chunk in batched(docs, BATCH):
                    results = search.detect_many([d["text"] for d in chunk])
                    for doc, found in zip(chunk, results, strict=True):
                        ents = [{"start": s.start, "end": s.end, **entity(s.type, s.confidence)} for s in found]
                        out.write(json.dumps({"id": doc["id"], "entities": ents}, ensure_ascii=False) + "\n")
    files = image_files(src)
    # Для текстового входа не загружаем библиотеки PDF и OCR. Оба выходных файла все равно обязательны.
    reader = build_reader() if files else None
    lost = 0
    with open(dst / "img_pred.jsonl", "w", encoding="utf-8", newline="\n") as out:
        for path in files:
            for page in reader.read_pages(str(path)):
                found = pipeline.detect_page(page, detectors)
                placed = [pipeline.project(s, page) for s in found]
                lost += sum(not b for b in placed)
                boxes = [b for group in placed for b in group]
                ents = [{"bbox": box_coordinates(b), **entity(b.type, b.confidence)} for b in boxes]
                out.write(json.dumps({"id": path.stem, "page": page.page, "entities": ents}, ensure_ascii=False) + "\n")
    if lost:  # только количество: сами значения в журнал не попадают
        print(f"находок без места на странице: {lost}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args(argv)
    run(args.input, args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())

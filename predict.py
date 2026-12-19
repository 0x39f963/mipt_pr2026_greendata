"""Точка входа: python predict.py --input /data/input --output /data/output"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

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
    from experiments.upgrade import ResourceLoadError
    from pii.ner import GlinerDetector, RubertDetector
    from pii.rules import RuleDetector

    device = "cuda" if use_gpu() else "cpu"
    if os.getenv("PII_GUARD_PROFILE") not in (None, "", "standard"):
        raise ValueError("Для рабочего конвейера нужен стандартный набор меток Guard")
    try:
        rubert = RubertDetector(str(MODELS / "rubert-base-pii-ner"), device=device)
    except Exception as exc:
        raise ResourceLoadError("rubert-base-pii-ner", exc) from exc
    try:
        guard = GlinerDetector(str(MODELS / "gliner-guard-omni"), device=device)
    except Exception as exc:
        raise ResourceLoadError("gliner-guard-omni", exc) from exc
    return [
        RuleDetector(),
        rubert,
        Without(guard, SKIP_FROM_GLINER),
    ]


def build_reader():
    from experiments.upgrade import ResourceLoadError
    from pii.pages import PageReader

    size = os.environ.get("PII_OCR", "small")
    try:
        return PageReader(str(MODELS), size=size, use_gpu=use_gpu())
    except Exception as exc:
        raise ResourceLoadError(f"OCR ({size})", exc) from exc


class _DeliveryLoadStop(RuntimeError):
    """Остановка программы при сбое загрузки обязательной модели или ресурса в режиме поставки."""


def _report_load_error(stage: str, exc: Exception) -> None:
    from experiments.upgrade import ResourceLoadError

    if isinstance(exc, ResourceLoadError):
        detail = exc.public_message
    elif isinstance(exc, ValueError) and any(
        marker in str(exc)
        for marker in ("PII_", "режиме поставки", "профиль", "метк", "ресурс", "ступень")
    ):
        detail = str(exc)
    else:
        detail = type(exc).__name__
    print(
        f"Остановка: ошибка загрузки ({stage}): {detail}. "
        "Переход на резервный поиск отключён.",
        file=sys.stderr,
    )


def batched(items, size):
    chunk = []
    for x in items:
        chunk.append(x)
        if len(chunk) == size:
            yield chunk
            chunk = []
    if chunk:
        yield chunk


def image_files(root: Path, failures: Counter) -> list[Path]:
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
            failures["повтор имени изображения"] += 1
            continue
        found[path.stem] = path
    return [found[k] for k in sorted(found)]


def entity(kind: str, confidence: float) -> dict:
    return {"type": kind, "category": CLASS_TO_CATEGORY[kind], "confidence": round(confidence, 4)}


def box_coordinates(box):
    """Сохраняем исходную точность, если округление схлопнуло бы узкую рамку."""
    rounded = [round(float(value), 3) for value in box.bbox]
    if rounded[0] >= rounded[2] or rounded[1] >= rounded[3]:
        return [float(value) for value in box.bbox]
    return rounded


def _line(record):
    # Ошибка сериализации должна обнаружиться до записи любой части строки.
    line = json.dumps(record, ensure_ascii=False, allow_nan=False) + "\n"
    return line.encode("utf-8")


def _text_rows(search, docs):
    if not all(isinstance(doc.get("text"), str) for doc in docs):
        raise ValueError("Нет текста")
    results = search.detect_many([doc["text"] for doc in docs])
    rows = []
    for doc, found in zip(docs, results, strict=True):
        ents = [{"start": s.start, "end": s.end, **entity(s.type, s.confidence)} for s in found]
        rows.append(_line({"id": doc["id"], "entities": ents}))
    return rows


class _CoreSearch:
    """Резервом служат уже загруженные детекторы, без каскада добавок."""

    def __init__(self, detectors):
        self.detectors = detectors

    def detect_many(self, texts):
        return pipeline.detect_many(texts, self.detectors)


def _texts(src, detectors, failures):
    path = src / "text_input.jsonl"
    if not path.exists():
        return
    from experiments.upgrade import build, is_delivery_profile
    strict = is_delivery_profile()
    reserve = _CoreSearch(detectors)
    try:
        search = build(detectors, MODELS)
    except Exception as exc:
        if strict:
            _report_load_error("ресурсы поставки", exc)
            failures["загрузка ресурсов поставки"] += 1
            raise _DeliveryLoadStop() from exc
        if not detectors:
            raise
        failures["загрузка добавок"] += 1
        search = reserve
    seen_ids = set()
    # Декодируем по строке, иначе один неверный байт губит и соседние записи.
    with path.open("rb") as lines:
        for chunk in batched((line for line in lines if line.strip()), BATCH):
            docs = []
            for raw in chunk:
                try:
                    doc = json.loads(raw.decode("utf-8"))
                    if type(doc["id"]) not in (str, int):
                        raise ValueError("Неверный идентификатор")
                    str(doc["id"]).encode("utf-8")
                except (ValueError, TypeError, KeyError, RecursionError):
                    failures["нечитаемые строки"] += 1
                    continue
                if doc["id"] in seen_ids:
                    failures["повтор идентификатора текста"] += 1
                seen_ids.add(doc["id"])
                docs.append(doc)
            if not docs:
                continue
            try:
                with pipeline.count_detector_failures(failures):
                    rows = _text_rows(search, docs)
            except Exception:
                # Пакет еще не записан. Повтор не оставит дубликатов при неверном числе ответов.
                print("Повтор пакета по одному тексту", file=sys.stderr)
                rows = []
                for doc in docs:
                    try:
                        with pipeline.count_detector_failures(failures):
                            rows.extend(_text_rows(search, [doc]))
                    except Exception:
                        failures["тексты"] += 1
                        # При отказе добавки не теряем исправные ответы базовых детекторов.
                        if search is not reserve and detectors and isinstance(doc.get("text"), str):
                            try:
                                with pipeline.count_detector_failures(failures):
                                    rows.extend(_text_rows(reserve, [doc]))
                                continue
                            except Exception:
                                failures["резервный поиск"] += 1
                        rows.append(_line({"id": doc["id"], "entities": []}))
            yield from rows


def _pages(reader, path, failures):
    seen = False
    try:
        for page in reader.read_pages(str(path)):
            seen = True
            yield page
    except Exception:
        failures["чтение страниц"] += 1
        return
    if not seen:
        failures["файлы без страниц"] += 1


def _images(src, detectors, failures):
    files = image_files(src, failures)
    if not files:
        return
    from experiments.upgrade import is_delivery_profile
    try:
        reader = build_reader()
    except Exception as exc:
        if is_delivery_profile():
            _report_load_error("модели OCR", exc)
            failures["загрузка моделей OCR"] += 1
            raise _DeliveryLoadStop() from exc
        raise
    lost = 0
    for path in files:
        for page in _pages(reader, path, failures):
            if type(getattr(page, "page", None)) is not int or page.page < 0:
                failures["страницы без номера"] += 1
                continue
            record = {"id": path.stem, "page": page.page, "entities": []}
            try:
                # PageReader обозначает сбой чтения страницей нулевого размера.
                if page.width <= 0 or page.height <= 0:
                    raise ValueError("Страница не прочитана")
                with pipeline.count_detector_failures(failures):
                    placed = [pipeline.project(s, page) for s in pipeline.detect_page(page, detectors)]
                lost += sum(not group for group in placed)
                ents = [{"bbox": box_coordinates(b), **entity(b.type, b.confidence)}
                        for group in placed for b in group]
                row = _line({**record, "entities": ents})
            except Exception:
                failures["страницы"] += 1
                row = _line(record)
            else:
                # Сохранили текстовый слой. Полный отказ страницы уже учтён выше.
                if getattr(reader, "partial_ocr_page", None) == page.page:
                    failures["неполный OCR"] += 1
            yield row
    if lost:
        failures["находок без места на странице"] += lost


def _records(process, src, detectors, failures, stage):
    # Ошибки записи остаются снаружи, чтобы не опубликовать оборванную строку.
    try:
        yield from process(src, detectors, failures)
    except _DeliveryLoadStop:
        raise
    except Exception:
        failures[stage] += 1


def run(src: Path, dst: Path) -> int:
    # Если выходной путь вложен во входной, mkdir создаст оба каталога.
    from experiments.upgrade import is_delivery_profile
    strict = is_delivery_profile()
    input_ok = src.is_dir()
    dst.mkdir(parents=True, exist_ok=True)
    outputs = ((dst / "text_pred.jsonl", _texts, "обработка текстов"),
               (dst / "img_pred.jsonl", _images, "обработка изображений"))
    failures = Counter()
    available = []
    for path, process, stage in outputs:
        try:
            path.touch()
            available.append((path, process, stage))
        except OSError:
            failures["создание результата"] += 1
    detectors = None
    if not input_ok:
        failures["нет входного каталога"] += 1
    else:
        try:
            detectors = build_detectors()
        except Exception as exc:
            if strict:
                _report_load_error("основные детекторы", exc)
            failures["загрузка детекторов"] += 1

    # После сбоя обработки публикуем только полные строки. Временные файлы на том же диске.
    with TemporaryDirectory(dir=dst) as temp:
        for path, process, stage in available:
            partial = Path(temp) / path.name
            try:
                with partial.open("wb") as out:
                    if detectors is not None:
                        out.writelines(_records(process, src, detectors, failures, stage))
                os.replace(partial, path)
            except _DeliveryLoadStop:
                break
            except OSError:
                failures["запись результата"] += 1
    if failures:
        for stage, count in failures.items():
            print(f"{stage}: {count}", file=sys.stderr)
        print(f"Всего ошибок: {sum(failures.values())}", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args(argv)
    try:
        return run(args.input, args.output)
    except OSError:
        print("Ошибка файловой системы при записи результатов. Всего ошибок: 1", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

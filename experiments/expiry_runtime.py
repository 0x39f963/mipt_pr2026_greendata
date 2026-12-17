"""Добавление свободных сроков действия карт к готовому ответу TextPipeline."""

import argparse
import hashlib
import json
import math
import os
from itertools import batched
from pathlib import Path
from tempfile import NamedTemporaryFile

from experiments import features_card
from experiments.foreign_pass import detect, take
from pii.contracts import Span
from pii.labels import CLASS_TO_CATEGORY

KIND = "КАРТА_СРОК"


def _unique(items):
    fields = dict(items)
    if len(fields) != len(items):
        raise ValueError("Повтор поля JSON")
    return fields


def _number(value):
    return type(value) in (int, float) and math.isfinite(value)


def load_filter(path, profile="conservative"):
    """Воспроизводим стандартизацию и логистическую регрессию без sklearn и pickle."""
    params = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique)
    names = features_card.FEATURE_NAMES
    source = hashlib.sha256(Path(features_card.__file__).read_bytes()).hexdigest()
    if (type(params["schema"]) is not int or params["schema"] != 1 or params["kind"] != KIND
            or params["source"] != source or params["names"] != ["confidence", *names]):
        raise ValueError("Версия признаков отличается от версии при обучении")
    if profile not in ("conservative", "original"):
        raise ValueError("Неизвестный режим фильтра")
    threshold = params["thresholds"][profile]
    if not _number(threshold) or threshold != {"conservative": .90, "original": .30}[profile]:
        raise ValueError("Неизвестный порог")
    bias = params["bias"]
    columns = [params[k] for k in ("mean", "scale", "coef")]
    if (not _number(bias) or any(not isinstance(col, list) or len(col) != len(names) + 1
                                 or not all(map(_number, col)) for col in columns)
            or min(params["scale"]) <= 0):
        raise ValueError("Некорректные коэффициенты")
    terms = list(zip(*columns, strict=True))

    def accept(text, span):
        raw = features_card.features(text, span.start, span.end, KIND)
        vector = [span.confidence, *(raw[k] for k in names)]
        z = bias + math.fsum((x - mean) / scale * coef
                             for x, (mean, scale, coef) in zip(vector, terms, strict=True))
        if not math.isfinite(z):
            raise ValueError("Некорректный результат модели")
        # Показатель экспоненты неположителен даже при редких сочетаниях признаков.
        e = math.exp(-abs(z))
        return (1 / (1 + e) if z >= 0 else e / (1 + e)) >= threshold

    return accept


def supplement(text, base, candidates, accept):
    """При конфликте новых интервалов важна исходная уверенность Fastino."""
    selected = []
    for span in candidates:
        if span.type != KIND or span.confidence < .50:
            continue
        if span.end > len(text):
            raise ValueError("Неверная граница кандидата")
        if any(span.start < old.end and old.start < span.end for old in base):
            continue
        if accept(text, span):
            selected.append(span)
    return take(selected, base)


def documents(inputs, predictions):
    seen = set()
    for line, result in zip(inputs, predictions, strict=True):
        doc = json.loads(line, object_pairs_hook=_unique)
        row = json.loads(result, object_pairs_hook=_unique)
        uid, text = doc["id"], doc["text"]
        if (type(uid) not in (int, str) or type(uid) is not type(row["id"]) or uid != row["id"]
                or uid in seen or not isinstance(text, str) or not isinstance(row["entities"], list)):
            raise ValueError("Несогласованные строки входа и ответа")
        seen.add(uid)
        base = []
        for entity in row["entities"]:
            if set(entity) != {"start", "end", "type", "confidence", "category"}:
                raise ValueError("Неизвестный формат сущности")
            if not _number(entity["confidence"]):
                raise ValueError("Некорректная уверенность")
            span = Span(entity["start"], entity["end"], entity["type"], entity["confidence"])
            if (span.end > len(text) or entity["category"] != CLASS_TO_CATEGORY[span.type]
                    or base and span.start < base[-1].end):
                raise ValueError("Некорректная категория, порядок или границы")
            base.append(span)
        yield uid, text, base


def run(inputs, predictions, output, model, accept):
    # Ссылка публикует целый файл и не заменяет существующую запись даже при гонке.
    if os.path.lexists(output):
        raise FileExistsError("Ответ уже существует")
    with inputs.open(encoding="utf-8") as src, predictions.open(encoding="utf-8") as prev, \
            NamedTemporaryFile(mode="w", encoding="utf-8", dir=output.parent) as dst:
        for batch in batched(documents(src, prev), 64):
            answers, _ = detect(model, [item[1] for item in batch], mode="full", batch_size=8)
            for (uid, text, base), spans in zip(batch, answers, strict=True):
                merged = supplement(text, base, spans, accept)
                entities = [dict(start=s.start, end=s.end, type=s.type,
                                 category=CLASS_TO_CATEGORY[s.type],
                                 confidence=round(s.confidence, 4) if s.source else s.confidence)
                            for s in merged]
                dst.write(json.dumps(dict(id=uid, entities=entities), ensure_ascii=False,
                                     allow_nan=False) + "\n")
        dst.flush()
        os.link(dst.name, output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("input", "base", "output", "model", "weights"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--profile", choices=("original", "conservative"), default="conservative")
    args = parser.parse_args()
    if not args.model.is_dir() or not (args.model / "model.safetensors").is_file():
        raise ValueError("Нужен локальный каталог Fastino")
    accept = load_filter(args.weights, args.profile)
    os.environ.update(HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1",
                      HF_HUB_DISABLE_TELEMETRY="1", CUDA_VISIBLE_DEVICES="")
    import torch
    from gliner2 import GLiNER2

    model = GLiNER2.from_pretrained(str(args.model.resolve()), local_files_only=True).to("cpu").eval()
    with torch.inference_mode():
        run(args.input, args.base, args.output, model, accept)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Сообщения сторонних библиотек могут содержать исходный текст.
        raise SystemExit(f"Ошибка обработки ({type(error).__name__})") from None

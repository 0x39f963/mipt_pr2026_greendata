"""Обучить контекстный детектор на отдельной обучающей части, без доступа к проверочным меткам."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from experiments import r18_context as context
from pii.labels import CLASSES


def examples(path):
    seen = set()
    with path.open(encoding="utf-8") as f:
        for number, line in enumerate(f, 1):
            row = json.loads(line)
            if row["id"] in seen or not isinstance(row["text"], str):
                raise ValueError(f"Строка {number}: повтор id или некорректный текст")
            seen.add(row["id"])
            spans = sorted((e["start"], e["end"], e["type"]) for e in row["entities"])
            end = 0
            for a, b, kind in spans:
                if (type(a) is not int or type(b) is not int or kind not in CLASSES
                        or not end <= a < b <= len(row["text"])):
                    raise ValueError(f"Строка {number}: неверные границы, пересечение или тип")
                end = b
            yield row["text"], spans


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", type=Path, required=True, help="JSONL с id, text и entities")
    parser.add_argument("--out", type=Path, required=True, help="Новый файл context.npz вне Git")
    args = parser.parse_args()
    model = context.fit(examples(args.train))
    context.save_weights(model, args.out)


if __name__ == "__main__":
    main()

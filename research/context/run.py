"""Повтор опыта с окладами. Python 3.12, стандартная библиотека и локальный модуль pii."""

import argparse
import csv
import hashlib
import subprocess
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA_SHA256 = "3cfc3ccf5b9a1b3b143c37f343a47334b5098948eaafa0ba3b2d6411aaec6e13"
RULES_REV = "d0e22bb"


def dataset(path):
    if not path.is_file():
        raise SystemExit("В папке --data нужен contexts.csv. Для демонстрации есть --examples.")
    if hashlib.sha256(path.read_bytes()).hexdigest() != DATA_SHA256:
        print("Внимание. Файл отличается от исходной выборки. Проверьте версию и разбиение.")
    parts = {"work": [], "check": [], "discuss": []}
    ids = set()
    with path.open(encoding="utf-8-sig", newline="") as stream:
        for i, row in enumerate(csv.DictReader(stream, delimiter=";"), 2):
            for field in ("id", "part", "source", "family", "fragment"):
                if not (row.get(field) or "").strip():
                    raise ValueError(f"Строка {i}. Не заполнено поле {field}.")
            if row["part"] not in parts or row["id"] in ids:
                raise ValueError(f"Строка {i}. Проверьте part и уникальность id.")
            ids.add(row["id"])
            parts[row["part"]].append(row)
    for field in ("source", "family"):
        work = {r[field].strip() for r in parts["work"]}
        check = {r[field].strip() for r in parts["check"]}
        if work & check:
            raise ValueError(f"Между work и check есть пересечение по {field}.")
    print("Спорных примеров вне подсчёта", len(parts["discuss"]))
    return parts


def predict(ctx, text):
    base = {(s.start, s.end) for s in ctx.RULES.detect(text) if s.type == "ЗАРПЛАТА"}
    return {
        "rules": base,
        **{f"left{k}": ctx.nearest(text, k, False) for k in (3, 10, 20)},
        "stop10": ctx.nearest(text, 10, True),
        "columns": ctx.columns(text),
        "salary_cell": ctx.salary_cell(text, base),
    }


def demo(ctx):
    """Три контрольные строки отдельно от рабочих и отложенных примеров."""
    with (HERE / "examples.csv").open(encoding="utf-8-sig", newline="") as stream:
        examples = list(csv.DictReader(stream, delimiter=";"))
    for row in examples:
        text, gold = ctx.parse(row["fragment"])
        answers = predict(ctx, text)
        print("\n" + row["id"], "·", row["reason"])
        print(text)
        for label, spans in (("Эталон", gold), ("rules", answers["rules"]),
                             ("salary_cell", answers["salary_cell"])):
            result = ", ".join(text[a:b] for a, b in sorted(spans)) or "—"
            print(f"  {label:<12} {result}")


def evaluate(ctx, part, rows):
    if not rows:
        raise ValueError(f"Пустая часть {part}.")
    totals, changes, groups = {}, Counter(), {}
    improved = set()
    for row in rows:
        text, gold = ctx.parse(row["fragment"])
        got = predict(ctx, text)
        for name, spans in got.items():
            totals.setdefault(name, Counter()).update(
                tp=len(gold & spans), fn=len(gold - spans), fp=len(spans - gold)
            )
        # Разности считаются внутри каждого фрагмента по обеим границам.
        base, new = got["rules"], got["salary_cell"]
        returned = (new - base) & gold
        changes.update(added=len(returned), lost=len((base - new) & gold),
                       extra=len(new - base - gold), fields=len(gold))
        if returned:
            improved.add(row["family"])
        group = "Без оклада" if not gold else ("Таблицы" if "|" in text else "Тексты")
        groups.setdefault(group, Counter()).update(
            n=1, fields=len(gold), base=len(base & gold), new=len(new & gold)
        )

    print(f"\n{part} · фрагментов {len(rows)} · источников {len({r['source'] for r in rows})}"
          f" · семейств {len({r['family'] for r in rows})} · полей {changes['fields']}")
    print(f"{'Способ':<14}{'Найдено':>10}{'Пропуски':>12}{'Лишние':>10}")
    for method, counts in totals.items():
        found = f"{counts['tp']}/{changes['fields']}"
        print(f"{method:<14}{found:>10}{counts['fn']:>12}{counts['fp']:>10}")
    print(f"\n{'Группа':<14}{'Фрагменты':>10}{'Поля':>8}{'rules':>8}{'salary_cell':>14}")
    for name, g in groups.items():
        print(f"{name:<14}{g['n']:>10}{g['fields']:>8}{g['base']:>8}{g['new']:>14}")
    print(f"\nsalary_cell относительно rules · возвращено {changes['added']}"
          f" · потеряно {changes['lost']} · новых лишних {changes['extra']}")
    print("Семейств с дополнительными находками", len(improved))
    passed = changes["added"] > 0 and changes["lost"] == changes["extra"] == 0
    print("Критерий выполнен" if passed else "Критерий не выполнен")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd(), help="Корень GreenData с pii/")
    parser.add_argument("--data", type=Path, default=HERE, help="Папка с contexts.csv")
    parser.add_argument("--part", choices=("work", "check", "all"), default="work")
    parser.add_argument("--examples", action="store_true", help="Три вымышленных примера из examples.csv")
    args = parser.parse_args()
    repo = args.repo.expanduser().resolve()
    data = args.data.expanduser().resolve()
    if not (repo / "pii/rules/__init__.py").is_file():
        parser.error("--repo должен указывать на корень репозитория GreenData с папкой pii.")
    print("Python", sys.version.split()[0])
    try:
        same = subprocess.run(
            ["git", "diff", "--quiet", RULES_REV, "--", "pii"], cwd=repo,
            stderr=subprocess.DEVNULL,
        ).returncode == 0
    except FileNotFoundError:
        same = False
    if not same:
        print(f"Внимание. Совпадение кода pii с исходной версией {RULES_REV} не подтверждено.")
    sys.path.insert(0, str(repo))
    import context_local as ctx

    if args.examples:
        demo(ctx)
        return
    parts = dataset(data / "contexts.csv")
    for part in ("work", "check") if args.part == "all" else (args.part,):
        evaluate(ctx, part, parts[part])


if __name__ == "__main__":
    main()

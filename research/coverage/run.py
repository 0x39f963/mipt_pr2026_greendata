"""Задание 4. Python 3.12. См. python run.py --help. Данные не отправляются в сеть."""

import argparse
import ast
import csv
import sys
from collections import Counter
from pathlib import Path


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as src:
        return list(csv.DictReader(src, delimiter=";"))


def summaries(path, collection):
    rows = read_csv(path)
    first = next(iter(rows[0]))
    result = {}
    for row in rows:
        kind = row[first]
        total, tp, fn, fp, families, missed = (
            int(row[key]) for key in ("Размечено", "Нашли", "Пропустили", "Лишние",
                                     "Группы сюжетов", "Группы с пропусками")
        )
        if kind in result or tp + fn != total or not 0 <= missed <= min(families, fn):
            raise ValueError(f"Ошибка в {path.name}, тип {kind}")
        result[kind] = total, tp, fn, fp, families
    if len(result) != int(collection["Типов"]) or sum(v[0] for v in result.values()) != int(collection["Полей"]):
        raise ValueError(f"Расхождение между {path.name} и collections.csv")
    return result


def report_v1(data):
    print("V1 · опубликованные результаты полной программы b4efa62")
    collections = {r["Набор"]: r for r in read_csv(data / "collections.csv")}
    texts = "Переписка и заметки"
    tuning = texts + ", часть для настройки"
    for name in ("Ведомости", "Бланки ведомств", texts, tuning):
        r = collections[name]
        units, groups = int(r["Единиц"]), int(r["Групп исходных примеров"])
        if name in (texts, tuning):
            count = f"текстов {units}, семейств {groups}"
        else:
            if units != groups * 3:
                raise ValueError(f"Неверное число копий для набора «{name}»")
            count = f"страниц {units}, исходных {groups}"
        print(f"{name} — {count}, полей {r['Полей']}, типов {r['Типов']}")
    work = summaries(data / "types.csv", collections[texts])
    tune = summaries(data / "tuning.csv", collections[tuning])
    top = sorted(work, key=lambda k: (work[k][4], -work[k][2]))[:5]
    for title, part in (("Рабочая часть", work), ("Настройка", tune)):
        print(f"\n{title} · V1")
        print("Тип            Найдено   Пропуски   Лишние   Семейства")
        for kind in top:
            if kind not in part:
                print(f"{kind:13} нет строки")
                continue
            n, tp, fn, fp, groups = part[kind]
            print(f"{kind:13} {tp:3}/{n:<3} {fn:9} {fp:8} {groups:11}")
    return top


def select_rows(data, part):
    rows = read_csv(data / "registry.csv")
    ids = {r["id"] for r in rows}
    if not rows or len(ids) != len(rows):
        raise ValueError("Пустой реестр или повтор id")
    split = read_csv(data / "split.csv")
    index = {r["id"]: r for r in split}
    if set(index) != ids or len(index) != len(split) or {r["part"] for r in split} != {"work", "check"}:
        raise ValueError("Проверьте id и part в split.csv")
    seen = {}
    for row in rows:
        entry = index[row["id"]]
        if entry["family"] != row["семейство"]:
            raise ValueError("Семейство в split.csv не совпало с реестром")
        for key in ("семейство", "источник", "ссылка"):
            group = (key, row[key].split("#")[0])
            if seen.setdefault(group, entry["part"]) != entry["part"]:
                raise ValueError(f"Пересечение между work и check по полю «{key}»")
    return [r for r in rows if part == "all" or index[r["id"]]["part"] == part]


def bounds(value, text):
    pairs = ast.literal_eval(value)
    if not isinstance(pairs, list) or len(pairs) > 1:
        raise ValueError("В этой проверке ожидается одно поле или пустой ответ")
    for a, b in pairs:
        if type(a) is not int or type(b) is not int or not 0 <= a < b <= len(text):
            raise ValueError("Неверные границы поля")
    return {(a, b) for a, b in pairs}


def predict(detector, text, kind):
    return {(s.start, s.end) for s in detector.detect(text) if s.type == kind}


def evaluate(detector, rows, kinds, part):
    stats = {kind: Counter() for kind in kinds}
    for r in rows:
        kind = r["тип"]
        text = r["вымышленный_фрагмент"]
        expected = bounds(r["ожидание_и_границы"], text)
        found = predict(detector, text, kind)
        stats[kind].update(n=1, negative=int(not expected), fields=len(expected),
                           tp=len(found & expected), fn=len(expected - found), fp=len(found - expected))
    print(f"\nRuleDetector · {part} · точное совпадение типа и обеих границ")
    if part != "all":
        print("Разбиение создано после исходного анализа всех примеров.")
    print("Семейств", len({r["семейство"] for r in rows}), "· источников", len({r["источник"] for r in rows}),
          "· ссылок", len({r["ссылка"].split("#")[0] for r in rows}))
    print("Тип             Строк   Без поля   Найдено   Пропуски   Лишние")
    stats["Всего"] = sum(stats.values(), Counter())
    for k, s in stats.items():
        matches = f"{s['tp']}/{s['fields']}" if s["fields"] else "—"
        print(f"{k:13} {s['n']:7} {s['negative']:10} {matches:>9} {s['fn']:9} {s['fp']:8}")
    return stats


def examples(detector, rows):
    registry = {r["id"]: r for r in rows}
    print("Контрольные примеры · ожидается / найдено")
    for key in ("R09", "R10", "R11", "R26", "R27", "R01", "R06", "R03"):
        row = registry[key]
        kind, text = row["тип"], row["вымышленный_фрагмент"]
        gold = bounds(row["ожидание_и_границы"], text)
        found = predict(detector, text, kind)
        status = "верно" if gold == found else "пропуск" if not found else "лишнее" if not gold else "границы"
        print(f"{key} · {kind} · {len(gold)} / {len(found)} · {status} · {text!r}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True, help="Корень локального репозитория GreenData")
    parser.add_argument("--data", type=Path, default=Path(__file__).parent, help="Папка с CSV задания 4")
    parser.add_argument("--part", choices=("all", "work", "check"), default="all",
                        help="Часть реестра по split.csv")
    parser.add_argument("--examples", action="store_true", help="Восемь контрольных примеров из реестра")
    args = parser.parse_args()
    repo = args.repo.expanduser().resolve()
    if not (repo / "pii/rules/__init__.py").is_file():
        parser.error("В --repo укажите папку с pii/rules")
    sys.path.insert(0, str(repo))
    from pii.rules import RuleDetector
    detector = RuleDetector()
    data = args.data.expanduser().resolve()
    for name in ("registry.csv", "split.csv"):
        if not (data / name).is_file():
            parser.error(f"В папке с примерами отсутствует {name}")
    rows = select_rows(data, "all" if args.examples else args.part)
    if args.examples:
        examples(detector, rows)
        return

    summaries_v1 = ("collections.csv", "types.csv", "tuning.csv")
    missing = [name for name in summaries_v1 if not (data / name).is_file()]
    if not missing:
        report_v1(data)
    elif len(missing) != len(summaries_v1):
        parser.error("Для сверки V1 не хватает " + ", ".join(missing))
    else:
        print("Запускаю только проверку правил. Для сверки с V1 нужны три сводки из 04_coverage.")
    kinds = list(dict.fromkeys(r["тип"] for r in read_csv(data / "registry.csv")))
    evaluate(detector, rows, kinds, args.part)


if __name__ == "__main__":
    main()

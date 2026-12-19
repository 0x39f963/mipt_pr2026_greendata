"""Проверяет снимок локально без моделей, сети и внешних библиотек."""
import csv
import hashlib
import json
import math
import statistics
import re
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def read(path):
    with (ROOT / path).open(encoding="utf-8-sig", newline="") as src:
        return list(csv.DictReader(src))


def require(condition, context):
    if not condition:
        raise ValueError(context)


def unique(rows, keys):
    index = {tuple(r[k] for k in keys): r for r in rows}
    require(len(rows) == len(index), keys)
    return index


def scores():
    records = defaultdict(list)
    field_keys = ["scope", "variant", "type"]
    panels = unique(read("audits/panels.csv"), field_keys + ["key"])
    for k, row in panels.items():
        docs, gold, pos, tp, fp, exact, alarm = (
            int(row[x]) for x in "docs gold pos tp fp exact alarm".split()
        )
        iou = float(row["sum_iou"])
        require(0 <= exact <= tp <= gold and 0 <= iou <= tp + 1e-7, k)
        require(0 <= pos <= docs and 0 <= alarm <= min(fp, docs-pos), k)
        base = panels[k[0], "F30", k[2], k[3]]
        if row["same_as_f30_fallback"] == "1":
            require(all(row[x] == base[x] for x in row if x not in
                        ("variant", "same_as_f30_fallback")), k)
        require(all(row[x] == base[x] for x in ("gold", "docs", "pos")), k)
        records[k[:3]].append((docs, gold, pos, tp, fp, exact, alarm, iou))

    def check(score, values, key):
        for name, seq in zip(("q_pct", "f1_pct"), values):
            if seq:
                require(abs(float(score[name])-statistics.mean(seq)) < 1e-6, (key, name))
            else:
                require(score[name] == "", (key, name))
        require(int(score["support"]) == len(values[0]), key)

    fields = unique(read("audits/fields.csv"), field_keys)
    require(records.keys() == fields.keys(), "panel coverage")
    grouped = defaultdict(list)
    for k, lines in records.items():
        q, f = [], []
        for _, gold, _, tp, fp, _, _, iou in lines:
            if gold:
                q.append(200*iou/(gold+tp+fp))
                f.append(200*tp/(gold+tp+fp))
        row = fields[k]
        check(row, (q, f), k)
        names = "panel_docs gold positive tp fp exact alarm sum_iou".split()
        require(all(abs(float(row[x])-sum(t)) < 1e-6 for x, t in zip(names, zip(*lines))), k)
        require(int(row["negative"])+int(row["positive"]) == int(row["panel_docs"]), k)
        require(int(row["fn"])+int(row["tp"]) == int(row["gold"]), k)
        grouped[k[:2]].append(row)
    runs = unique(read("audits/runs.csv"), field_keys[:2])
    require(len(runs) == 64 and runs.keys() == grouped.keys(), "runs")
    for k, lines in grouped.items():
        check(runs[k], [[float(r[x]) for r in lines if r[x]] for x in ("q_pct", "f1_pct")], k)
        for col in "gold tp fn fp exact alarm".split():
            require(sum(int(r[col]) for r in lines) == int(runs[k][col]), (k, col))
    print(len(panels), "panels,", len(fields), "fields,", len(runs), "runs")


def datasets():
    types = {r["type"] for r in read("datasets/types.csv")}
    require(len(types) == 51, "types")
    require(sum(int(r["documents"]) for r in read("datasets/split.csv")) == 118110, "split")
    require(sum(int(r["evaluations"]) for r in read("audits/errors.csv")) == 1920, "errors")
    labels = read("audits/labels.csv")
    require(sum(int(r["distinct_cases"]) for r in labels) == 1600, "labels")
    require(sum(int(r["distinct_cases"])*int(r["reviews"]) for r in labels) == 1920, "reviews")
    strict = read("audits/strict.csv")
    require([sum(int(r[k]) for r in strict) for k in
             ("docs", "same_docs", "common", "only_a", "only_b")] ==
            [2000, 1881, 12601, 101, 87], "strict")
    review = read("audits/double_review.csv")
    for role in ("a", "b"):
        for r in review:
            tp, fp, fn = (int(r[role+"_"+k]) for k in ("tp", "fp", "fn"))
            require(math.isclose(float(r[role+"_f1"]), 2*tp/(2*tp+fp+fn)), "F1")
    data3 = read("audits/data3_panels.csv")
    require(len(unique(data3, ["variant","panel","field"])) == 693, "DATA-3")
    for r in data3:
        g, h, e = (int(r[k]) for k in ("gold","tp","fp"))
        require(g == h + int(r["fn"]), "DATA-3 fn")
        if r["q"] and g+h+e:
            require(abs(float(r["q"])-2*float(r["iou"])/(g+h+e)) < 1e-6, "DATA-3 Q")
    index = unique(read("datasets/pairs.csv"), ["pair_id", "side"])
    ids = Counter()
    for draft in sorted((ROOT / "datasets/t7").glob("*.jsonl")):
        with draft.open(encoding="utf-8") as src:
            for line in src:
                doc = json.loads(line)
                key = doc["pair_id"], doc["side"]
                ids[key] += 1
                meta = index[key]
                value, occurrence = doc["focus"]
                hits = list(re.finditer(re.escape(value), doc["text"]))
                require(1 <= occurrence <= len(hits), key)
                a, b = hits[occurrence-1].span()
                require((a, b) == (int(meta["start"]), int(meta["end"])), key)
                require(0 <= a < b <= len(doc["text"]) == int(meta["chars"]), key)
                require((doc["focus_type"] or "") == meta["focus_type"], key)
                for label, quote, number in doc["entities"]:
                    require(label in types and quote and 1 <= number <= doc["text"].count(quote), key)
    require(set(ids) == set(index) and all(n == 1 for n in ids.values()), "draft")
    unique_ids, texts, owners = set(), set(), {}
    sources = {s["id"] for s in json.loads((ROOT / "datasets/strict-v3/sources.json").read_text())}
    gold = 0
    for split, size in [("train", 21777), ("holdout", 7872)]:
        count = 0
        with (ROOT / f"datasets/strict-v3/{split}.jsonl").open(encoding="utf-8") as src:
            for line in src:
                doc = json.loads(line)
                count += 1
                require(doc["id"] not in unique_ids and doc["text"] not in texts, "duplicate")
                unique_ids.add(doc["id"])
                texts.add(doc["text"])
                require(doc["split"] == split and doc["source"] in sources, "split/source")
                for name in ("pair_id", "family", "source"):
                    if name == "pair_id" and not doc[name]:
                        continue
                    k = (name, doc[name])
                    require(owners.setdefault(k, split) == split, name)
                for start, end, label in doc["gold"]:
                    require(0 <= start < end <= len(doc["text"]), "span")
                    require(label in types and label in doc["fields"], "type")
                    gold += 1
        require(count == size, split)
    require(gold == 36809, "strict-v3 gold")
    print(len(texts), "unique strict-v3 documents,", gold, "spans,", len(ids), "T7 rows")
    require(len(index) == 480 and all((k, "b") in index and (k, "a") in index
            for k, _ in index), "pairs")


if __name__ == "__main__":
    for line in (ROOT / "SHA256SUMS").read_text().splitlines():
        expected, filename = line.split("  ", 1)
        require(hashlib.sha256((ROOT / filename).read_bytes()).hexdigest() == expected, filename)
    scores()
    datasets()
    print("OK")

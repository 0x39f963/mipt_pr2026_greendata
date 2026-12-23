"""H2 = H, но родительный «банка» только в «наименование/название банка» (ограничение после аудита).
Из корня репозитория:  python3 -B ../variants7.py
Аудит с вариантом:     VARIANT=H2 python3 -B ../run_any.py --data ... --out ... --compare ...
"""
import contextlib, io, os, runpy, sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.getcwd())
with contextlib.redirect_stdout(io.StringIO()):
    g = runpy.run_path(os.path.join(HERE, "variants6.py"))

ROLES, PARTY, HYPHEN = g["ROLES"], g["PARTY"], g["HYPHEN"]
KEY_H2 = rf"(?:(?:наименование|название)\s+банка|банк)(?:\s+(?:{ROLES}|{PARTY})|-{HYPHEN})?"
NO_SEP_H2 = rf"|\b(?:наименование|название)\s+банка(?:\s+{ROLES})?\s+$"
g["VARIANTS"]["H2"] = (g["build"](KEY_H2, g["SEP_H"], NO_SEP_H2), g["assignments_g"], g["ACCOUNT_H"])

if __name__ == "__main__":
    names = ("до", "H_раунд3", "H2")
    res = {}
    for group, cid, text, mine, a, b in g["cases"]:
        for n in names:
            res[(group, cid, a, n)] = g["outcome"](g["detect"](text, n), mine, a, b)
    for group in dict.fromkeys(c[0] for c in g["cases"]):
        print(f"\n=== {group} ===")
        for n in names:
            cnt = Counter(res[(gr, cid, a, n)] for gr, cid, _, _, a, _ in g["cases"] if gr == group)
            print(f"{n:9} верно {cnt.pop('верно', 0):3} | " + ", ".join(f"{k} {v}" for k, v in sorted(cnt.items())))
    print("\nГде H2 отличается от H:")
    for group, cid, text, mine, a, b in g["cases"]:
        if res[(group, cid, a, "H_раунд3")] != res[(group, cid, a, "H2")]:
            print(f"{group:18} {cid:7} ожид={mine:12} H={res[(group, cid, a, 'H_раунд3')]:14} H2={res[(group, cid, a, 'H2')]}")

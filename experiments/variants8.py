"""H3 = H2 + название банка одним словом на «-банк» (по разбору 818 пропусков в рабочих текстах).
Сравнение на наборах:  python3 -B ../variants8.py
Аудит:                 python3 -B ../variants8.py audit --data ../messages-and-notes.zip --out ../run-after-h3 --compare ../run-before
"""
import contextlib, io, os, re, runpy, sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.getcwd())
with contextlib.redirect_stdout(io.StringIO()):
    g = runpy.run_path(os.path.join(HERE, "variants7.py"))["g"]
org, layout, Span, ORIG = g["org"], g["layout"], g["Span"], g["ORIG"]
RD = g["RuleDetector"]
ORIGINAL = RD.detect
rules, assign, account = g["VARIANTS"]["H2"]


def detect_h2(self, text):
    org.BANK_FIELD, org.FIELD, org.NAMED = rules
    layout.assignments = assign
    try:
        spans = ORIGINAL(self, text)
    finally:
        org.BANK_FIELD, org.FIELD, org.NAMED, layout.assignments = ORIG
    return [Span(s.start, s.end, "БАНК", s.confidence, s.source)
            if s.type == "ОРГАНИЗАЦИЯ" and (g["label_below"](text, s)
                                            or account.search(text[max(0, s.start - 80):s.start])) else s
            for s in spans]


FORM = r"(?:(?:ПАО|АО|ООО|ЗАО|ОАО|АКБ|КБ|НКО)\s+)?"
BANK_WORD = re.compile(
    rf"(?<![\w-]){FORM}"
    r"(?:[А-ЯЁ][а-яё]+(?:-[а-яё]+)*банк(?:а|е|у|ом)?|[А-ЯЁA-Z]{2,}-Банк(?:а|е|у|ом)?)"
    r"(?![\w-])(?:\s*\((?:ПАО|АО|ООО)\))?")


def detect_h3(self, text):
    spans = detect_h2(self, text)
    out = list(spans)
    for m in BANK_WORD.finditer(text):
        a, b = m.span()
        over = [s for s in out if s.start < b and a < s.end]
        if not over:
            out.append(Span(a, b, "БАНК", 0.9, "format:bank-word"))
        elif len(over) == 1 and over[0].type == "ОРГАНИЗАЦИЯ" and (over[0].start, over[0].end) == (a, b):
            out[out.index(over[0])] = Span(a, b, "БАНК", over[0].confidence, over[0].source)
    return sorted(out, key=lambda s: s.start)


if __name__ == "__main__" and len(sys.argv) > 1 and sys.argv[1] == "audit":
    RD.detect = detect_h3
    sys.argv = [os.path.join(HERE, "audit_rules.txt")] + sys.argv[2:]
    runpy.run_path(os.path.join(HERE, "audit_rules.txt"), run_name="__main__")
elif __name__ == "__main__":
    variants = {"H2": detect_h2, "H3": detect_h3}
    res = {}
    for group, cid, text, mine, a, b in g["cases"]:
        for name, fn in variants.items():
            spans = [s for s in fn(RD(), text) if s.type in ("БАНК", "ОРГАНИЗАЦИЯ")]
            res[(group, cid, a, name)] = g["outcome"](spans, mine, a, b)
    for group in dict.fromkeys(c[0] for c in g["cases"]):
        print(f"\n=== {group} ===")
        for name in variants:
            cnt = Counter(res[(gr, cid, a, name)] for gr, cid, _, _, a, _ in g["cases"] if gr == group)
            print(f"{name:4} верно {cnt.pop('верно', 0):3} | " + ", ".join(f"{k} {v}" for k, v in sorted(cnt.items())))
    print("\nГде H3 отличается от H2:")
    for group, cid, text, mine, a, b in g["cases"]:
        if res[(group, cid, a, "H2")] != res[(group, cid, a, "H3")]:
            print(f"{group:18} {cid:7} ожид={mine:12} H2={res[(group, cid, a, 'H2')]:14} H3={res[(group, cid, a, 'H3')]}")

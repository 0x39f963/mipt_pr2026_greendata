"""H3b = H3 со стоп-списком слов на «-банк», которые не означают кредитную организацию.
Сравнение: python3 -B ../variants9.py      Аудит: python3 -B ../variants9.py audit --data ... --out ... --compare ...
"""
import contextlib, io, os, re, runpy, sys
from collections import Counter
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.getcwd())
with contextlib.redirect_stdout(io.StringIO()):
    v8 = runpy.run_path(os.path.join(HERE, "variants8.py"))
g, RD, Span = v8["g"], v8["RD"], v8["Span"]
NOT_BANK = re.compile(r"(?:фото|видео|аудио|фуд|ген|био|кадро|данн|идей|знаний|вакансий)", re.I)


def detect_h3b(self, text):
    spans = v8["detect_h2"](self, text)
    out = list(spans)
    for m in v8["BANK_WORD"].finditer(text):
        a, b = m.span()
        word = re.sub(r"^(?:ПАО|АО|ООО|ЗАО|ОАО|АКБ|КБ|НКО)\s+", "", m.group())
        if NOT_BANK.match(word):
            continue
        over = [s for s in out if s.start < b and a < s.end]
        if not over:
            out.append(Span(a, b, "БАНК", 0.9, "format:bank-word"))
        elif len(over) == 1 and over[0].type == "ОРГАНИЗАЦИЯ" and (over[0].start, over[0].end) == (a, b):
            out[out.index(over[0])] = Span(a, b, "БАНК", over[0].confidence, over[0].source)
    return sorted(out, key=lambda s: s.start)


if __name__ == "__main__" and len(sys.argv) > 1 and sys.argv[1] == "audit":
    RD.detect = detect_h3b
    sys.argv = [os.path.join(HERE, "audit_rules.txt")] + sys.argv[2:]
    runpy.run_path(os.path.join(HERE, "audit_rules.txt"), run_name="__main__")
elif __name__ == "__main__":
    variants = {"H2": v8["detect_h2"], "H3": v8["detect_h3"], "H3b": detect_h3b}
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
    print("\nКонтрольные строки:")
    for group, cid, text, mine, a, b in g["cases"]:
        if group == "реестр-контроль-H3":
            print(f"{cid} ожид={mine:12} H3={res[(group, cid, a, 'H3')]:12} H3b={res[(group, cid, a, 'H3b')]}")

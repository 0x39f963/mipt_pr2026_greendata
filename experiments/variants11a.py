"""H4 = H3b + (А) организация → банк по БИК сразу после или слову «банк» перед,
(Б) «… Банк» в конце названия, (В) «Банк/Банка …» + кавычки или аббревиатура.
Сравнение: python3 -B ../variants10.py      Аудит: python3 -B ../variants10.py audit --data ... --out ... --compare ...
"""
import contextlib, io, os, re, runpy, sys
from collections import Counter
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.getcwd())
with contextlib.redirect_stdout(io.StringIO()):
    v9 = runpy.run_path(os.path.join(HERE, "variants9.py"))
g, RD, Span = v9["g"], v9["RD"], v9["Span"]

END = r"(?:а|е|у|ом)?"
MULTI = re.compile(rf"(?<![\w-])(?:(?:[А-ЯЁ][А-ЯЁа-яё]+[ \t]+){{1,2}}|[А-ЯЁA-Z][А-ЯЁа-яёA-Za-z]*-)Банк{END}(?![\w-])")
FIRST = re.compile(rf"(?<![\w-])Банк{END}[ \t]+(?!(?:БИК|ИНН|КПП|ОГРН|ОКПО|SWIFT)\b)(?:«[^»\n]{{1,40}}»|\"[^\"\n]{{1,40}}\"|[А-ЯЁA-Z]{{2,6}}\b)"
                   r"(?:\s*\((?:ПАО|АО|ООО)\))?")
STOP_FIRST = re.compile(r"(?:Сегодня|Вчера|Завтра|Утром|Днём|Днем|Вечером|Наш|Наша|Ваш|Ваша|Мой|Моя|Твой|Этот|Эта|"
                        r"Тот|Новый|Старый|Любой|Каждый|Если|Когда|Потом|Тогда|Также|Ещё|Еще|Но|И|А|Да|Нет|Там|Тут|Здесь)\b")
BIK_RIGHT = re.compile(r"[ \t]*(?:\([^()\n]{1,20}\)[ \t]*)?[,;]?[ \t]*(?:БИК|бик|к/с|корр)", re.I)
BANK_LEFT = re.compile(r"\bбанк[ \t]*[:—–-]?[ \t]*$", re.I)
PARTY_LEFT = re.compile(r"(?:получател|плательщик|поставщик|покупател|исполнител|заказчик|продав|подрядчик|"
                        r"работодател|арендатор|арендодател|заёмщик|заемщик|кредитор)\w*[ \t]*[:=—–-][ \t]*$", re.I)


KEY_AFTER = re.compile(r"[ \t]*:")
DEFINED = re.compile(r"\(\s*далее[^()\n]{0,40}?[«\"]?Банк[»\"]?\s*\)", re.I)
def blocked(text, m):
    return bool(KEY_AFTER.match(text, m.end())) or bool(DEFINED.search(text))

def add(out, a, b, src):
    over = [s for s in out if s.start < b and a < s.end]
    if not over:
        out.append(Span(a, b, "БАНК", 0.9, src))
    elif len(over) == 1 and over[0].type == "ОРГАНИЗАЦИЯ" and (over[0].start, over[0].end) == (a, b):
        out[out.index(over[0])] = Span(a, b, "БАНК", over[0].confidence, over[0].source)


def detect_h4(self, text):
    out = list(v9["detect_h3b"](self, text))
    for m in FIRST.finditer(text):
        add(out, *m.span(), "format:bank-first")
    for m in MULTI.finditer(text):
        if not STOP_FIRST.match(m.group()) and not blocked(text, m):
            add(out, *m.span(), "format:bank-last")
    res = []
    for s in out:
        if s.type == "ОРГАНИЗАЦИЯ":
            line_left = text[max(0, s.start - 60):s.start].split("\n")[-1]
            right = text[s.end:s.end + 30]
            if not PARTY_LEFT.search(line_left) and (BIK_RIGHT.match(right) or BANK_LEFT.search(line_left)):
                s = Span(s.start, s.end, "БАНК", s.confidence, s.source)
        res.append(s)
    return sorted(res, key=lambda s: s.start)


if __name__ == "__main__" and len(sys.argv) > 1 and sys.argv[1] == "audit":
    RD.detect = detect_h4
    sys.argv = [os.path.join(HERE, "audit_rules.txt")] + sys.argv[2:]
    runpy.run_path(os.path.join(HERE, "audit_rules.txt"), run_name="__main__")
elif __name__ == "__main__":
    variants = {"H3b": v9["detect_h3b"], "H4": detect_h4}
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
    print("\nГде H4 отличается от H3b:")
    for group, cid, text, mine, a, b in g["cases"]:
        if res[(group, cid, a, "H3b")] != res[(group, cid, a, "H4")]:
            print(f"{group:20} {cid:7} ожид={mine:12} H3b={res[(group, cid, a, 'H3b')]:14} H4={res[(group, cid, a, 'H4')]}")

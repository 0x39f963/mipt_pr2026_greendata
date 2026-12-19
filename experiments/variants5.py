"""Сравнение вариантов правки на tasks.csv и registry.csv, в обе стороны путаницы.
Запуск из ~/Desktop/greendata/repo-d0e22bb:  python3 -B ../variants5.py
Файлы репозитория не меняются, правила подменяются в памяти.
"""
import csv, os, re, sys
from collections import Counter
sys.path.insert(0, os.getcwd())
import pii.rules.organizations as org
import pii.rules.layout as layout
from pii.contracts import Span
from pii.rules import RuleDetector

TYPES = ("БАНК", "ОРГАНИЗАЦИЯ")
ORIG = (org.BANK_FIELD, org.FIELD, org.NAMED, layout.assignments)

ROLES = r"(?:получателя|плательщика|отправителя|бенефициара|корреспондент|посредник|клиента)"
LIST_KEY = rf"(?:наименование\s+)?банка?(?:\s+{ROLES})?"
# Участник платежа в родительном падеже или составное «банк-гарант».
PARTY = r"[а-яё]+(?:теля|щика|чика|ёра|ера|ара|ента|анта|ора)"
HYPHEN = r"(?:гарант|эмитент|посредник|корреспондент|агент)"
ROLE_KEY = rf"(?:наименование\s+)?банка?(?:\s+(?:{ROLES}|{PARTY})|-{HYPHEN})?"


def build(key, wide):
    sep = r"\s*(?:\([^()\n]{0,40}\)\s*)?(?:[:=|]|\t)\s*$" if wide else r"\s*[:=]\s*$"
    bank_field = re.compile(rf"\b(?:{key}|bank[ _]name|кредитная организация){sep}", re.I)
    name_key = (rf"организация|работодатель|наименование организации|{key}|bank[ _]name|"
                r"кредитная организация|partner|counterparty|company[ _]name")
    field = re.compile(rf'(?i:\b(?P<key>{name_key}))'
                       rf'[ \t]*(?:[:=][ \t]*(?:\r?\n[ \t]*)?|\r?\n[ \t]*)'
                       rf'(?P<name>{org.QUOTED}|{org.NAME})(?=[ \t]*(?:\r?$|[;,|]))', re.M)
    named = re.compile(rf"""(?i:\b(?P<key>{name_key}|issuer))["']?[ \t]*[:=][ \t]*(?:\r?\n[ \t]*)?(["'])"""
                       r"""(?P<name>[А-ЯЁA-Z][^;|\n'"]{1,120})\2""")
    return bank_field, field, named


# Вариант G: ключ из двух слов, если вместе они дают известную подпись.
PREV = re.compile(r"([\w-]+)[ \t]+$")


def header_wide(value, m):
    prev = PREV.search(value, 0, m.start("key"))
    if prev and not m["key"].startswith(('"', "'")):
        wide = layout.header(prev[1] + " " + m["key"])
        if wide:
            return wide
    return layout.header(m["key"])


def assignments_g(line):
    """Копия layout.assignments, отличается только выбором ключа."""
    found = list(layout.ASSIGN.finditer(line.value))
    names = [m["key"].strip("\"'").lower() for m in found]
    aliases = {}
    if "series" in names and any(layout.identity.ISSUER.fullmatch(k) and layout.identity.AUTHORITY.search(m["value"])
                                 for k, m in zip(names, found)):
        aliases = {"series": "passport series", "num": "passport number",
                   "number": "passport number", "code": "division code"}
    for i, m in enumerate(found):
        key = aliases.get(names[i]) or header_wide(line.value, m)
        end = found[i+1].start() if i+1 < len(names) else len(line.value)
        if key and (m["value"][0] in "\"'" or not line.value[m.end():end].strip(" ,;}\t")):
            yield key, layout.Cell(line.start + m.start("value"), m["value"])


# Вёрстка из варианта D.
ROLE_LINE = re.compile(r"(?:банк\s+(?:получателя|плательщика)|получатель|плательщик)", re.I)
ACCOUNT_LEFT = re.compile(r"(?:\bр/[сc]\.?|\bрасч[её]тный\s+сч[её]т)\s*[№N]?\s*\d{20}\s*,?\s+в\s*$"
                          r"|\bв\s+банке\s*$", re.I)


def label_below(text, s):
    block_end = text.find("\n\n", s.end)
    for line in text[s.end:block_end if block_end >= 0 else len(text)].split("\n")[1:4]:
        m = ROLE_LINE.fullmatch(line.strip())
        if m:
            return m.group(0).lower().startswith("банк")
    return False


def account_left(text, s):
    return bool(ACCOUNT_LEFT.search(text[max(0, s.start - 80):s.start]))


VARIANTS = {
    "до":        (ORIG[:3], ORIG[3], False),
    "B_список":  (build(LIST_KEY, False), ORIG[3], False),
    "F_роль":    (build(ROLE_KEY, True), ORIG[3], True),
    "G_F+ключ":  (build(ROLE_KEY, True), assignments_g, True),
}


def detect(text, name):
    rules, assign, post = VARIANTS[name]
    org.BANK_FIELD, org.FIELD, org.NAMED = rules
    layout.assignments = assign
    try:
        spans = RuleDetector().detect(text)
    finally:
        org.BANK_FIELD, org.FIELD, org.NAMED, layout.assignments = ORIG
    if post:
        spans = [Span(s.start, s.end, "БАНК", s.confidence, s.source)
                 if s.type == "ОРГАНИЗАЦИЯ" and (label_below(text, s) or account_left(text, s)) else s
                 for s in spans]
    return [s for s in spans if s.type in TYPES]


def outcome(spans, mine, a, b):
    near = [s for s in spans if s.start < b and a < s.end]
    if mine == "∅":
        return "верно" if not near else "лишнее"
    exact = [s for s in near if (s.start, s.end) == (a, b)]
    if any(s.type == mine for s in exact):
        return "верно"
    other = exact or near
    if not near:
        return "пропуск"
    if any(s.type == mine for s in near):
        return "граница"
    short = {"БАНК": "БАНК", "ОРГАНИЗАЦИЯ": "ОРГ"}
    return f"{short[mine]}→{short[other[0].type]}" + ("" if exact else " +граница")


cases = []
with open("tasks_filled.csv" if os.path.exists("tasks_filled.csv") else "../tasks_filled.csv",
          encoding="utf-8-sig", newline="") as f:
    for r in csv.DictReader(f, delimiter=";"):
        cases.append(("tasks", r["ID поля"], r["Текст"], r["Мой тип или ∅"], int(r["Начало"]), int(r["Конец"])))
with open("../registry.csv", encoding="utf-8-sig", newline="") as f:
    for r in csv.DictReader(f, delimiter=";"):
        part = r["набор"].strip()
        if part not in ("настройка", "отложено", "отложено-2"):
            continue
        text = r["контекст"].replace("\\n", "\n")
        sub = r["ожидаемая_подстрока"].strip()
        a = text.find(sub)
        cases.append(("реестр-" + part, r["код_документа"], text, r["ожидаемый_тип"].strip(), a, a + len(sub)))

results = {}
for group, cid, text, mine, a, b in cases:
    for name in VARIANTS:
        results[(group, cid, a, name)] = outcome(detect(text, name), mine, a, b)

for group in dict.fromkeys(c[0] for c in cases):
    n = sum(1 for c in cases if c[0] == group)
    print(f"\n=== {group}: {n} полей ===")
    for name in VARIANTS:
        cnt = Counter(results[(g, cid, a, name)] for g, cid, _, _, a, _ in cases if g == group)
        print(f"{name:10} верно {cnt.pop('верно', 0):3} | " + ", ".join(f"{k} {v}" for k, v in sorted(cnt.items())))

print("\nИзменения относительно «до» (F и G):")
for group, cid, text, mine, a, b in cases:
    before = results[(group, cid, a, "до")]
    f_, g_ = results[(group, cid, a, "F_роль")], results[(group, cid, a, "G_F+ключ")]
    if before != f_ or before != g_:
        print(f"{group:16} {cid:7} ожид={mine:12} до={before:14} F={f_:14} G={g_}")

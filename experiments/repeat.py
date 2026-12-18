"""Н2. Точные повторы подтверждённых значений внутри одного текста."""

import re
from collections import defaultdict

from pii.rules import RuleDetector, layout

Span = tuple[int, int, str]
DEPT = "ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ"
DOCUMENTS = {"ПАСПОРТ_НОМЕР": "ПАСПОРТ_СЕРИЯ", "ВУ_НОМЕР": "ВУ_СЕРИЯ"}
MIN_SIZE = {
    DEPT: 6, "ПАСПОРТ_НОМЕР": 6, "ВУ_НОМЕР": 6,
    "ЛОГИН": 7, "ПАРОЛЬ": 8, "ТОКЕН": 16, "SWIFT": 8, "БИК": 9,
    "ИНН_ЮЛ": 10, "ИНН_ФЛ": 12, "ОГРН": 13, "СНИЛС": 11,
    "ЭСП": 10, "VIN": 17, "ОСАГО": 12, "ПТС": 10,
}
ROLE = re.compile(
    r"\b(?:код|заказ\w*|заявк\w*|артикул\w*|договор\w*|номер|верси\w*|трекинг|"
    r"парол\w*|логин\w*|токен\w*|пин|смс|идентификатор|куки|cookie|order|id|sku|"
    r"login|password|token|otp|ticket|invoice|ref|pin|cvv|cvc)\b", re.I,
)
LEFT = " \t\r\n([{«\"'“,;|—"
RIGHT = " \t\r\n)]}»\"'”,;|—"


def distinctive(value, kind):
    compact = re.sub(r"[ .-]", "", value)
    if len(compact) < MIN_SIZE[kind] or len(set(compact.casefold())) < 4:
        return False
    if kind == DEPT:
        return bool(re.fullmatch(r"[0-9]{3}-[0-9]{3}", value))
    if kind in DOCUMENTS:
        return bool(re.fullmatch(r"[0-9]{6}", value))
    if kind == "SWIFT":
        return bool(re.fullmatch(r"[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?", value))
    if kind in {"ЛОГИН", "ПАРОЛЬ", "ТОКЕН"}:
        return (not re.search(r"\s", value) and any(c.isalpha() for c in value)
                and any(c.isdigit() or c in "._-#@!$%" for c in value))
    return any(c.isdigit() for c in value)


def separate(text, a, b):
    if a and text[a-1] not in LEFT:
        return False
    if b == len(text) or text[b] in RIGHT:
        return True
    return text[b] in ".!?" and (b + 1 == len(text) or text[b+1] in RIGHT)


def other_role(text, a, b):
    left = text[max(0, a-96):a]
    if re.search(r"""[:=№#]\s*['"«]?$""", left) or any(rx.search(left) for rx in layout.KEYS):
        return True
    # Учитываем также подпись справа и роль через несколько слов.
    before = re.split(r"[,;|.!?…\n]", left)[-1]
    after = re.split(r"[,;|.!?…\n]", text[b:b+40])[0]
    if ROLE.search(before[-36:]) or ROLE.search(after):
        return True
    if text[a].isdigit() and re.search(r"\d[ \t]+$", left):
        return True
    return text[b-1].isdigit() and re.match(r"[ \t]+\d", text[b:])


# Короткий номер допускаем только в составе той же пары. Подтверждаем
# близость серии к источнику, чтобы не собрать её из соседнего поля.
def paired_series(text, sources):
    result = defaultdict(set)
    for a, b, kind in sources:
        if kind not in DOCUMENTS:
            continue
        for x, y, other in sources:
            if other == DOCUMENTS[kind] and 0 <= a-y <= 16 and re.fullmatch(
                    r"[ \t,]*(?:номер|№|no)?[ \t:]*", text[y:a], re.I):
                result[text[a:b]].add(text[x:y])
    return result


def document_start(text, a, b, kind, pairs):
    if kind not in DOCUMENTS and kind != DEPT:
        return a
    before = re.split(r"[,;|.!?…\n]", text[max(0, a-64):a])[-1]
    after = re.split(r"[,;|.!?…\n]", text[b:b+40])[0]
    if re.search(r"\b(?:индекс|тел\w*|сумм\w*|руб\w*|шт\w*|позици\w*|артикул\w*|"
                 r"накладн\w*|билет\w*|промокод\w*|плат[её]ж\w*|акт\w*|sms|otp)\b",
                 before + " " + after, re.I):
        return None
    if kind == DEPT:
        # Дефис сам по себе недостаточен. Нужна отсылка к предыдущей записи.
        if re.search(r"\b(?:повтор\w*|дублир\w*|продублир\w*|снова|ещ[её] раз)\b", before, re.I):
            return a
        return None
    series = pairs[text[a:b]]
    if len(series) == 1:
        match = re.search(re.escape(next(iter(series))) + r"[ \t]+$", before)
        if match:
            return a - len(match[0])
    return None


def propose(text: str, existing: list[Span]) -> list[Span]:
    sources = {(a, b, kind) for a, b, kind in existing
               if kind in MIN_SIZE and distinctive(text[a:b], kind)
               and (text.find(text[a:b], 0, a) >= 0 or text.find(text[a:b], b) >= 0)}
    if not sources:
        return []

    # В тройках нет основания. Восстанавливаем его только для тех же границ и типа.
    rules = RuleDetector().detect(text)
    strong = {(s.start, s.end, s.type) for s in rules if s.source in {"label", "check"}}
    sources &= strong
    pairs = paired_series(text, strong.intersection(map(tuple, existing)))
    roles = defaultdict(set)
    used = bytearray(len(text))
    for a, b, kind in [*existing, *((s.start, s.end, s.type) for s in rules)]:
        roles[text[a:b]].add(kind)
        used[a:b] = b"\1" * (b-a)

    result = []
    for value, kind in sorted({(text[a:b], k) for a, b, k in sources}, key=lambda x: (-len(x[0]), x)):
        if len(roles[value]) != 1:
            continue
        for match in re.finditer(re.escape(value), text):
            a, b = match.span()
            start = document_start(text, a, b, kind, pairs)
            if (start is None or any(used[start:b]) or not separate(text, start, b)
                    or other_role(text, start, b)):
                continue
            if start < a:
                series = text[start:a].rstrip()
                if roles[series] != {DOCUMENTS[kind]}:
                    continue
                result.append((start, start + len(series), DOCUMENTS[kind]))
            result.append((a, b, kind))
            used[start:b] = b"\1" * (b-start)
    return sorted(result)

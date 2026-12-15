"""Номера на двух строках. Проверяем только окрестность одного переноса."""

import re

from . import finance, identity, network
from .core import Matches, NEW_SEPARATORS, OTHER, label, pattern

# Широкий отступ у переноса или между словами строки означает колонки, а не продолжение фразы.
BREAK = re.compile(r"(?<=[\d)№-]) {0,2}\r?\n {0,2}(?=[(№\d])")
COLUMN = re.compile(r"[|\t]|\d {2,}\d|\S {3,}\S")
LIST = re.compile(r"^ *(?:[-•*]|\d+[.)]) +")
ACCOUNT_KEY = label(r"(?:(?:расч[её]тный|корреспондентский|лицевой|банковский) )?сч[её]т[а]?|[ркл]/с|account")
GROUPED_CARD = pattern(r"\d{4}(?:[ .-]\d{4}){3}|\d{4}[ -]\d{6}[ -]\d{5}")
GROUPED_SNILS = pattern(r"\d{3}(?:[ .-]\d{3}){2}[ .-]\d{2}")
GROUPED_PHONE = pattern(r"(?:\+?7|8)[ -]?(?:\(\d{3}\)|\d{3})[ -]?\d{3}[ -]?\d{2}[ -]?\d{2}")
COMPACT = pattern(r"\+?\d{10,20}")


def compact(value, left):
    digits = [int(c) for c in value if c.isdecimal()]
    n = len(digits)
    if not any(digits):
        return
    if network.TEL.search(left):
        if re.fullmatch(r"(?:\+?7|8)[3489]\d{9}|[3489]\d{9}", value):
            return "ТЕЛЕФОН"
    elif value.startswith("+"):
        return
    elif n in (10, 12) and finance.TAX.search(left) and finance.inn(digits):
        return "ИНН_ФЛ" if n == 12 else "ИНН_ЮЛ"
    elif n == 11 and finance.PENSION.search(left) and finance.snils(digits):
        return "СНИЛС"
    elif 13 <= n <= 19 and finance.CARD.search(left) and len(set(digits)) > 1 and finance.luhn(digits):
        return "КАРТА_PAN"
    elif n == 20 and ACCOUNT_KEY.search(left) and finance.ACCOUNT.fullmatch(value):
        return finance.account_kind(value)


def grouped(rx, value, left, strict=False):
    if rx is finance.ACCOUNT:
        if len(re.findall(r"[ .-]", value)) >= 2:
            return finance.account_kind(value)
    elif rx is GROUPED_PHONE or rx is network.LOCAL:
        # Только один разделитель — это разрыв сплошного числа.
        if len(re.findall(r"[ ()-]", value)) < 2 or value.count("(") != value.count(")"):
            return
        if rx is GROUPED_PHONE or network.TEL.search(left):
            return "ТЕЛЕФОН"
    else:
        digits = [int(c) for c in value if c.isdecimal()]
        if not any(digits):
            return
        if rx is GROUPED_SNILS:
            if (not strict and finance.PENSION.search(left)) or finance.snils(digits):
                return "СНИЛС"
        elif (not strict and finance.CARD.search(left)) or (len(set(digits)) > 1 and finance.luhn(digits)):
            return "КАРТА_PAN"


FORMATS = (
    (" ", (finance.ACCOUNT, GROUPED_CARD, GROUPED_SNILS, GROUPED_PHONE, network.LOCAL, identity.PAIR)),
    ("", (COMPACT, identity.PAIR)),
)


def candidates(text):
    for gap in BREAK.finditer(text):
        # Запас больше максимальной длины номера. Не обрезаем соседнее слово
        # так, чтобы на краю окна появилась искусственная граница номера.
        a, b = gap.span()
        start = max(a-64, text.rfind("\n", max(0, a-64), a) + 1)
        end = text.find("\n", b, b+64)
        before, after = text[start:a], text[b:end if end >= 0 else b+64]
        if COLUMN.search(before) or COLUMN.search(after) or LIST.match(after):
            continue
        # В CSV граница ячейки примыкает к числу. В прозе между
        # разделителем и номером обычно есть подпись.
        if re.search(r"[,;] *[+\d(][\d ().-]*$", before) and re.match(r"[\d ().-]+[,;]", after):
            continue
        if (not start or text[start-1] == "\n") and LIST.match(before):
            continue
        cut = len(before)
        for sep, formats in FORMATS:
            window = before + sep + after
            for rx in formats:
                for m in rx.finditer(window):
                    if m.start() < cut and m.end() > cut + len(sep):
                        yield rx, m, start, cut, b - a - len(sep)


def detect(out: Matches):
    # При разрыве после шестой цифры начало пары само похоже на номер.
    # Исключаем только такую конкурирующую находку с тем же началом.
    pairs = set()
    for rx, m, start, cut, delta in candidates(out.text):
        lo, hi = start + m.start(), start + m.end() + delta
        left = out.left(lo)
        if OTHER.search(left) or out.excluded[lo] or out.excluded[hi-1]:
            continue
        if rx is identity.PAIR:
            if not m[2] or not m[1][-1].isdecimal():
                continue
            if identity.document_kind(left, complete=True) != "ПАСПОРТ":
                continue
            pairs.add(lo)
            # В контракте серия и номер — самостоятельные интервалы.
            # После склейки строк delta возвращает символы переноса только для границ за разрывом.
            series_end = start + m.end(1) + (delta if m.end(1) > cut else 0)
            number_start = start + m.start(2) + (delta if m.start(2) >= cut else 0)
            out.add("ПАСПОРТ_СЕРИЯ", (lo, series_end), 3)
            out.add("ПАСПОРТ_НОМЕР", (number_start, hi), 3)
            continue
        if rx is COMPACT:
            kind = compact(m[0], left)
        else:
            strict = bool(NEW_SEPARATORS.search(out.original, lo, hi) or finance.DOTTED.fullmatch(m[0]))
            kind = grouped(rx, m[0], left, strict)
        if kind == "КАРТА_PAN":
            if finance.MASK.search(left) or finance.MASK_AFTER.match(out.text, hi):
                continue
            # Первые четыре группы из пяти могут пройти проверку Луна.
            # Подпись счёта и последняя группа исключают такую карту.
            if (rx is GROUPED_CARD and ACCOUNT_KEY.search(left)
                    and re.match(r"[ .-]\d{4}(?!\w)", out.text[hi:hi+6])):
                continue
        if kind:
            out.add(kind, (lo, hi), 4 if rx is COMPACT else 3)
    if pairs:
        out.items = [(r, s) for r, s in out.items if s.type != "ПАСПОРТ_НОМЕР" or s.start not in pairs]

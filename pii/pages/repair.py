"""Значения, которые OCR прочитал с подменой букв и знаков: почта, ссылка, MAC-адрес.

Текст страницы не меняется. Значение проверяется по исправленной копии строки,
в ответ идёт исходный интервал, и только на свободное место (pipeline._finalize).
"""

from difflib import SequenceMatcher
import re

from pii.contracts import Span
from pii.rules import network
from pii.rules.cells import classify, heading


# Похожие по начертанию буквы. Замена один к одному, индексы строки сохраняются.
TO_LATIN = str.maketrans("АВСЕНКМОРТХУаеорсхукмтпгидіӀ", "ABCEHKMOPTXYaeopcxykmmnrugil")
TO_CYRILLIC = str.maketrans("ABCEHKMOPTXYaeopcxyknmr", "АВСЕНКМОРТХУаеорсхукптг")
TO_HEX = str.maketrans("АВСЕасеЗзОоOoб", "ABCEace3300006")
H = "0-9A-Fa-fАВСЕасеЗзОоOoб"
MAC = re.compile(rf"(?<![\w:.-])(?:[{H}]{{2}}(?:[:.][{H}]{{2}}){{5}}|[{H}]{{2}}(?:-[{H}]{{2}}){{5}}|"
                 rf"[{H}]{{4}}(?:[.,][{H}]{{4}}){{2}})(?![\w:-]|\.\w)")
MAC_LABEL = re.compile(rf"[MМ][AА][CС](?:-?(?:адрес\w*|address))?\s*[:=]?\s*([{H}]{{12}})(?!\w)", re.I)

# Домены верхнего уровня нужны только там, где точку перед ними OCR потерял.
TLD = ("ru|su|com|org|net|info|biz|pro|io|me|co|edu|gov|ua|by|kz|de|uk|us|eu|test|example|local|online|site|"
       "tech|store|shop|app|dev|club|top|xyz|cloud|company|moscow")
HOST = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
AT = r"(?: ?@['/]?| ?@ | ?\[at[\]j|)]? ?| ?\(at\) ?|\(co[бb6]aka\))"
EMAIL = re.compile(rf"(?<![\w.+%-])(?P<local>[a-z0-9_%+-]+(?:\.[a-z0-9_%+-]+)*)(?P<at>{AT})"
                   rf"(?P<host>{HOST}(?:\.{HOST})*)(?P<dot>\.| \.?|,)(?P<tld>[a-z]{{2,12}})(?![\w-])", re.I)
EMAIL_LABEL = re.compile(r"(?:эл[.,]? ?почта|электронная почта|e-?mail|почта)\s*[:=]?\s*", re.I)
PLAIN = re.compile(rf"(?=.{{8,}}$)[a-z0-9_%+-]+(?:\.[a-z0-9_%+-]+)*\.(?:{TLD})", re.I)
GLUED = re.compile(rf"(?<![\w.+%-])(?P<local>[a-z0-9_%+-]+(?:\.[a-z0-9_%+-]+)*)@(?P<host>[a-z0-9-]{{2,60}}?)(?P<tld>{TLD})(?![\w.@-])",
                   re.I)
START = re.compile(r"(?P<local>[a-z0-9_%+-]+(?:\.[a-z0-9_%+-]+)*) ?@(?P<host>[a-z0-9.-]*)", re.I)
TAIL = re.compile(r"[a-z0-9-]*(?:\.[a-z0-9-]+)*", re.I)
SCHEME = r"[hb][a-z]{1,3}ps?"
URL = re.compile(rf"(?<![\w@.-])(?P<scheme>{SCHEME})(?P<slash>://|:/|/)(?P<host>(?:www[. ])?{HOST}(?:\.{HOST})*)"
                 rf"(?P<dot>\.| \.?|, ?)(?P<tld>[a-z]{{2,12}})(?P<path>(?:[/?#][^\s]*)?)(?![\w-])", re.I)
KNOWN = re.compile(rf"(?:{TLD})", re.I)


def span(start, end, kind):
    return Span(start, end, kind, .99, "format:repair")


def latin(value, start, end):
    """Доля латиницы и цифр в исходной записи: русские слова не превращаем в адрес."""
    part = [c for c in value[start:end] if c.isalnum()]
    return bool(part) and sum(c.isascii() for c in part) >= .7*len(part)


def macs(line):
    value = line.value
    for m in MAC.finditer(value):
        fixed = m[0].translate(TO_HEX).replace(",", ".")
        # Одни цифры через точки бывают номером или датой: нужна буква или двоеточие.
        if not re.search(r"[a-f:-]", fixed, re.I):
            continue
        if fixed.count(".") != 2 or ":" in fixed:
            fixed = fixed.replace(".", ":")
        if fixed != m[0] and network.MAC.fullmatch(fixed):
            yield span(line.start+m.start(), line.start+m.end(), "MAC")
    if m := MAC_LABEL.search(value):
        fixed = m[1].translate(TO_HEX)
        if re.fullmatch(r"[a-f\d]{12}", fixed, re.I) and re.search(r"[a-f]", fixed, re.I):
            yield span(line.start+m.start(1), line.start+m.end(1), "MAC")


def mac_cells(text, cells, matrix, h):
    """MAC без разделителей в столбце с такой подписью и MAC, перенесённый на вторую строку клетки."""
    for kind, parts in cells:
        if kind == "MAC" and len(parts) == 1:
            fixed = text[slice(*parts[0])].translate(TO_HEX)
            if re.fullmatch(r"[a-f\d]{12}", fixed, re.I) and re.search(r"[a-f]", fixed, re.I) and re.search(r"\d", fixed):
                yield span(*parts[0], "MAC")
    rows = [a for row in matrix for a in row]
    for a in rows:
        head = a.value.translate(TO_HEX)
        if not re.fullmatch(r"[a-f\d]{2}(?:[:-][a-f\d]{2}){4}[:-]", head, re.I):
            continue
        below = [b for b in rows if .6*h < b.y-a.y <= 1.7*h and abs(b.x-a.x) < h]
        if below and re.fullmatch(r"[a-f\d]{2}", min(below, key=lambda b: b.y).value.translate(TO_HEX), re.I):
            yield span(*a.bounds, "MAC")
            yield span(*min(below, key=lambda b: b.y).bounds, "MAC")


def emails(line):
    value = line.value
    shadow = value.translate(TO_LATIN)
    for m in EMAIL.finditer(shadow):
        exact = m["dot"] == "." and m["at"] == "@" and shadow[m.start():m.end()] == value[m.start():m.end()]
        if exact or not latin(value, *m.span("local")) or not latin(value, *m.span("host")):
            continue
        end = m.end()
        native = latin(value, *m.span("tld")) or m["tld"].lower() == "ru"
        if m["dot"] != ".":
            # Без точки домен верхнего уровня должен быть известным и стоять в конце записи.
            # Русское слово после адреса («со», «по») доменом не считаем.
            if not KNOWN.fullmatch(m["tld"]) or not native or shadow[end:end+1].isalnum():
                continue
        elif not native and not KNOWN.fullmatch(m["tld"]):
            continue
        fixed = f'{m["local"]}@{m["host"]}.{m["tld"]}'
        if network.EMAIL.fullmatch(fixed):
            yield span(line.start+m.start(), line.start+end, "EMAIL")
    # Точка перед доменом верхнего уровня потеряна без следа: «имя@узелru».
    for m in GLUED.finditer(shadow):
        if latin(value, *m.span()) and not network.EMAIL.match(shadow, m.start()):
            yield span(line.start+m.start(), line.start+m.end(), "EMAIL")
    # Знак @ потерян целиком: остаётся подпись поля и запись с доменом.
    label = EMAIL_LABEL.match(value.translate(TO_CYRILLIC))
    if label and (found := plain(value[label.end():])):
        yield span(line.start+label.end(), line.start+label.end()+found, "EMAIL")


def plain(value):
    """Длина записи с доменом, но без знака @. Годится только рядом с подписью почты."""
    rest = value.rstrip(" .,;")
    if rest and "@" not in rest and latin(rest, 0, len(rest)) and PLAIN.fullmatch(rest.translate(TO_LATIN)):
        return len(rest)


def wrapped(matrix, h):
    """Адрес почты, перенесённый на вторую строку клетки: каждая строка получает свою рамку."""
    rows = [a for row in matrix for a in row]
    for a in rows:
        shadow = a.value.translate(TO_LATIN)
        m = next((m for m in START.finditer(shadow) if m.end() == len(shadow)), None)
        if not m or not latin(a.value, *m.span()):
            continue
        below = [b for b in rows if .6*h < b.y-a.y <= 1.7*h and b.x < a.right and b.right > a.x-h]
        if not below:
            continue
        b = min(below, key=lambda b: (b.y, b.x))
        if b.x > a.x+m.start()*(a.right-a.x)/max(1, len(shadow))+h:
            continue
        tail = b.value.translate(TO_LATIN)
        if not TAIL.fullmatch(tail) or not tail or not latin(b.value, 0, len(tail)):
            continue
        whole = f'{m["local"]}@{m["host"]}{tail}'
        zone = whole.rsplit(".", 1)[-1]
        # Склейка должна дать полный адрес с известным доменом, а первая строка сама его не давала
        # либо обрывалась посреди домена верхнего уровня.
        if not network.EMAIL.fullmatch(whole) or not KNOWN.fullmatch(zone):
            continue
        complete = network.EMAIL.fullmatch(shadow[m.start():]) and "." in tail
        if complete:
            continue
        if not network.EMAIL.fullmatch(shadow[m.start():]):
            yield span(a.start+m.start(), a.end, "EMAIL")
        yield span(*b.bounds, "EMAIL")


def urls(line):
    value = line.value
    shadow = value.translate(TO_LATIN)
    for m in URL.finditer(shadow):
        if not latin(value, *m.span("host")):
            continue
        if m["dot"] != "." and not (KNOWN.fullmatch(m["tld"]) and (m["path"] or m.end() == len(shadow.rstrip()))):
            continue
        scheme = "https" if m["scheme"].lower().endswith("s") else "http"
        # Без двоеточия схема должна быть почти точной: «help/» не ссылка.
        if m["slash"] == "/" and SequenceMatcher(None, m["scheme"].lower(), scheme).ratio() < .75:
            continue
        fixed = f'{scheme}://{m["host"].replace(" ", ".")}.{m["tld"]}{m["path"]}'
        if fixed != value[m.start():m.end()] and network.URL.fullmatch(fixed):
            yield span(line.start+m.start(), line.start+m.end(), "URL")


def pairs(matrix):
    """Подпись и значение соседними клетками одного ряда, когда в ряду несколько таких пар."""
    for row in matrix:
        for label, value in zip(row, row[1:]):
            name = label.value.rstrip(": ")
            kind = heading(name) or heading(name.translate(TO_CYRILLIC))
            if label.right >= value.x or heading(value.value.rstrip(": ")):
                continue
            if kind in STRICT:
                actual = classify(kind, value.value)
                if actual in STRICT:
                    yield span(*value.bounds, actual)
            elif kind == "EMAIL" and (found := plain(value.value)):
                yield span(value.start, value.start+found, "EMAIL")


STRICT = {"ИНДЕКС"}


def fields(text, lines, matrix, h, cells=()):
    seen = set()
    found = [f(line) for line in lines for f in (macs, emails, urls)]
    for spans in (*found, pairs(matrix), wrapped(matrix, h), mac_cells(text, cells, matrix, h)):
        for s in spans:
            if (s.start, s.end) not in seen:
                seen.add((s.start, s.end))
                yield s

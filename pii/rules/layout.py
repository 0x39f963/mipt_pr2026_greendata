"""Связь подписи с исходным интервалом значения, без перестановки текста."""

import re
from dataclasses import dataclass

from pii.labels import CLASSES
from . import fields, finance, identity, network, organizations
from .core import OTHER, SERVICE, label


@dataclass(frozen=True)
class Cell:
    start: int
    value: str
    continuation: tuple["Cell", ...] = ()


def cell(text, start, end):
    raw = text[start:end]
    value = raw.strip()
    return Cell(start + len(raw) - len(raw.lstrip()), value)


# Значения в кавычках могут содержать запятые, разделители и экранирование.
STRING = r""""(?:\\.|[^"\\])*+"|'(?:\\.|[^'\\])*+'"""
INSERT = re.compile(r'\binsert\s+into\s+[\w."`\[\]]+\s*\(([^()]{1,2048})\)\s*values\s*', re.I)
TUPLE = re.compile(rf"\(((?:{STRING}|[^()'\"]++)*+)\)(?:\s*,\s*)?")
SEPARATORS = {sep: re.compile(rf"{STRING}|{sep}") for sep in (",", ";", r"\|", r"\t", " {2,}")}
RIGHT = re.compile(r"(?:(?<=\s)[–—-](?=\s)|\(|[:=](?![=]))"
                   r"(?=(?P<key>[^,;|:\t={}\n]{1,80})(?:[,;|\t]|$))")
ASSIGN = re.compile(r"""(?<![\w.-])(?P<key>["'][\w ./()-]{1,80}["']|[\w-]{2,64})"""
                    rf"""[ \t]{{0,8}}[:=][ \t]{{0,8}}(?P<value>{STRING}|[^\s"'{{}}[\],;|]{{1,1024}})""")
COLUMN = label(r"id|№|код|название|наименование|примечание|комментарий|фио|сотрудник|гражданство|"
               r"показатель|значение|дата|статус|контактный телефон|электронная почта")
KEYS = [label("|".join(fields.KEYS.values())), label(fields.PAY), label(organizations.WORK_KEY),
        label(organizations.NAME_KEY), label("cookie|set-cookie|заголовок cookie"),
        finance.TAX, finance.REGISTRY, finance.PENSION, finance.IBAN_KEY, finance.CARD, finance.EXPIRY,
        identity.BIRTH, identity.ISSUER, identity.ZIP, identity.PLACE_KEY, network.TEL,
        *identity.DOCUMENT_KEYS, identity.PLATE_KEY, finance.TAX_EXT, finance.REGISTRY_EXT,
        *(key for _, key, _ in finance.FIELDS + identity.FIELDS), OTHER, SERVICE]
NAMES = {name.lower().replace("_", " ") for name in CLASSES}
PREFIX = re.compile(r"^(?:employer|employee|customer|client|company|user|supplier|partner|bank|vehicle|card) ")


def header(value):
    if len(value) > 80:
        return ""
    name = value.strip(" \"'`:№.")
    name = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", name).replace("_", " ").lower()
    if not name:
        return ""
    if name in NAMES or any(rx.fullmatch(name) for rx in KEYS):
        return name
    if PREFIX.match(name):
        return header(PREFIX.sub("", name))
    return ""


def split(text, a, b, sep):
    row = []
    for m in SEPARATORS[sep].finditer(text, a, b):
        if m[0][0] not in "\"'":
            row.append(cell(text, a, m.start()))
            a = m.end()
    row.append(cell(text, a, b))
    if sep == r"\|":
        if not row[-1].value:
            row.pop()
        if row and not row[0].value:
            row.pop(0)
    return row


def pairs(keys, row):
    if len(keys) == len(row):
        for key, item in zip(keys, row):
            if key and item.value:
                yield key, item


def sql(text):
    for m in INSERT.finditer(text):
        keys = [header(c.value) for c in split(text, *m.span(1), ",")]
        pos = m.end()
        while values := TUPLE.match(text, pos):
            yield from pairs(keys, split(text, *values.span(1), ","))
            pos = values.end()


def tables(text, lines):
    keys = []
    sep = None
    form_sep = None
    for i, line in enumerate(lines):
        a, value = line.start, line.value
        b = a + len(value)
        if not value:
            sep = form_sep = None
            continue
        if sep:
            row = split(text, a, b, sep)
            if len(row) == len(keys):
                if not re.fullmatch(r"[\s|:-]+", value):
                    yield from pairs(keys, row)
                continue
            sep = None
        for delimiter, rx in (("|", r"\|"), ("\t", r"\t"), (";", ";"), (",", ","), ("  ", " {2,}")):
            if delimiter not in value:
                continue
            row = split(text, a, b, rx)
            if len(row) < 2:
                continue
            keys = [header(c.value) for c in row]
            if len(row) == 2 and row[1].value.lower() in {"значение", "value"}:
                form_sep = rx
                break
            if not any(keys):
                continue
            if len(row) == 2 and keys[0] and not keys[1]:
                # Вертикальная форма «ключ | значение» или первая строка таблицы.
                following = lines[i+1].value if i+1 < len(lines) else ""
                first = following.lstrip("| ").split(delimiter, 1)[0]
                if form_sep == rx or delimiter not in following or header(first):
                    yield keys[0], row[1]
                    break
            if all(not c.value or re.fullmatch(r"[\w /№().#`'\"-]{1,80}", c.value) for c in row):
                sep = rx
                for key, item in zip(keys, row):
                    if key:
                        yield None, item
            break


NOTE = re.compile(r"(?:по|без|из) [\w.-]{1,14}|\w+ код|\d{1,2} (?:цифр\w*|символ\w*)|дд[./-]мм[./-]г{2,4}", re.I)


def form_value(key, lines):
    """В форме с колонкой примечаний не включаем короткие пояснения в значение."""
    candidates = []
    for line in lines:
        value = line.value
        if not value or value.endswith(":") or len(value) > 180:
            break
        candidates.append(line)
    parts = []
    for line in candidates:
        value = line.value
        short = len(value) <= 14 and value.istitle() and value.isalpha()
        if len(candidates) > 1 and (NOTE.fullmatch(value) or (short and any(
                c.value[0].isdigit() or len(c.value) > 16 for c in candidates))):
            yield None, line
        else:
            parts.append(line)
    if parts:
        yield key, Cell(parts[0].start, parts[0].value, tuple(parts[1:]))


def vertical(lines):
    # После извлечения PDF каждая ячейка может оказаться отдельной строкой.
    # Серия подписей с двоеточием относится к одной колонке значений.
    annotated = any(c.value.lower() in {"примечание", "комментарий"} for c in lines[:15])
    i = 0
    while i < len(lines):
        start = i
        keys = []
        while i < len(lines):
            value = lines[i].value
            if keys and value.endswith(":") != lines[start].value.endswith(":"):
                break
            name = header(value)
            if not name and not COLUMN.fullmatch(value):
                break
            keys.append(name)
            i += 1
        if not keys:
            i += 1
            continue
        if not any(keys):
            continue
        if len(keys) > 1:
            for c in lines[start:i]:
                yield None, c
        if annotated and len(keys) == 1 and keys[0] and lines[start].value.endswith(":"):
            yield from form_value(keys[0], lines[i:i+6])
        elif len(keys) == 1 or any(c.value.endswith(":") for c in lines[start:i]):
            yield from pairs(keys, lines[i:i+len(keys)])
        else:
            while i + len(keys) <= len(lines):
                row = lines[i:i+len(keys)]
                if any(not c.value or ":" in c.value or len(c.value) > 120 for c in row):
                    break
                yield from pairs(keys, row)
                i += len(keys)


def assignments(line):
    fields_in_line = list(ASSIGN.finditer(line.value))
    names = [m["key"].strip("\"'").lower() for m in fields_in_line]
    # Сокращения в журналах имеют смысл только в составе записи документа.
    aliases = {}
    if "series" in names and any(identity.ISSUER.fullmatch(k) and identity.AUTHORITY.search(m["value"])
                                 for k, m in zip(names, fields_in_line)):
        aliases = {"series": "passport series", "num": "passport number",
                   "number": "passport number", "code": "division code"}
    for i, m in enumerate(fields_in_line):
        key = aliases.get(names[i]) or header(m["key"])
        # Не обрезаем составное значение без кавычек до первого слова.
        end = fields_in_line[i+1].start() if i+1 < len(names) else len(line.value)
        if key and (m["value"][0] in "\"'" or not line.value[m.end():end].strip(" ,;}\t")):
            yield key, Cell(line.start + m.start("value"), m["value"])


def right_labels(text, line):
    value = line.value
    previous = 0
    for m in RIGHT.finditer(value):
        name = m["key"].strip()
        if not name or name.startswith(('"', "'")):
            continue
        key = header(name.removesuffix(")"))
        if not key or m.start() <= previous:
            continue
        start = previous
        for sep in (";", "|", "\t", ": "):
            pos = value.rfind(sep, previous, m.start())
            if pos >= 0:
                start = max(start, pos + len(sep))
        yield key, cell(text, line.start+start, line.start+m.start())
        previous = m.end("key")+1


def bindings(text):
    """Связываем подпись и значение, сохраняя исходные позиции даже в таблице и SQL."""
    yield from sql(text)
    lines = [cell(text, m.start(), m.end()) for m in re.finditer(r"^[^\n]*", text, re.M)]
    if len(lines) > 1:
        yield from vertical(lines)
    yield from tables(text, lines)
    for line in lines:
        yield from assignments(line)
        yield from right_labels(text, line)

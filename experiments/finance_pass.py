"""Локальный опыт с дополнительным поиском реквизитов. Основная программа его не вызывает."""

import re
from collections.abc import Collection, Mapping

from pii.contracts import Span
from pii.rules.core import NORMALIZE, OTHER, SERVICE
from pii.rules.finance import FIELDS, inn, ogrn


_LABELS = {
    "БИК": r"бик(?: банка)?(?: */ *swift)?|bik|bic",
    "ОГРН": r"огрн(?: организации| компании| банка| поставщика| контрагента)?|ogrn",
    "ИНН": r"инн(?: банка */ *кпп|(?: */ *кпп)?(?: банка| организации| компании| получателя| плательщика| фл| юл)?)|inn",
}
_NUMBERS = {
    "БИК": re.compile(r"[012](?:[0-9](?:[ -]?[0-9]{2}){2}[ -]?|[0-9]{2}[ -][0-9]{3}[ -])[0-9]{3}"),
    "ОГРН": re.compile(r"[15](?:[0-9]{12}| [0-9]{2} [0-9]{2} [0-9]{7} [0-9])"),
    "ИНН": re.compile(r"[0-9]{4}[ .-]?(?:[0-9]{8}|[0-9]{6}|[0-9]{4}[ .-][0-9]{4})"),
}
_TYPES = {"БИК", "ОГРН", "ИНН_ЮЛ", "ИНН_ФЛ"}
# Не принимать начало длинного номера, в том числе при пробеле перед следующей цифрой.
_CONTINUED = re.compile(r"\w| *(?:[.\-:+] *)?\d|[.\-]\w|,\d")
_SLASH = re.compile(r" */ *")
_NUMBERING = re.compile(r"^[0-9]{1,3}[.)] +(?=[^\W\d_])")
_MISSING = re.compile(r"уточняется|не указан[ао]?|отсутствует|нет|[-—]+", re.I)
_SECOND = {
    ("БИК", "swift"): next(rx for name, _, rx in FIELDS if name == "SWIFT"),
    ("ИНН", "кпп"): re.compile(r"[0-9]{4}[0-9A-Za-z]{2}[0-9]{3}"),
}


def _patterns(aliases):
    labels = _LABELS.copy()
    for kind, variants in aliases.items():
        if kind not in labels or isinstance(variants, str):
            raise ValueError("Ожидаются списки подписей для БИК, ОГРН или ИНН")
        for name in variants:
            # Подписи из эксперимента интерпретируем буквально.
            if not name.strip() or any(c in name for c in "|;\n\r\t"):
                raise ValueError("Подпись должна помещаться в одну ячейку")
            labels[kind] += "|" + re.escape(name.strip().translate(NORMALIZE))
    choices = "|".join(f"(?P<{kind}>{pattern})" for kind, pattern in labels.items())
    inline = r"(?<!\w)(?:" + choices + r")[ «»\":=№#\-]{1,10}(?=[0-9])"
    return re.compile(choices, re.I), re.compile(inline, re.I)


_DEFAULT = _patterns({})


def _candidate(text: str, start: int, label: re.Match, column: re.Match | None) -> Span | None:
    kind = label.lastgroup
    match = _NUMBERS[kind].match(text, start)
    if not match or _CONTINUED.match(text, match.end()):
        return None
    # Косая черта разделяет два реквизита только при совпадении подписи и формата пары.
    if slash := _SLASH.match(text, match.end()):
        partner = label[kind].partition("/")[2].strip().lower().partition(" ")[0]
        pattern = _SECOND.get((kind, partner))
        second = pattern and pattern.match(text, slash.end())
        if not second or _CONTINUED.match(text, second.end()) or _SLASH.match(text, second.end()):
            return None
    digits = [int(char) for char in match[0] if char.isdecimal()]
    if not any(digits):
        return None
    if kind == "ИНН":
        # Уточнение ФЛ или ЮЛ бывает в подписи ячейки, в шапке или сразу в обеих.
        caption = label[kind] + (" " + column[kind] if column else "")
        roles = re.findall(r"\b(фл|юл)\b", caption.lower())
        if any(len(digits) != (12 if role == "фл" else 10) for role in roles):
            return None
        if not inn(digits):
            return None
        kind = "ИНН_ФЛ" if len(digits) == 12 else "ИНН_ЮЛ"
    elif kind == "ОГРН" and not ogrn(digits):
        return None
    return Span(start, match.end(), kind, 0.97, "label:finance_pass")


def _positions(text, header, inline):
    columns = []
    delimiter = None
    offset = 0
    for line in text.splitlines(keepends=True):
        row = line.rstrip("\r\n")
        sep = delimiter if columns and delimiter in row else next((c for c in "|\t;" if c in row), None)
        cells = row.split(sep) if sep else [row]
        # Пустые ячейки сохраняют свой индекс. При разрыве таблицы забываем старую шапку.
        if not sep or sep != delimiter or len(cells) != len(columns):
            columns = []
        delimiter = sep
        names = [_NUMBERING.sub("", cell.strip(' :="№')) for cell in cells]
        labels = [header.fullmatch(name) for name in names]
        # При смене шапки цифра может стоять и в названии нового столбца.
        # Если в старых столбцах есть число или явная запись реквизита, это данные.
        fields = [name for name, key in zip(names, columns) if key and name and not _MISSING.fullmatch(name)]
        replaced = bool(fields) and all(
            name[0].isalpha() and not inline.search(name) for name in fields
        )
        if sep and (replaced or not any(d.isdigit() for name in names for d in name)):
            # Переносим шапку через явные пометки пропуска. Неизвестная строка ее сбрасывает.
            blocked = any(OTHER.fullmatch(n) or SERVICE.fullmatch(n) for n in names)
            if any(labels) or blocked:
                columns = labels
            elif not re.fullmatch(r"[ |:\t;-]+", row) and not (
                any(columns) and all(_MISSING.fullmatch(n) for n, key in zip(names, columns) if key)
            ):
                columns = []
        else:
            pos = offset
            for i, cell in enumerate(cells):
                label = columns[i] if columns else (labels[i - 1] if i else None)
                if label:
                    yield pos + len(cell) - len(cell.lstrip()), label, None
                for found in inline.finditer(cell):
                    # Внутренняя подпись не отменяет запрет или другой тип в шапке.
                    if columns and (not label or label.lastgroup != found.lastgroup):
                        continue
                    # У записи «КПП / ИНН» первый номер не относится к ИНН.
                    before = found.start()
                    while before and cell[before - 1] == " ":
                        before -= 1
                    if not before or cell[before - 1] != "/":
                        yield pos + found.end(), found, label if columns else None
                pos += len(cell) + 1
        offset += len(line)


def supplement(text: str, existing: list[Span], *, types: Collection[str] | None = None,
               aliases: Mapping[str, Collection[str]] | None = None) -> list[Span]:
    """Вернуть только добавки. Пустой types отключает опыт, «ИНН» включает обе длины.

    Пример вызова с дополнительной подписью:
    supplement(text, existing, types={"ИНН"}, aliases={"ИНН": ["Налоговый номер"]})
    """
    allowed = _TYPES if types is None else set(types)
    if not allowed:
        return []
    if "ИНН" in allowed:
        allowed = (allowed - {"ИНН"}) | {"ИНН_ФЛ", "ИНН_ЮЛ"}
    if not allowed <= _TYPES:
        raise ValueError("Неизвестный тип реквизита")
    patterns = _patterns(aliases) if aliases else _DEFAULT
    # Односимвольные замены сохраняют исходные координаты.
    text = text.translate(NORMALIZE)
    occupied = bytearray(len(text))
    for span in existing:
        if not 0 <= span.start < span.end <= len(text):
            raise ValueError("Интервал выходит за пределы исходного текста")
        occupied[span.start:span.end] = bytes([1]) * (span.end - span.start)
    added = []
    for start, label, column in _positions(text, *patterns):
        span = _candidate(text, start, label, column)
        if span and span.type in allowed and not any(occupied[start:span.end]):
            occupied[start:span.end] = bytes([1]) * (span.end - start)
            added.append(span)
    return added

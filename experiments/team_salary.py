"""Проверка ячейки под зарплатным заголовком по методу из PR №1."""

import re

from experiments import pay_pass
from pii.contracts import Span
from pii.rules.core import CONFIDENCE, NORMALIZE


def apply(text: str, found: list[Span]) -> list[Span]:
    """Дополняем готовый ответ только целыми суммами в подтвержденной колонке."""
    if not any(sep in text for sep in ("|", "\t", ";")):
        return found
    additions = []
    columns = set()
    layout = None
    offset = 0
    for line in text.translate(NORMALIZE).splitlines(keepends=True):
        start = offset
        offset += len(line)
        sep = next((s for s in ("|", "\t", ";") if s in line), None)
        if sep is None:
            columns = set()
            continue

        cells = line.rstrip("\r\n").split(sep)
        values = [c.strip() for c in cells]
        # Название столбца важнее числа в соседней ячейке шапки (например, года).
        roles = [pay_pass._role(v) if len(v) <= 120 else None for v in values]
        if any(roles):
            layout = sep, len(cells)
            columns = {i for i, role in enumerate(roles)
                       if role == "salary" and pay_pass._SUFFIX.search(values[i])}
            continue
        if layout != (sep, len(cells)):
            columns = set()
        if not columns:
            continue

        # Пустая ячейка сохраняет шапку. Незнакомый текст может начать другую таблицу.
        row = []
        for i, raw in enumerate(cells):
            a = start + len(raw) - len(raw.lstrip())
            start += len(raw) + 1
            value = values[i]
            if i not in columns or value.lower() in {"", "уточняется", "нет", "не указан", "н/д"}:
                continue
            if re.fullmatch(r":?-+:?", value):
                continue
            if not (pay_pass._NUMBER.fullmatch(value) or pay_pass._MONEY.fullmatch(value)):
                columns.clear()
                break
            row.append(Span(a, a + len(value), "ЗАРПЛАТА", CONFIDENCE[4], "label:pay-column"))
        else:
            additions.extend(row)

    return pay_pass._merge(text, sorted(found, key=lambda s: s.start), additions)

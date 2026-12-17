"""Правила поиска окладов для сравнения в run.py."""

import re

from pii.rules import RuleDetector
from pii.rules.fields import SALARY

RULES = RuleDetector()
MONEY = re.compile(r'(?<!\w)(?:\d{1,3}(?:[ \u00a0\u202f]\d{3})+|\d+)(?:[,.]\d+)?(?:[ \u00a0\u202f]*(?:руб\w*\.?|₽|р\.|RUB|USD|EUR|€|\$))?(?!\w)', re.I)
UNIT = re.compile(r'руб|₽|р\.|RUB|USD|EUR|€|\$', re.I)
LABEL = re.compile(r'\b(?:оклад\w*|зарплат\w*|заработн\w*\s+плат\w*|salary)\b', re.I)
STOP = re.compile(r'[.;!?\n|\t]|\d|\b(?:цен\w*|стоимост\w*|штраф\w*|ндс|преми\w*|не указан\w*)\b', re.I)


def nearest(text, size, barriers):
    """Проверяем, как меняется выбор при увеличении расстояния до подписи."""
    found = set()
    for amount in MONEY.finditer(text):
        if not UNIT.search(amount[0]):
            continue
        left = text[:amount.start()]
        labels = list(LABEL.finditer(left))
        if not labels:
            continue
        gap = left[labels[-1].end():]
        if len(re.findall(r'\w+', gap)) <= size and not (barriers and STOP.search(gap)):
            found.add(amount.span())
    return found


def columns(text):
    """Учебный вариант для прямоугольной таблицы с одной строкой заголовков."""
    if '|' not in text:
        return nearest(text, 10, True)
    lines = text.splitlines(keepends=True)
    header = lines[0].split('|')
    found = set()
    offset = len(lines[0])
    for line in lines[1:]:
        cells = line.split('|')
        if len(cells) == len(header):
            pos = offset
            for key, cell in zip(header, cells):
                if LABEL.search(key):
                    for m in MONEY.finditer(cell):
                        if UNIT.search(key) or UNIT.search(m[0]):
                            found.add((pos + m.start(), pos + m.end()))
                pos += len(cell) + 1
        offset += len(line)
    return found


def parse(marked):
    want = set()
    marked = marked.replace(r'\n', '\n')
    text, *parts = marked.split('[[')
    for part in parts:
        value, sep, tail = part.partition(']]')
        if not sep or not value:
            raise ValueError('Проверьте разметку квадратными скобками')
        want.add((len(text), len(text) + len(value)))
        text += value + tail
    if ']]' in text or not text.strip():
        raise ValueError('Пустой текст или лишние скобки')
    return text, want


def salary_cell(text, original):
    """Добавляем целое поле под заголовком зарплаты с единицей измерения."""
    result = set(original)
    if "|" not in text:
        return result
    rows = text.splitlines(keepends=True)
    titles = rows[0].split("|")
    offset = len(rows[0])
    for row in rows[1:]:
        cells = row.split("|")
        if len(cells) == len(titles):
            pos = offset
            for key, cell in zip(titles, cells):
                value = cell.strip()
                left = pos + len(cell) - len(cell.lstrip())
                right = left + len(value)
                if (LABEL.search(key) and UNIT.search(key)
                        and SALARY.fullmatch("Оклад: " + value)
                        and not any(l < right and r > left for l, r in result)):
                    result.add((left, right))
                pos += len(cell) + 1
        offset += len(row)
    return result

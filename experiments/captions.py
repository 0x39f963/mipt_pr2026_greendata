"""Н4. Словарь подписей только из обучающей части текущего разбиения."""

import re
from collections import Counter, defaultdict

from pii.labels import CLASSES
from pii.rules.cells import classify, empty
from pii.rules.finance import inn

# Делим на слова только подпись. Индексы значений всегда в исходном тексте.
_WORD = r"[^\W\d_][^\W_]{0,31}"
_KEY = re.compile(
    rf"(?<!\w)(?P<key>{_WORD}(?:[ _\-]{{1,4}}{_WORD}){{0,3}})"
    r"""["'»]? *(?:[:=]|[–—]|(?<= )-(?= )|\t) *"""
)
_TOKEN = re.compile(_WORD)
_STOP = re.compile(r"[\r\n\t;|{}]|,(?!\d)|[.!?](?=\s|$)")
_QUOTES = {'"': '"', "'": "'", '«': '»', '“': '”'}


def _endpoints(text, start):
    # Пустая строка и неясная правая граница остаются в знаменателе.
    limit = min(len(text), start + 161)
    quote = _QUOTES.get(text[start:start + 1])
    if quote:
        end = text.find(quote, start + 1, limit)
        if end < 0 or re.search(r"[\r\n]", text[start:end]):
            return start, start
        return start + 1, end
    stop = _STOP.search(text, start, limit)
    if not stop and limit < len(text):
        return start, start
    end = stop.start() if stop else limit
    value = text[start:end].rstrip()
    # При двух полях подряд без пунктуации не захватываем соседнюю подпись.
    if _KEY.search(value) or len(value) > 160:
        return start, start
    return start, start + len(value)


def _fields(text):
    for match in _KEY.finditer(text):
        tokens = list(_TOKEN.finditer(text, *match.span("key")))
        words = tuple(t[0].casefold().replace("ё", "е") for t in tokens)
        start, end = _endpoints(text, match.end())
        for i, token in enumerate(tokens):
            key = words[i:]
            if sum(map(len, key)) >= 3:
                yield key, token.start(), start, end


def _deduplicate(rows):
    # Точные копии не меняют частот. При конфликте разметки оставляем
    # только согласованные метки, при конфликте групп не засчитываем группу.
    unique = {}
    for text, gold, group in rows:
        if text in unique:
            previous, old_group = unique[text]
            gold = set(previous).intersection(gold)
            if group != old_group:
                group = None
        unique[text] = gold, group
    for index, (text, (gold, group)) in enumerate(unique.items()):
        yield index, text, gold, group


def fit(rows, *, require_sources=False):
    """Строковые группы годятся только для пилота. Строгий режим требует (источник, семейство)."""
    rows = list(rows)
    # Две строки с разными идентификаторами семейств не подтверждают два источника.
    pilot = not require_sources and all(isinstance(group, str) for _, _, group in rows)
    if not pilot and not all(isinstance(g, tuple) and len(g) == 2 and all(g) for _, _, g in rows):
        return {}
    totals = Counter()
    hits = Counter()
    documents = defaultdict(set)
    families = defaultdict(set)
    sources = defaultdict(set)
    for document, text, gold, group in _deduplicate(rows):
        source, family = group if isinstance(group, tuple) else (None, group)
        labels = {(a, b): kind for a, b, kind in gold if kind in CLASSES and a < b}
        for key, left, start, end in _fields(text):
            # Все появления, в том числе без разметки, другого типа и с неверной границей.
            totals[key] += 1
            kind = labels.get((start, end))
            if not kind or any(a < start and left < b for a, b, _ in gold):
                continue
            pair = key, kind
            hits[pair] += 1
            documents[pair].add(document)
            if family:
                families[pair].add(family)
            if source:
                sources[pair].add(source)

    return {key: kind for (key, kind), count in hits.items()
            if len(documents[key, kind]) >= 5 and count * 100 >= 95 * totals[key]
            and len(families[key, kind]) >= 2
            and (pilot or len(sources[key, kind]) >= 2)}


def propose(text, existing, model):
    """Вернуть только новые интервалы [start, end) с типом GreenData."""
    added = []
    if not model:
        return added
    occupied = list(existing)
    for key, left, start, end in _fields(text):
        kind = model.get(key)
        if not kind or start == end:
            continue
        # Подпись тоже не должна оказаться внутри найденного значения.
        if any(a < end and left < b for a, b, _ in occupied):
            continue
        value = text[start:end]
        if empty(value) or classify(kind, value) != kind:
            continue
        # Выученная подпись может обозначать другой номер такой же длины.
        if kind in {"ИНН_ФЛ", "ИНН_ЮЛ"}:
            digits = [int(c) for c in value if c.isdecimal()]
            if len(digits) != (12 if kind == "ИНН_ФЛ" else 10) or not inn(digits):
                continue
        added.append((start, end, kind))
        occupied.append(added[-1])
    return added

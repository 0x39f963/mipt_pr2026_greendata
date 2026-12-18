"""Н4. Словарь подписей только из обучающей части текущего разбиения."""

import re
from collections import Counter, defaultdict

from pii.labels import CLASSES
from pii.rules.cells import classify, empty
from pii.rules import finance
from pii.rules.core import NON_BANK_CODE, NORMALIZE, SMS
from pii.rules.fields import ISO_CODES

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


def _fields(text, *, suffixes=True):
    text = text.translate(NORMALIZE)
    for match in _KEY.finditer(text):
        tokens = list(_TOKEN.finditer(text, *match.span("key")))
        words = tuple(t[0].casefold().replace("ё", "е") for t in tokens)
        start, end = _endpoints(text, match.end())
        for i, token in enumerate(tokens):
            key = words[i:]
            if sum(map(len, key)) >= 3:
                yield key, token.start(), start, end
            if not suffixes:
                break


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


_CHECKS = {"ИНН_ФЛ": (12, finance.inn), "ИНН_ЮЛ": (10, finance.inn), "СНИЛС": (11, finance.snils),
           "ОГРН": (13, finance.ogrn)}
_NEGATIVE = re.compile(r"\b(?:не|нет|отмен\w*|вместо|пример|образец|ошиб\w*|заказ\w*|достав\w*)\b", re.I)


def _valid(kind, value, text, start, end):
    if empty(value) or classify(kind, value) != kind:
        return False
    if kind in _CHECKS or kind == "КАРТА_PAN":
        digits = [int(c) for c in value if c.isdecimal()]
        if kind == "КАРТА_PAN":
            return 13 <= len(digits) <= 19 and len(set(digits)) > 1 and finance.luhn(digits)
        size, check = _CHECKS[kind]
        return len(digits) == size and check(digits)
    if kind == "IBAN":
        compact = re.sub("[ -]", "", value).upper()
        return (bool(re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]+", compact))
                and finance.LENGTHS.get(compact[:2]) == len(compact) and finance.iban(compact))
    if kind == "SWIFT":
        return bool(re.fullmatch(r"[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?", value) and value[4:6] in ISO_CODES)
    if kind in {"КАРТА_PIN", "КАРТА_CVV"}:
        return not (NON_BANK_CODE.search(text[max(0, start-60):end+30]) or SMS.match(text, end))
    return True


def propose(text, existing, model):
    """Проверяем только полную подпись. Укороченный хвост не обходит отказ."""
    if not model:
        return []
    text = text.translate(NORMALIZE)
    occupied = list(existing)
    added = []
    for key, left, start, end in _fields(text, suffixes=False):
        kind = model.get(key)
        if not kind or start == end or _NEGATIVE.search(text[left:start]):
            continue
        if any(a < end and left < b for a, b, _ in occupied):
            continue
        if _valid(kind, text[start:end], text, start, end):
            added.append((start, end, kind))
            occupied.append(added[-1])
    return added

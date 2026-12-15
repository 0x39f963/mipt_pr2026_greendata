"""Уточнение географических меток правил и моделей в координатах исходного текста."""

import re
from bisect import bisect_left
from dataclasses import replace

from pii.rules.core import OTHER
from pii.rules.fields import NON_COUNTRY

CURRENCY = re.compile(r"(?:RUB|RUR|USD|EUR|CNY|GBP|JPY|CHF|KZT|BYN|руб\.?|₽)", re.I)
CITY_PREFIX = re.compile(r"\bг\.[ \t\xa0]*$", re.I)
ADDRESS = re.compile(
    r"\b(?:адрес\w*|address|прописка|регистрация|ул\.|улица|проспект|пр-т|пер\.|переулок|"
    r"шоссе|набережная|street|road|avenue|\b\d{6}\b|(?:д\.|дом|кв\.) *\d)", re.I)
HOUSE = re.compile(r"\b(?:д *\.|дом|кв *\.|квартира) *\d", re.I)
LOCATION = re.compile(
    r"\b(?:живу|жив[её]м|жив[её]т|встреча|встретимся|поездка|еду|нахожусь|работаю|отдыхал[аи]?) +в +$|"
    r"\b(?:локация|местоположение) *[:=] *$", re.I)
CITY_FIELD = re.compile(r"\bгород(?: / насел[её]нный пункт)?\s*[:=]\s*$", re.I)
REGION = re.compile(r"\b(?:область|край|район[ае]?|республика)\b", re.I)


def country(text, span):
    a, b = span.start, span.end
    value = text[a:b]
    if CURRENCY.fullmatch(value) or re.search(r"\d", value) or not re.search(r"[^\W\d_]", value):
        return False
    if re.search(r"\w[-./]?\Z", text[max(0, a-2):a]) or re.match(r"[-./]?\w", text[b:b+2]):
        return False
    left = text[max(0, a-60):a]
    return not (OTHER.search(left) or NON_COUNTRY.search(left))


def geography(text, spans):
    streets = sorted(s.start for s in spans if s.type == "УЛИЦА")
    countries = {s for s in spans if s.type == "СТРАНА" and country(text, s)}
    country_ends = {s.end for s in countries}
    for s in spans:
        if s.type == "СТРАНА" and s not in countries:
            continue
        if s.type not in {"ГОРОД", "ДОМ_КВАРТИРА"}:
            yield s
            continue

        # Улица и номер дома могут быть в соседних строках формы.
        before = text[max(0, s.start-90):s.start]
        left = re.split(r"[;|\n!?]", before)[-1]
        right = re.split(r"[;|\n!?]", text[s.end:s.end+90])[0]
        street = bisect_left(streets, s.start-90)
        address = (street < len(streets) and streets[street] < s.end+90
                   or ADDRESS.search(left) or ADDRESS.search(right))
        value = text[s.start:s.end]
        if s.type == "ДОМ_КВАРТИРА":
            if not any(c.isdigit() for c in value) or not (address or HOUSE.search(value)):
                continue
        else:
            if re.search(r"\w\Z", before) or re.match(r"\w", right):
                continue
            prefix = CITY_PREFIX.search(left)
            if prefix:
                s = replace(s, start=s.start-len(prefix[0]))
                before = before[:-len(prefix[0])]
            # Перечисление страны и города через запятую — часть адреса.
            country_end = s.start - (len(before) - len(before.rstrip(" \t\xa0,")))
            address = address or (before.rstrip(" \t\xa0").endswith(",") and country_end in country_ends)
            # Без явного контекста оставляем классификацию модели.
            location = (prefix or re.match(r"г\.", value, re.I) or LOCATION.search(left)
                        or (s.start < 90 and not before.strip() and not text[s.end:].strip()))
            if location and not (address or CITY_FIELD.search(before) or REGION.search(left.rsplit("=", 1)[-1])):
                s = replace(s, type="МЕСТОПОЛОЖЕНИЕ")
        yield s

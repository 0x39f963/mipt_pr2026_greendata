"""Вход в поиск по правилам. Работает без моделей и без загрузки весов."""

import re

from pii.contracts import Span

from . import doc_series, fields, finance, identity, layout, network, organizations, wrapped
from . import formats
from .core import ALLOW_EMAIL, ALLOW_PHONE, BLOCK_ALL, Matches, OTHER, SERVICE, SMS_KEY


def scan(matches):
    """Ищем в одном фрагменте. Все правила записывают находки в общий Matches."""
    for module in (fields, finance, identity, network, organizations):
        module.detect(matches)


def continuation(kind, value):
    if kind == "ПАСПОРТ_КЕМ_ВЫДАН":
        return value.isupper() and " " in value
    if kind in {"МЕСТО_РОЖДЕНИЯ", "ДОЛЖНОСТЬ", "ОТРАСЛЬ"}:
        return value[0].islower() and not re.search(r"[:;|=]", value)
    if kind == "ТОКЕН":
        return bool(fields.TOKEN.fullmatch(value) and any(c.isdigit() for c in value))
    return False


class RuleDetector:
    """Разбираем поля и весь текст, затем выбираем непересекающиеся находки."""

    def detect(self, text: str) -> list[Span]:
        # Находки страницы (поля анкеты, номера по геометрии) добавляются позже, в pipeline.
        protected = [*(getattr(text, "form_candidates", None) or ()), *(getattr(text, "number_candidates", None) or ())]
        if cells := getattr(text, "cells", None):
            # Извлечённая колонка подписей не должна связываться с колонтитулом.
            chars = list(text)
            for kind, parts in cells:
                if kind is None:
                    for a, b in parts:
                        if not text[a:b].endswith(":"):
                            chars[a:b] = " " * (b-a)
            text = "".join(chars)
        matches = Matches(text)
        # Для непрямой подписи применяем те же правила, что для «ключ: значение».
        # В ответ переносим только интервалы из значения в исходных координатах.
        for key, item in layout.bindings(matches.text):
            if key is None or OTHER.fullmatch(key) or SERVICE.fullmatch(key):
                code = BLOCK_ALL
                if key and OTHER.fullmatch(key):
                    code = ALLOW_EMAIL
                elif key and SMS_KEY.fullmatch(key):
                    code = ALLOW_PHONE
                matches.exclude(item.start, item.start + len(item.value), code)
                continue
            # После разделителя может начинаться самостоятельное поле. Его
            # собственную подпись разберёт общий проход по исходному тексту.
            nested = re.match(r"([\w -]{2,50})[:=]", item.value)
            if nested and layout.header(nested[1]):
                continue
            prefix = key + ": "
            local = Matches(prefix + text[item.start:item.start + len(item.value)])
            scan(local)
            # Временная подпись меняет длину строки. Возвращаем индексы исходного значения.
            offset = item.start - len(prefix)
            for rank, s in local.items:
                if s.start >= len(prefix) and rank >= 3:
                    matches.add(s.type, (s.start+offset, s.end+offset), 4)
                    if s.start == len(prefix) and s.end == len(local.text):
                        for part in item.continuation:
                            if not continuation(s.type, part.value):
                                break
                            matches.add(s.type, (part.start, part.start+len(part.value)), 4)
        # При равном весе явная колонка важнее случайного соседства в тексте.
        scan(matches)
        wrapped.detect(matches)
        # Серия и номер по отдельной подписи — только на месте, не занятом другими правилами.
        doc_series.detect(matches, protected)
        # Новые записи значений занимают только место, свободное от прежних правил.
        return formats.extend(matches, matches.result())

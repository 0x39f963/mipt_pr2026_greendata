"""Вход в поиск по правилам. Работает без моделей и без загрузки весов."""

import re

from pii.contracts import Span

from . import crypto, fields, finance, identity, layout, network, organizations, wrapped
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
        return with_wallets(matches)


# Слабые находки правил по одной форме строки, которые проверенный криптоадрес может заменить.
WALLET_RIVALS = {"ТОКЕН", "ПАРОЛЬ", "ЛОГИН", "ЭСП", "VIN"}


def with_wallets(matches):
    """Криптоадрес занимает только свободное место.

    Подписанные (label) и проверенные (check) находки других правил сохраняются. Адрес с верной
    суммой заменяет лишь находку токена, пароля или логина, взятую по одной форме строки.
    """
    found = matches.result()
    wallets = [s for s in crypto.find(matches.text)
               if not (matches.excluded[s.start] and matches.excluded[s.end-1])]
    wallets = crypto.yield_to(matches.text, wallets, found)
    if not wallets:
        return found
    checked = [w for w in wallets if w.source == crypto.CHECKED]
    kept = [s for s in found if not (s.type in WALLET_RIVALS and s.source == "format"
                                     and any(s.start < w.end and w.start < s.end for w in checked))]
    free = [w for w in wallets if not any(w.start < s.end and s.start < w.end for s in kept)]
    return sorted(kept + free, key=lambda s: s.start)

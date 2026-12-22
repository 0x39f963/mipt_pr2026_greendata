"""Сборка находок разных детекторов в непересекающийся ответ и перенос на страницу."""

from __future__ import annotations

import os
import sys
from bisect import bisect_right
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Iterable, Sequence

from pii.contracts import Box, Detector, Page, ResourceLoadError, Span
from pii.role_filters import prefer_licence
from pii.rules.cells import candidates
from pii.rules.crypto import place_wallets
from pii.rules.scope import contextualize, extend_address, without_captions


# Уверенности правил и моделей несопоставимы, поэтому сначала сравнивается основание находки.
# source детектора: "label:..." подпись рядом, "check:..." контрольная сумма, "format:..." форма,
# "model:..." модель. Неизвестное основание приравнено к модели.
SOURCE_WEIGHT = {"label": 4.0, "check": 3.0, "format": 2.0, "model": 1.0}

# Внешнее значение, внутри которого другие типы отдельно не размечаются.
CONTAINERS = {
    "URL": None,  # None: любой тип
    "EMAIL": None,
    "COOKIE": None,
    "ПАСПОРТ_КЕМ_ВЫДАН": {"ГОРОД", "МЕСТОПОЛОЖЕНИЕ", "СТРАНА", "УЛИЦА", "ОРГАНИЗАЦИЯ"},
    "МЕСТО_РОЖДЕНИЯ": {"ГОРОД", "МЕСТОПОЛОЖЕНИЕ", "СТРАНА"},
    "ОРГАНИЗАЦИЯ": {"ФАМИЛИЯ", "ИМЯ", "ОТЧЕСТВО", "ГОРОД", "МЕСТОПОЛОЖЕНИЕ", "СТРАНА", "ОТРАСЛЬ"},
    "БАНК": {"ФАМИЛИЯ", "ИМЯ", "ОТЧЕСТВО", "ГОРОД", "МЕСТОПОЛОЖЕНИЕ", "СТРАНА", "ОРГАНИЗАЦИЯ", "ОТРАСЛЬ"},
}


def weight(s: Span) -> float:
    return SOURCE_WEIGHT.get(s.source.split(":", 1)[0], 1.0) + s.confidence


def _inside(s: Span, o: Span) -> bool:
    """Находка s отдельно не размечается, пока внешняя находка o остается в ответе."""
    if o.type not in CONTAINERS or not (o.start <= s.start and s.end <= o.end):
        return False
    if (o.start, o.end) == (s.start, s.end):
        return o.type == "EMAIL" and s.type == "ЛОГИН"  # почта в поле логина это почта
    inner = CONTAINERS[o.type]
    return inner is None or s.type in inner


def resolve(spans: Iterable[Span]) -> list[Span]:
    """Непересекающийся набор с наибольшим суммарным весом.

    Две уверенные соседние находки важнее одной слабой, которая накрывает обе.
    """
    unique = sorted(set(spans), key=lambda s: (s.end, s.start, s.type, s.source, s.confidence))
    unique = prefer_licence(unique)
    outer = [s for s in unique if s.type in CONTAINERS]
    while True:
        visible = [s for s in unique if not any(_inside(s, o) for o in outer)]
        chosen = _best_set(visible)
        # Убираем только проигравших участников этого раунда. Вложенная
        # организация получит собственный шанс, если внешний банк не выбран.
        lost = set(outer).intersection(visible).difference(chosen)
        if not lost:
            return chosen
        outer = [o for o in outer if o not in lost]


def _best_set(items: Sequence[Span]) -> list[Span]:
    """Взвешенный выбор интервалов, items упорядочены по концу."""
    ends = [s.end for s in items]
    best = [0.0]  # лучший вес для первых i находок
    take: list[int | None] = []
    for i, s in enumerate(items):
        # best[j] учитывает только отрезки, закончившиеся до начала s. Соседние границы могут совпасть.
        j = bisect_right(ends, s.start, 0, i)
        with_s = best[j] + weight(s)
        if with_s > best[i]:
            best.append(with_s)
            take.append(j)
        else:
            best.append(best[i])
            take.append(None)
    out, i = [], len(items)
    while i > 0:
        j = take[i - 1]
        if j is None:
            i -= 1
        else:
            out.append(items[i - 1])
            i = j
    # Восстанавливаем решение от конца текста, возвращаем находки в порядке чтения.
    return out[::-1]


_detector_failures = ContextVar("detector_failures", default=None)


@contextmanager
def count_detector_failures(failures):
    """Отдельный счётчик на попытку. При повторе пакета учитываем только выданные ответы."""
    token = _detector_failures.set(0)
    try:
        yield
        count = _detector_failures.get()
        if count:
            failures["отказы детекторов"] += count
    finally:
        _detector_failures.reset(token)


def _safe(d: Detector, texts: Sequence[str]) -> list[list[Span]]:
    """Сбой детектора на одном тексте не должен лишать ответа остальные."""
    many = getattr(d, "detect_many", None)
    if many:
        try:
            batches = list(many(list(texts)))
            if len(batches) != len(texts):
                raise ValueError("число ответов не совпало с размером пакета")
            return batches
        except ResourceLoadError:
            raise
        except Exception as e:
            print(f"{type(d).__name__}: пакет обработан по одному, {type(e).__name__}", file=sys.stderr)
    out = []
    for t in texts:
        try:
            out.append(d.detect(t))
        except ResourceLoadError:
            raise
        except Exception as e:  # без текста: в журнал не должны попасть данные
            count = _detector_failures.get()
            if count is not None:
                _detector_failures.set(count + 1)
            print(f"{type(d).__name__}: текст пропущен, {type(e).__name__}", file=sys.stderr)
            out.append([])
    return out


def _collect(texts: Sequence[str], detectors: Sequence[Detector]) -> list[list[Span]]:
    """Пакетная обработка: модели с detect_many получают сразу все тексты."""
    found: list[list[Span]] = [[] for _ in texts]
    for d in detectors:
        for text, spans, extra in zip(texts, found, _safe(d, texts), strict=True):
            spans.extend(s for s in extra if s.end <= len(text))
    return found


def detect_many(texts: Sequence[str], detectors: Sequence[Detector]) -> list[list[Span]]:
    found = _collect(texts, detectors)
    # Криптоадрес ставится последним и только на свободное место.
    return [place_wallets(text, _finalize(text, spans)) for text, spans in zip(texts, found, strict=True)]


def detect_page(page: Page, detectors: Sequence[Detector]) -> list[Span]:
    raw, = _collect([page.text], detectors)
    selected = _finalize(page.text, raw)
    return page_fixes(page, extend_address(page, raw, selected))


def page_fixes(page: Page, selected: list[Span]) -> list[Span]:
    """Правки готового ответа, которые действуют только на страницах и только под переключателем."""
    from pii.pages import retype  # страничный пакет тянет чтение PDF, текстовому пути он не нужен

    if retype.enabled():
        selected = retype.registry_numbers(page.text, selected)
    return selected


def _finalize(text, spans):
    scoped = contextualize(text, spans)
    if cells := getattr(text, "cells", None):
        scoped = candidates(text, cells, scoped)
    if numbers := getattr(text, "number_candidates", None):
        # Связь по геометрии добавляет только пропуски. Исходные находки сохраняют приоритет.
        scoped = list(scoped)
        occupied = bytearray(len(text))
        for s in scoped:
            occupied[s.start:s.end] = b"\1" * (s.end-s.start)
        scoped.extend(s for s in numbers if not any(occupied[s.start:s.end]))
    if forms := getattr(text, "form_candidates", None):
        # Поля анкеты занимают только свободные места. Внутри значения допустимы
        # находки, которые resolve и так скрывает под внешним типом.
        scoped = list(scoped)
        for s in forms:
            inner = CONTAINERS.get(s.type) or ()
            # Орган выдачи, найденный правилом без подписи, внутри значения анкеты уступает ему место.
            # Готовые находки модели и подписанные значения анкета по-прежнему не вытесняет.
            part = [o for o in scoped if o.type == s.type == "ПАСПОРТ_КЕМ_ВЫДАН" and o.source == "format"
                    and (s.start <= o.start and o.end <= s.end and (o.start, o.end) != (s.start, s.end)
                         # Правило с того же начала ушло за конец поля на следующую строку.
                         or s.start == o.start and s.end < o.end and text[s.end:o.end].lstrip(" \t").startswith(("\r", "\n")))]
            if all(o in part or o.end <= s.start or s.end <= o.start
                   or (o.type in inner and s.start <= o.start and o.end <= s.end) for o in scoped):
                scoped = [o for o in scoped if o not in part]
                scoped.append(s)
    return resolve(without_captions(text, scoped))


def detect(text: str, detectors: Sequence[Detector]) -> list[Span]:
    return detect_many([text], detectors)[0]


def ocr_box_pad() -> tuple[float, float]:
    """PII_OCR_BOX_PAD="верх,низ" в долях высоты рамки строки из OCR; пусто или ошибка: без поправки."""
    raw = os.environ.get("PII_OCR_BOX_PAD", "").strip()
    if not raw:
        return 0.0, 0.0
    try:
        top, bottom = (float(x) for x in raw.split(","))
    except ValueError:
        return 0.0, 0.0
    if not (0 <= top <= 0.2 and 0 <= bottom <= 0.2):
        return 0.0, 0.0
    return top, bottom


def project(span: Span, page: Page) -> list[Box]:
    """Значение на нескольких строках дает отдельную рамку на каждую строку."""
    lines: dict[tuple[int, int], list] = {}
    for g in page.glyphs[span.start : span.end]:
        if g is not None:
            lines.setdefault((g.block_id, g.line_id), []).append(g)
    top, bottom = ocr_box_pad()
    out = []
    for glyphs in lines.values():
        boxes = [g.bbox for g in glyphs]
        x1, y1 = min(b[0] for b in boxes), min(b[1] for b in boxes)
        x2, y2 = max(b[2] for b in boxes), max(b[3] for b in boxes)
        # Рамки из OCR по замерам ниже эталона по метрикам шрифта. Символы
        # текстового слоя PDF и значения со смешанными источниками оставляем
        # как есть. На повёрнутой на 90/270° странице ось строки другая, там
        # поправку не измеряли и не применяем.
        if (top or bottom) and not page.axes_swapped and all(g.source == "ocr" for g in glyphs):
            h = y2 - y1
            y1, y2 = y1 - top * h, y2 + bottom * h
        x1, y1 = max(0.0, x1), max(0.0, y1)
        x2, y2 = min(float(page.width), x2), min(float(page.height), y2)
        if x1 < x2 and y1 < y2:
            out.append(Box((x1, y1, x2, y2), span.type, span.confidence))
    return out

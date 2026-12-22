"""Общие типы данных. Менять только по согласованию: на них опираются все модули."""

from __future__ import annotations

from dataclasses import dataclass, field
from math import isfinite
from typing import Iterator, Protocol

from pii.labels import CLASSES

BBox = tuple[float, float, float, float]  # x1, y1, x2, y2, начало в левом верхнем углу


@dataclass(frozen=True, slots=True)
class Span:
    """Находка в тексте: text[start:end], индексы Python str исходной строки."""

    start: int
    end: int
    type: str
    confidence: float
    source: str = ""  # основание находки, см. SOURCE_WEIGHT в pii.pipeline

    def __post_init__(self) -> None:
        if type(self.start) is not int or type(self.end) is not int:
            raise ValueError("границы должны быть целыми")
        if not 0 <= self.start < self.end:
            raise ValueError("пустой или отрицательный интервал")
        if self.type not in CLASSES:
            raise ValueError(f"неизвестный тип: {self.type}")
        if isinstance(self.confidence, bool) or not 0.0 <= self.confidence <= 1.0:
            raise ValueError("уверенность вне [0, 1]")


@dataclass(frozen=True, slots=True)
class Glyph:
    """Место одного символа. line_id это видимая строка внутри блока block_id."""

    bbox: BBox
    line_id: int
    block_id: int = 0
    source: str = ""  # "pdf" или "ocr"


@dataclass(slots=True)
class Page:
    """Страница. PDF: пиксели при 150 DPI, PNG и JPEG: пиксели исходного файла."""

    page: int  # нумерация с нуля
    width: int
    height: int
    text: str = ""
    glyphs: list[Glyph | None] = field(default_factory=list)  # по одному на символ text
    axes_swapped: bool = False  # после обратного поворота на 90/270° строки идут вдоль оси y

    def __post_init__(self) -> None:
        if type(self.page) is not int or self.page < 0:
            raise ValueError("номер страницы должен быть целым и начинаться с нуля")
        if len(self.glyphs) != len(self.text):
            raise ValueError("карта координат не совпадает с текстом")


@dataclass(frozen=True, slots=True)
class Box:
    """Рамка одной видимой строки значения."""

    bbox: BBox
    type: str
    confidence: float

    def __post_init__(self):
        x1, y1, x2, y2 = self.bbox
        if not (all(map(isfinite, self.bbox)) and 0 <= x1 < x2 and 0 <= y1 < y2):
            raise ValueError("рамка должна иметь положительную площадь")
        if self.type not in CLASSES or isinstance(self.confidence, bool) or not 0 <= self.confidence <= 1:
            raise ValueError("неверный тип или уверенность рамки")


class Detector(Protocol):
    """Ищет кандидатов. Пересечения разных детекторов решает pii.pipeline."""

    def detect(self, text: str) -> list[Span]: ...


class ResourceLoadError(RuntimeError):
    """Ошибка загрузки обязательной модели или ресурса без раскрытия текстов."""

    def __init__(self, resource: str, cause: Exception):
        self.resource = resource
        self.cause = cause
        self.public_message = f"ресурс «{resource}» не загружен ({type(cause).__name__})"
        super().__init__(self.public_message)


class PageReader(Protocol):
    """Читает файл постранично. Пустая страница тоже возвращается."""

    def read_pages(self, path: str) -> Iterator[Page]: ...

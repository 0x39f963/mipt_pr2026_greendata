"""Две текстовые модели. Тяжелые библиотеки нужны только при создании детекторов."""

from .gliner import GlinerDetector
from .rubert import RubertDetector

__all__ = ["GlinerDetector", "RubertDetector"]

"""Поиск персональных данных в текстах, PDF и изображениях."""

from functools import cache
from threading import Lock

from .labels import CLASS_TO_CATEGORY

_load_lock = Lock()


@cache
def _text_detectors():
    # Импортируем фабрику только при вызове predict_text. Сам RuleDetector работает без весов.
    from predict import MODELS, build_detectors
    from experiments.upgrade import build
    return build(build_detectors(), MODELS)


def predict_text(text: str) -> list[dict]:
    """Найти поля в строке. В отличие от JSONL результат содержит их текст. Не пишите его в лог."""

    # cache сам по себе допускает параллельные вызовы фабрики при первом обращении.
    with _load_lock:
        detectors = _text_detectors()
    return [
        {"type": span.type, "text": text[span.start:span.end],
         "start": span.start, "end": span.end, "category": CLASS_TO_CATEGORY[span.type],
         "confidence": round(span.confidence, 4)}
        for span in detectors.detect_many([text])[0]
    ]

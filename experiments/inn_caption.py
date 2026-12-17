"""Сравнение старой подписи ИНН и уже подтверждённых окон на общей базе."""

import re

from experiments.number_pass import windows
from pii.contracts import Span


def _has_caption(text: str, start: int) -> bool:
    # inn_compare.py:40–41. Сначала берём 72 символа, затем обрезаем по разделителю.
    left = re.split(r"[.;|!?\n\r\t]", text[max(0, start - 72):start])[-1]
    return bool(re.search(
        r"\b(?:инн|inn|идентификационный номер налогоплательщика)\b[^\d]{0,50}$",
        left, re.I,
    ))


def additions(text: str, baseline: list[Span], confirmed: list[Span]) -> dict[str, list[Span]]:
    """Только новые ИНН. В confirmed ожидаются готовые ответы для этого текста."""
    cached = {(s.start, s.end, s.type): s for s in confirmed}
    result = {key: [] for key in ("caption", "bert", "union", "agree")}
    for w in windows([text], [baseline]):
        if w.label != "INN":
            continue
        model = cached.get((w.start, w.end, w.kind))
        if model is not None:
            result["bert"].append(model)
        if _has_caption(text, w.start):
            # Первый опыт учитывал границы без оценок уверенности.
            label = Span(w.start, w.end, w.kind, 1.0, "label:inn_caption")
            result["caption"].append(label)
            result["union"].append(label)
            if model is not None:
                result["agree"].append(model)
        elif model is not None:
            result["union"].append(model)
    return result

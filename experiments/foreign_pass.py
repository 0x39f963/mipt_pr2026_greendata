"""Изолированный опыт Fastino. Работа с текстом и окнами без доступа к эталону."""

import re
from collections import defaultdict

from pii.contracts import Span
from pii.ner.gliner import windows

# Реальные метки карточки. Не приравниваем routing_number к SWIFT.
FASTINO = {
    "card_number": "КАРТА_PAN",
    "payment_card": "КАРТА_PAN",
    "card_cvv": "КАРТА_CVV",
    "card_expiry": "КАРТА_СРОК",
    "iban": "IBAN",
}
# Повод открыть окно. Это не доказательство типа и не ответ.
SIGNAL = re.compile(
    r"(?<!\w)(?:[a-z]{2}\d{2}[ -]?[a-z\d]{2,}|\d{3,4}(?!\d)|"
    r"(?:\d[ -]?){12,18}\d|(?:0?[1-9]|1[0-2])[/.-]\d{2,4})(?!\w)|"
    r"\b(?:cv[vc]2?|iban|card|expiry|карта|карты|картой|срок действия)\b", re.I
)


def jobs(texts, mode, *, radius=100, window_filter=None):
    """Короткие окна пересекаются. Совпадения возвращаются к позициям исходной строки."""
    if mode not in {"full", "crop"} or not 0 < radius <= 300:
        raise ValueError("Неизвестный режим или размер контекста")
    for i, text in enumerate(texts):
        if mode == "full":
            for a, chunk in windows(text):
                if chunk.strip() and (window_filter is None or window_filter(chunk)):
                    yield i, a, chunk
            continue
        # Одинаковые срезы на коротких строках считаем один раз.
        used = set()
        for match in SIGNAL.finditer(text):
            a, b = max(0, match.start() - radius), min(len(text), match.end() + radius)
            if (a, b) not in used:
                used.add((a, b))
                yield i, a, text[a:b]


def detect(model, texts, *, mode, batch_size=4, labels=None, window_filter=None):
    if batch_size < 1:
        raise ValueError("Пакет должен быть положительным")
    mapping = FASTINO if labels is None else labels
    plan = sorted(jobs(texts, mode, window_filter=window_filter), key=lambda job: len(job[2]))
    proposals = [defaultdict(dict) for _ in texts]
    for pos in range(0, len(plan), batch_size):
        batch = plan[pos:pos+batch_size]
        result = model.batch_extract_entities(
            [chunk for _, _, chunk in batch], list(mapping), batch_size=batch_size,
            threshold=.50, include_spans=True, include_confidence=True,
        )
        for (i, offset, chunk), row in zip(batch, result, strict=True):
            for label, entities in row["entities"].items():
                kind = mapping[label]
                for e in entities:
                    a, b, score = e["start"], e["end"], float(e["confidence"])
                    if not 0 <= a < b <= len(chunk) or not .50 <= score <= 1:
                        raise ValueError("Некорректный ответ детектора")
                    bounds = offset+a, offset+b
                    candidates = proposals[i][kind]
                    candidates[bounds] = max(score, candidates.get(bounds, 0.))
    output = []
    for types in proposals:
        spans = []
        for kind, candidates in types.items():
            for (a, b), score in candidates.items():
                spans.append(Span(a, b, kind, score, "fastino"))
        output.append(spans)
    return output, len(plan)


def take(candidates, existing=(), threshold=.50):
    """Ничего не удаляем из основного ответа. При пересечении новых фрагментов берем более уверенный."""
    result = list(existing)
    for s in sorted(candidates, key=lambda v: (-v.confidence, v.start, -v.end, v.type)):
        if s.confidence >= threshold and not any(s.start < p.end and p.start < s.end for p in result):
            result.append(s)
    return sorted(result, key=lambda x: x.start)

"""Второе мнение об отрасли. Отдельно проверяем роль найденного Guard фрагмента."""

from copy import copy
import re

import numpy as np
from scipy.special import expit
from sklearn.feature_extraction import FeatureHasher


_WIDTH = 2**15
_WORD = re.compile(r"[a-zа-яё]+|[^\w\s]")


def features(text, span, fields):
    """Три слова и знака с каждой стороны. Само название отрасли в словарь не попадает."""
    value = text[span.start:span.end]
    row = {"confidence": 10 * (span.confidence - .75),
           "nwords": min(len(value.split()), 5) / 3,
           "upper": int(value.isupper())}
    for field in fields:
        if span.start - 120 < field.end and field.start < span.end + 120:
            row["type:" + field.type] = 1
    left = text[max(0, span.start - 200):span.start]
    right = text[span.end:span.end + 200]
    for side, fragment in (("l", left), ("r", right)):
        words = _WORD.findall(fragment.casefold())
        if side == "l":
            words.reverse()
        for i, word in enumerate(words[:3]):
            row[f"{side}{i}/{word}"] = 1
            row[f"{side}/{word[:5]}"] = 1
            if i:
                row[f"{side}/{words[i-1][:5]}_{word[:5]}"] = 1
    return row


class Industry:
    def __init__(self, guard, path):
        # Копируем лишь оболочку. Базовые пороги и обработка страниц остаются прежними.
        if "ОТРАСЛЬ" not in guard.labels.values():
            raise ValueError("В Guard отсутствует метка отрасли")
        self.guard = copy(guard)
        self.guard.threshold = .40
        self.encoder = FeatureHasher(n_features=_WIDTH, input_type="dict")
        with np.load(path, allow_pickle=False) as data:
            if (data["version"].tolist() != 1 or data["version"].dtype.kind not in "iu"
                    or data["mode"].tolist() != "near"):
                raise ValueError("Проверьте версию классификатора отрасли")
            self.weights, self.bias = data["weights"], data["bias"]
            self.threshold = float(data["threshold"].item())
        if (self.weights.shape != (1, _WIDTH) or self.bias.shape != (1,)
                or not np.isfinite(self.weights).all() or not np.isfinite(self.bias).all()
                or not 0 < self.threshold < 1):
            raise ValueError("Некорректные веса проверки отрасли")

    def accepted(self, text, fields, proposals):
        candidates = [s for s in proposals if s.type == "ОТРАСЛЬ" and s.confidence >= .5
                      and not any(p.start < s.end and s.start < p.end for p in fields)]
        if not candidates:
            return []
        x = self.encoder.transform(features(text, s, fields) for s in candidates)
        probability = expit(x @ self.weights[0] + self.bias[0])
        return [s for s, p in zip(candidates, probability, strict=True) if p >= self.threshold]

    def detect_many(self, texts, fields):
        votes = self.guard.detect_many(texts)
        return [self.accepted(t, old, proposed) for t, old, proposed in zip(texts, fields, votes, strict=True)]

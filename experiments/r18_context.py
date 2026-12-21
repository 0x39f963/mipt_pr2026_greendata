"""Контекстный классификатор R18. Позиции в исходной строке, правая граница открыта."""
import random
import re

import numpy as np
from scipy.special import expit
from sklearn.feature_extraction import FeatureHasher
from sklearn.linear_model import SGDClassifier
from sklearn.preprocessing import normalize

SEED = 1817
THRESHOLD = 0.80
EXCLUDED = frozenset({"ЗАРПЛАТА", "КАРТА_СРОК"})
TOKEN = re.compile(r"[А-Яа-яЁё]+|[A-Za-z]+|[0-9]+|[^\s]")


def form(word: str) -> str:
    if word.isdigit():
        return "d" + str(min(32, len(word)))
    if not word.isalpha():
        return word
    case = "U" if word.isupper() else "T" if word.istitle() else "l"
    return ("a" if word.isascii() else "я") + case + str(min(12, len(word)))


def vectors(text: str, masked: bool = False):
    tokens = list(TOKEN.finditer(text))
    words = [m.group() for m in tokens]
    shapes = [form(w) for w in words]
    norm = [w.lower() if w.isalpha() else s for w, s in zip(words, shapes)]
    n = len(tokens)
    sep = ["^"]
    for left, right in zip(tokens, tokens[1:]):
        gap = text[left.end():right.start()]
        sep.append("L" if "\n" in gap else "_" if gap else ".")
    sep.append("$")
    for i, token in enumerate(tokens):
        a, b = shapes[i], norm[i]
        features = [] if masked else ["w=" + b]
        features.extend(["s=" + a, "sep=" + sep[i] + sep[i+1], a + sep[i], sep[i+1] + a])
        if not masked and words[i].isalpha():
            features.extend(["pr=" + b[:3], "su=" + b[-3:]])
        for j in (-4, -3, -2, -1, 1, 2, 3, 4):
            k = i + j
            if not 0 <= k < n:
                continue
            side = str(j) + "/"
            features.extend([side + norm[k], side + a + "=" + norm[k]])
            features.append(side + "~" + shapes[k])
            if abs(j) == 1:
                if not masked:
                    features.append(side + b + "=" + norm[k])
                features.append(side + a + sep[max(i, k)] + shapes[k])
        for radius in (1, 2):
            lo, hi = max(0, i-radius), min(n, i+radius+1)
            features.append("c" + str(radius) + "|".join(shapes[lo:hi]) + "".join(sep[lo:hi+1]))
        for k in range(i-1, max(-1, i-11), -1):
            if sep[k+1] == "L":
                break
            if words[k] in (":", "=", "|") and k > 0:
                hint = norm[k-1]
                features.extend(["h=" + hint, "h" + a + "=" + hint])
                break
        yield (token.start(), token.end()), features


def matrix(rows):
    hasher = FeatureHasher(n_features=2**18, input_type="string",
                           dtype=np.float32, alternate_sign=False)
    return normalize(hasher.transform(rows), copy=False)


def fit(rows, masked: bool = False):
    rng = random.Random(SEED)
    labels = []

    def examples():
        for text, spans in rows:
            i = 0
            for (left, right), features in vectors(text, masked):
                while i < len(spans) and spans[i][1] <= left:
                    i += 1
                label = "O"
                if i < len(spans) and spans[i][0] <= left and right <= spans[i][1]:
                    label = spans[i][2]
                if label == "O" and rng.random() > 0.25:
                    continue
                labels.append(label)
                yield features

    inputs = matrix(examples())
    model = SGDClassifier(loss="log_loss", alpha=1e-6, random_state=SEED,
                          average=True, max_iter=20, tol=1e-4, n_jobs=1)
    model.masked_features = masked
    return model.fit(inputs, labels)


def segments(text, winners):
    start = None
    end = 0
    previous = None
    scores = []
    for (left, right), label, score in winners:
        if start is not None and (label != previous or "\n" in text[end:left] or left-end > 3):
            yield start, end, previous, float(np.mean(scores))
            start = None
        if label != "O":
            if start is None:
                start = left
                scores = []
            previous, end = label, right
            scores.append(score)
    if start is not None:
        yield start, end, previous, float(np.mean(scores))


def select(candidates, restricted: bool):
    # Сначала усредняем весь фрагмент. Фильтрация слов до склейки меняет границы.
    return [(l, r, k) for l, r, k, score in candidates
            if score >= THRESHOLD and (not restricted or k not in EXCLUDED)]


def decision(model, inputs):
    """Те же баллы, что у decision_function, без копии всей матрицы весов на каждый текст."""
    columns = getattr(model, "coef_columns", None)
    return model.decision_function(inputs) if columns is None else inputs @ columns + model.intercept_


def scored(model, text: str, masked: bool = False):
    tokens = list(vectors(text, masked))
    if not tokens:
        return []
    raw = decision(model, matrix(features for _, features in tokens))
    # Для двух классов sklearn возвращает один балл второго класса.
    # Восстанавливаем порядок классов, чтобы выбор и порог работали так же.
    if raw.ndim == 1:
        raw = np.column_stack((-raw, raw))
    values = expit(raw)
    winners = (
        (tokens[i][0], str(model.classes_[pos]),
         float(values[i, pos] / max(values[i].sum(), 1e-10)))
        for i, pos in enumerate(np.argmax(raw, axis=1))
    )
    return list(segments(text, winners))


def proposals(model, text: str, masked: bool = False) -> list[tuple[int, int, str]]:
    return select(scored(model, text, masked), restricted=masked)


def save_weights(model, path):
    # Сохраняем только числа и названия классов, без pickle и без текстов.
    # В формате v1 нет флага маскирования. Такие веса нельзя читать обычными признаками.
    if getattr(model, "masked_features", False):
        raise ValueError("Эксперимент со скрытыми словами требует отдельного формата")
    with path.open("xb") as f:
        np.savez_compressed(f, version=1, labels=model.classes_.astype(str),
                            weights=model.coef_, bias=model.intercept_)


def load_weights(path):
    from pii.labels import CLASSES

    with np.load(path, allow_pickle=False) as data:
        version = data["version"]
        if version.shape or version.dtype.kind not in "iu" or version.item() != 1:
            raise ValueError("Неизвестная версия контекстной модели")
        labels, w, bias = data["labels"], data["weights"], data["bias"]
    if (labels.ndim != 1 or len(labels) < 2 or len(set(labels)) != len(labels)
            or not set(labels).issubset(set(CLASSES) | {"O"})):
        raise ValueError("Некорректный набор классов")
    rows = 1 if len(labels) == 2 else len(labels)
    if (w.shape != (rows, 2**18) or bias.shape != (rows,) or not np.isfinite(w).all()
            or not np.isfinite(bias).all()):
        raise ValueError("Некорректные веса контекстной модели")
    model = SGDClassifier(loss="log_loss")
    model.classes_, model.coef_, model.intercept_ = labels, w, bias
    model.n_features_in_ = w.shape[1]
    if rows > 1:
        # scipy при умножении на w.T копирует все веса. Разворачиваем их один раз при загрузке.
        model.coef_columns = np.ascontiguousarray(w.T)
    return model

"""Правило для ОТРАСЛЬ группы b34: добирает пропущенные упоминания отраслей.

Кандидатов ищет локальный v1_industry_cands.py по словарю отраслей, затем логистическая
модель из файла весов model.npz рядом с модулем оценивает каждого кандидата.
Нужны только стандартная библиотека Python и numpy, без внешних путей и сети.
SHA-256 исходного файла, генератора кандидатов и весов записаны в SOURCE_SHA256,
CANDS_SHA256 и MODEL_SHA256.
"""
from __future__ import annotations

import json
from dataclasses import dataclass as _dataclass
from pathlib import Path
from typing import Any, Sequence

import numpy as np

if __package__:
    from . import v1_industry_cands as cands
else:
    import v1_industry_cands as cands

try:
    from pii.contracts import Span
except ImportError:  # pragma: no cover - запасной класс, если пакета pii нет
    @_dataclass(frozen=True, slots=True)
    class Span:  # type: ignore[no-redef]
        start: int
        end: int
        type: str
        confidence: float
        source: str = ""

        def __post_init__(self) -> None:
            if type(self.start) is not int or type(self.end) is not int:
                raise ValueError("границы должны быть целыми")
            if not 0 <= self.start < self.end:
                raise ValueError("пустой или отрицательный интервал")
            if isinstance(self.confidence, bool) or not 0.0 <= self.confidence <= 1.0:
                raise ValueError("уверенность вне [0, 1]")

TARGET = cands.TARGET
_HERE = Path(__file__).resolve().parent
DEFAULT_MODEL_PATH = _HERE / "model.npz"

_MODEL_CACHE: dict[str, dict[str, Any]] = {}


def load_model(model_path: str | Path | None = None) -> dict[str, Any]:
    """Загружает из model.npz веса модели, нормировку, порог и словарь (с кешированием)."""
    path = Path(DEFAULT_MODEL_PATH if model_path is None else model_path).resolve()
    key = str(path)
    if key in _MODEL_CACHE:
        return _MODEL_CACHE[key]
    if not path.is_file():
        raise FileNotFoundError(f"Не найден файл весов модели: {path}")

    with np.load(path, allow_pickle=False) as data:
        w = np.asarray(data["w"], dtype=np.float64).reshape(-1)
        b = float(np.asarray(data["b"], dtype=np.float64).reshape(()))
        mean = np.asarray(data["mean"], dtype=np.float64).reshape(-1)
        std = np.asarray(data["std"], dtype=np.float64).reshape(-1)
        threshold = float(np.asarray(data["threshold"], dtype=np.float64).reshape(()))
        lexicon = json.loads(str(data["lexicon_json"].item()))
        feature_names = tuple(json.loads(str(data["feature_names_json"].item())))
        fit_ids_sha256 = str(data["fit_ids_sha256"].item())
        n_fit_docs = int(np.asarray(data["n_fit_docs"]).reshape(()))

    if feature_names != cands.FEATURE_NAMES:
        raise ValueError("Несовпадение списка признаков модели и cands.FEATURE_NAMES")
    if w.shape != mean.shape or w.shape != std.shape or w.shape[0] != len(feature_names):
        raise ValueError("Некорректная размерность весов модели")

    std_safe = np.where(std > 1e-12, std, 1.0)
    bundle = {
        "w": w,
        "b": b,
        "mean": mean,
        "std": std_safe,
        "threshold": threshold,
        "lexicon": lexicon,
        "feature_names": feature_names,
        "fit_ids_sha256": fit_ids_sha256,
        "n_fit_docs": n_fit_docs,
        "path": key,
    }
    _MODEL_CACHE[key] = bundle
    return bundle


def score_candidates(
    text: str,
    spans: Sequence,
    model: dict[str, Any],
) -> list[tuple[cands.Candidate, float]]:
    """Находит кандидатов на свободных интервалах и считает для них откалиброванные вероятности."""
    cs = cands.extract_candidates(text, spans, model["lexicon"], skip_technical=True)
    if not cs:
        return []
    feats = np.asarray([cands.extract_features(text, spans, c) for c in cs], dtype=np.float64)
    z = (feats - model["mean"]) / model["std"]
    logits = z @ model["w"] + model["b"]
    logits = np.clip(logits, -40.0, 40.0)
    probs = 1.0 / (1.0 + np.exp(-logits))
    return [(c, float(p)) for c, p in zip(cs, probs)]


def _make_added_span(sample: Any, start: int, end: int, prob: float) -> Any:
    """Создает новый ответ того же вида, что и входные (Span, list или tuple)."""
    if sample is not None and hasattr(sample, "start") and hasattr(sample, "end") and hasattr(sample, "type"):
        cls = type(sample)
        try:
            return cls(start, end, TARGET, round(prob, 4), DEFAULT_SOURCE)
        except TypeError:
            try:
                return cls(start, end, TARGET)
            except TypeError:
                return (start, end, TARGET)
    if isinstance(sample, list):
        return [start, end, TARGET]
    return (start, end, TARGET)


def apply(
    text: str,
    spans: Sequence,
    model_path: str | Path | None = None,
    *,
    threshold_override: float | None = None,
) -> list:
    """Добавляет проверенные ответы ОТРАСЛЬ на свободные интервалы, не меняя существующих."""
    if not text:
        return list(spans)

    model = load_model(model_path)
    thr = model["threshold"] if threshold_override is None else float(threshold_override)
    scored = score_candidates(text, spans, model)
    if not scored:
        return list(spans)

    n = len(text)
    accepted: list[tuple[int, int, float]] = []
    for c, prob in scored:
        if prob >= thr and 0 <= c.start < c.end <= n:
            accepted.append((c.start, c.end, prob))

    if not accepted:
        return list(spans)

    out = list(spans)
    sample = out[0] if out else None
    for a, b, prob in accepted:
        out.append(_make_added_span(sample, a, b, prob))
    return out


# --- Паспорт правила для реестра группы b34 ---
RULE_ID: str = "b34_v1_industry"
GROUP: str = "b34"
STAGE: str = "B34"
STAGE_STEP: int = 3
ORDER_IDX: int = 68
ENV_FLAG: str = "PII_B34_V1_INDUSTRY"
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = "c2f1dcd5229abdcfe144f96b6bda881ded805d6068500c274e2e17c2d8b851c9"
CANDS_SHA256: str = "4941ffd8e41727fd2d422cf7b93113aa4037783c078412d81c7fed982db34124"
MODEL_SHA256: str = "1a09f4a8f7606f233bfc2cd1042ec2968027e51a06a422b9c3dfb43c4149c3d5"
AFFECTED_TYPES: tuple[str, ...] = ("ОТРАСЛЬ",)
VENDORED_DEPS: tuple[tuple[str, str], ...] = (
    ("v1_industry_cands.py", CANDS_SHA256),
    ("model.npz", MODEL_SHA256),
)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = "b34:b34_v1_industry"


def apply_spans(
    text: str,
    spans: Sequence[Span | tuple[int, int, str]],
    *,
    model_path: str | Path | None = None,
) -> list[Span]:
    """Применяет правило ОТРАСЛЬ к списку Span или 3-кортежей без изменения существующих спанов."""
    text_len = len(text)
    if text_len == 0:
        return []
    in_spans = list(spans)
    span_cls = next(
        (type(s) for s in in_spans if hasattr(s, "start") and hasattr(s, "confidence")),
        Span,
    )
    normalized: list[Span] = []
    for sp in in_spans:
        if hasattr(sp, "start") and hasattr(sp, "end") and hasattr(sp, "type"):
            a_in, b_in, typ_in = int(sp.start), int(sp.end), str(sp.type)
            if not (0 <= a_in < b_in <= text_len):
                continue
            if hasattr(sp, "confidence"):
                normalized.append(sp)  # type: ignore[arg-type]
            else:
                normalized.append(span_cls(a_in, b_in, typ_in, DEFAULT_CONFIDENCE, DEFAULT_SOURCE))
        else:
            a_in, b_in, typ_in = int(sp[0]), int(sp[1]), str(sp[2])
            if not (0 <= a_in < b_in <= text_len):
                continue
            normalized.append(span_cls(a_in, b_in, typ_in, DEFAULT_CONFIDENCE, DEFAULT_SOURCE))

    model = load_model(model_path)
    thr = model["threshold"]
    scored = score_candidates(text, normalized, model)
    if not scored:
        return normalized

    for cand, prob in scored:
        if prob >= thr and 0 <= cand.start < cand.end <= text_len:
            normalized.append(span_cls(cand.start, cand.end, TARGET, round(prob, 4), DEFAULT_SOURCE))
    return normalized

"""GLiNER Guard. Поиск в окнах, возврат к исходным позициям и устранение дублей."""

import re
from pathlib import Path

from pii.contracts import Span
from .config import GLINER_LABELS, GLINER_THRESHOLD


PAY_CONTEXT = re.compile(r"\b(?:зарплат\w*|оклад\w*|заработн\w* плат\w*|з/п|salary|wages?)\b", re.I)


def supported(text, span):
    # Модель относит к зарплате также цены и суммы платежей.
    if span.type != "ЗАРПЛАТА":
        return True
    left = text[max(0, span.start - 60):span.start]
    value = text[span.start:span.end]
    return bool(PAY_CONTEXT.search(re.split(r"[;\n|]", left)[-1]) and
                re.search(r"руб|₽|[$€]|usd|eur|rub|тыс|млн|/мес", value, re.I))


def windows(text, size=1200, overlap=200):
    """Соседние фрагменты перекрываются, чтобы не терять названия на стыке."""
    if not 0 <= overlap < size:
        raise ValueError("Перекрытие должно быть неотрицательным и меньше длины окна")
    start = 0
    while start < len(text):
        end = min(start + size, len(text))
        if end < len(text):
            cut = max(text.rfind(c, start + size // 2, end) for c in " \n")
            if cut > start + overlap:
                end = cut
        yield start, text[start:end]
        if end == len(text):
            break
        start = end - overlap


def reconcile(candidates):
    # Для длинного значения оба окна могут содержать только часть.
    joined = []
    for span, left, right in sorted(candidates, key=lambda item: (item[0].type, item[0].start)):
        if joined and left:
            prev, prev_left, prev_right = joined[-1]
            if prev_right and prev.type == span.type and prev.start < span.start < prev.end < span.end:
                joined[-1] = (Span(prev.start, span.end, span.type,
                                   max(prev.confidence, span.confidence), span.source),
                              prev_left, right)
                continue
        joined.append((span, left, right))

    # Целое значение надежнее обрывка на краю окна.
    def priority(item):
        span, left, right = item
        # Среди пограничных фрагментов предпочитаем более длинный, даже если
        # короткий фрагмент того же поля получил чуть большую уверенность.
        if left or right:
            return 1, span.start - span.end, -span.confidence
        return 0, -span.confidence, span.start - span.end

    kept = []
    for span, _, _ in sorted(joined, key=priority):
        if all(span.type != s.type or span.end <= s.start or s.end <= span.start for s in kept):
            kept.append(span)
    return sorted(kept, key=lambda s: s.start)


class GlinerDetector:
    def __init__(self, model_path, device="cpu", batch_size=4, *,
                 threshold=GLINER_THRESHOLD, select=None, russian_only=False, bf16=False, labels=None):
        import torch
        from gliner2 import GLiNER2

        if batch_size < 1:
            raise ValueError("Нужен положительный размер пакета")
        self.batch_size = batch_size
        self.threshold = threshold
        self.labels = dict(GLINER_LABELS if labels is None else labels)
        self.select = select
        self.russian_only = russian_only
        path = Path(model_path).resolve(strict=True)
        self.model = GLiNER2.from_pretrained(str(path), local_files_only=True).to(device).eval()
        if torch.device(device).type == "cuda":
            self.model.half()
        elif bf16:
            self.model.bfloat16()

    def detect(self, text: str) -> list[Span]:
        return self.detect_many([text])[0]

    def _predict(self, chunks, threshold=None):
        import torch

        thr = self.threshold if threshold is None else threshold
        with torch.inference_mode():
            return self.model.batch_extract_entities(
                chunks, list(self.labels), batch_size=self.batch_size,
                threshold=thr, include_spans=True, include_confidence=True,
            )

    def _extract_raw(self, texts: list[str], threshold: float | None = None):
        thr = self.threshold if threshold is None else threshold
        result = [[] for _ in texts]
        jobs = [(i, start, chunk) for i, text in enumerate(texts)
                if text.strip() and (self.select is None or self.select(text))
                for start, chunk in windows(text)
                if not self.russian_only or re.search(r"[А-Яа-яЁё]", chunk)]
        # В одном пакете удобнее обрабатывать окна близкой длины. Номер текста сохраняется в каждом задании.
        jobs.sort(key=lambda job: len(job[2]))
        for pos in range(0, len(jobs), self.batch_size):
            batch = jobs[pos:pos+self.batch_size]
            rows = self._predict([chunk for _, _, chunk in batch], threshold=thr)
            for (i, start, chunk), row in zip(batch, rows, strict=True):
                for label, entities in row["entities"].items():
                    if label not in self.labels:
                        continue
                    for entity in entities:
                        a, b = entity["start"], entity["end"]
                        score = float(entity["confidence"])
                        if not thr <= score <= 1 or not 0 <= a < b <= len(chunk):
                            continue
                        left = start > 0 and not chunk[:a].strip()
                        right = start + len(chunk) < len(texts[i]) and not chunk[b:].strip()
                        span = Span(start + a, start + b, self.labels[label], score, "gliner")
                        result[i].append((span, left, right))
        return result

    def detect_many(self, texts: list[str]) -> list[list[Span]]:
        cache = getattr(self, "_single_pass_cache", None)
        if cache is not None:
            cached_texts, raw_items, cached_min_thr = cache
            if (
                len(cached_texts) == len(texts)
                and tuple(texts) == cached_texts
                and float(self.threshold) >= cached_min_thr
            ):
                thr = float(self.threshold)
                return [
                    [s for s in reconcile([item for item in items if item[0].confidence >= thr]) if supported(text, s)]
                    for text, items in zip(texts, raw_items, strict=True)
                ]
        result = self._extract_raw(texts, self.threshold)
        return [[s for s in reconcile(items) if supported(text, s)]
                for text, items in zip(texts, result, strict=True)]

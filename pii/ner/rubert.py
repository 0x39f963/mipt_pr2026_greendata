"""ruBERT. Собираем поля из токенов и сохраняем границы в символах исходной строки."""

import re
from dataclasses import replace

from pii.contracts import Span
from .config import RUBERT_LABELS, RUBERT_THRESHOLD


_INITIALS = r"([А-ЯЁA-Z]\.)(?:[ \t\xa0]*([А-ЯЁA-Z]\.))?"
_BEFORE = re.compile(r"(?<!\w)" + _INITIALS + r"[ \t\xa0]*\Z")
_AFTER = re.compile(r"[ \t\xa0]*" + _INITIALS)


def initials(text, spans):
    additions = {}
    for s in spans:
        if s.type != "ФАМИЛИЯ" or s.end - s.start < 2:
            continue
        for match in (_BEFORE.search(text, max(0, s.start-20), s.start),
                      _AFTER.match(text, s.end)):
            if not match:
                continue
            for group, kind in enumerate(("ИМЯ", "ОТЧЕСТВО"), 1):
                if match[group]:
                    a, b = match.span(group)
                    additions[a] = Span(a, b, kind, s.confidence, s.source)
    if not additions:
        return spans
    # Модель иногда размечает обе буквы одним значением или теряет точки.
    kept = [s for s in spans if not any(
        s.start < i.end and i.start < s.end for i in additions.values()
    )]
    return sorted(kept + list(additions.values()), key=lambda s: s.start)


def decode(text, best, threshold):
    spans = []
    # Метки B и I обозначают начало и продолжение. Для склейки сверяем еще и исходный промежуток.
    previous = None
    for (a, b), (_, label, score) in sorted(best.items()):
        prefix, _, raw = label.partition("-")
        if raw not in RUBERT_LABELS or score < threshold:
            continue
        if previous == raw:
            last = spans[-1]
            gap = text[last.end:a]
            # Дефисы могут выпадать между частями слова, запятая разделяет адреса.
            if (not gap or gap in ("-", "‑") or
                    raw == "HOUSE" and re.fullmatch(r",?[ \t\xa0]*", gap) or
                    raw != "HOUSE" and prefix == "I" and gap.isspace()):
                spans[-1] = replace(last, end=b, confidence=max(last.confidence, score))
                continue
        spans.append(Span(a, b, RUBERT_LABELS[raw], score, "rubert"))
        previous = raw
    return initials(text, spans)


class RubertDetector:
    def __init__(self, model_path, device="cpu", batch_size=8, *, threshold=RUBERT_THRESHOLD):
        import torch
        from transformers import AutoModelForTokenClassification, AutoTokenizer

        if batch_size < 1:
            raise ValueError("Нужен положительный размер пакета")
        self.batch_size = batch_size
        self.threshold = threshold
        self.tokenizer = AutoTokenizer.from_pretrained(model_path, local_files_only=True)
        self.model = AutoModelForTokenClassification.from_pretrained(
            model_path, local_files_only=True
        ).to(device).eval()
        if torch.device(device).type == "cuda":
            self.model.half()

    def detect(self, text: str) -> list[Span]:
        return self.detect_many([text])[0]

    def _predict(self, rows):
        import torch

        batch = self.tokenizer.pad(rows, padding=True, return_tensors="pt").to(self.model.device)
        with torch.inference_mode():
            logits = self.model(**batch).logits
            scores, ids = logits.float().softmax(-1).max(-1)
        labels = self.model.config.id2label
        return [[(labels[k], p) for k, p in zip(keys, probs)]
                for keys, probs in zip(ids.tolist(), scores.tolist())]

    def detect_many(self, texts: list[str]) -> list[list[Span]]:
        if not texts:
            return []
        encoded = self.tokenizer(
            texts, max_length=512, stride=128, truncation=True,
            return_overflowing_tokens=True, return_offsets_mapping=True,
        )
        offsets = encoded.pop("offset_mapping")
        # Токенизатор делит длинный текст на окна. По этой карте собираем их обратно по документам.
        owners = encoded.pop("overflow_to_sample_mapping")
        best = [{} for _ in texts]
        order = sorted(range(len(offsets)), key=lambda w: len(offsets[w]))
        for pos in range(0, len(order), self.batch_size):
            windows = order[pos:pos+self.batch_size]
            rows = [{k: v[w] for k, v in encoded.items()} for w in windows]
            for w, predictions in zip(windows, self._predict(rows), strict=True):
                tokens = best[owners[w]]
                for j, ((a, b), (label, score)) in enumerate(zip(offsets[w], predictions)):
                    if a == b:
                        continue
                    # Сравниваем глубину только у находок, чтобы фон не вытеснил значение.
                    if score < self.threshold or label.partition("-")[2] not in RUBERT_LABELS:
                        continue
                    rank = min(j, len(offsets[w])-1-j)
                    if (a, b) not in tokens or rank > tokens[a, b][0]:
                        tokens[a, b] = (rank, label, score)
        return [decode(t, tokens, self.threshold) for t, tokens in zip(texts, best)]

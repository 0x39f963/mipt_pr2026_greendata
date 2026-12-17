"""Дополнительный локальный детектор Nym для коротких неоднозначных фрагментов."""
from pii.contracts import Span

PAYMENT = {"CVV": "КАРТА_CVV", "CREDIT_DEBIT_CARD": "КАРТА_PAN",
           "IBAN": "IBAN", "SWIFT_BIC": "SWIFT"}
ACCESS = {"USERNAME": "ЛОГИН", "PASSWORD": "ПАРОЛЬ"}


def decode(text, offsets, tags, scores, mapping):
    """Метки I без предшествующей B начинают новое поле. Границы остаются в исходной строке."""
    spans = []
    previous = None
    for (left, right), tag, score in zip(offsets, tags, scores, strict=True):
        kind = mapping.get(tag[2:])
        if not kind or left >= right:
            previous = None
            continue
        if tag.startswith("I-") and previous == kind:
            spans[-1][1] = right
            spans[-1][3].append(score)
        else:
            spans.append([left, right, kind, [score]])
        previous = kind
    for a, b, kind, values in spans:
        while a < b and text[a].isspace():
            a += 1
        while b > a and text[b-1].isspace():
            b -= 1
        confidence = sum(values) / len(values)
        if a < b and confidence >= .5:
            yield Span(a, b, kind, confidence, "nym")


class Nym:
    def __init__(self, path):
        from transformers import AutoModelForTokenClassification, PreTrainedTokenizerFast

        # CPU оставляет видеопамять двум основным моделям и чтению страниц.
        # Загружаем напрямую tokenizer.json формата tokenizers. Название класса
        # из конфигурации transformers 5 отсутствует в основной среде 4.57.
        self.tokenizer = PreTrainedTokenizerFast(tokenizer_file=str(path / "tokenizer.json"),
                                                 pad_token="<pad>", model_max_length=8192)
        self.model = AutoModelForTokenClassification.from_pretrained(
            path, local_files_only=True, use_safetensors=True, trust_remote_code=False
        ).to("cpu").eval()
        if not self.tokenizer.is_fast or any(
            "B-" + k not in self.model.config.label2id for k in PAYMENT | ACCESS
        ):
            raise ValueError("Проверьте версию модели Nym и ее токенизатора")

    def detect(self, texts, windows, mapping):
        import torch

        result = [[] for _ in texts]
        plan = [(i, a, texts[i][a:b]) for i, cuts in enumerate(windows) for a, b in sorted(set(cuts))]
        plan.sort(key=lambda job: len(job[2]))
        for first in range(0, len(plan), 4):
            batch = plan[first:first+4]
            inputs = self.tokenizer([chunk for _, _, chunk in batch], padding=True,
                                    return_token_type_ids=False, return_offsets_mapping=True, return_tensors="pt", truncation=False)
            offsets = inputs.pop("offset_mapping").tolist()
            with torch.inference_mode():
                scores, labels = self.model(**inputs).logits.float().softmax(-1).max(-1)
            if not torch.isfinite(scores).all():
                raise ValueError("Nym вернула нечисловую оценку")
            for (i, start, text), bounds, ids, confidence in zip(
                batch, offsets, labels.tolist(), scores.tolist(), strict=True
            ):
                tags = [self.model.config.id2label[n] for n in ids]
                for s in decode(text, bounds, tags, confidence, mapping):
                    result[i].append(Span(start+s.start, start+s.end, s.type, s.confidence, s.source))
        return result

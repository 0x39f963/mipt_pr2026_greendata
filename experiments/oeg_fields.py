"""Локальный опыт с пятью группами номеров OEG. Сведение выполняется отдельно."""

import re
from pathlib import Path

from pii.contracts import Span
from pii.rules import finance
from pii.rules.core import NORMALIZE

# OEG обучена на первом токене каждого слова. Границы слов сохраняем до токенизации.
_WORD = re.compile(r"@?\w+(?:[-'.@/:_]\w+)*/?|[^\w\s]")
_DOCUMENT = {"PASSPORT": "ПАСПОРТ", "DRIVER_LICENSE": "ВУ"}
_FIELDS = {*_DOCUMENT, "INN", "SNILS", "BANK_ACCOUNT", "CORR_ACCOUNT"}
_PAIR = re.compile(
    r"(?P<series>(?!00)[0-9]{2}[ -]?(?:[0-9]{2}|[а-яёa-z]{2}))"
    r"[ -]?№? ?(?P<number>(?!000000)[0-9]{6})", re.I
)
_BIK = re.compile(r"\b(?:бик(?: банка)?|bik)[ :=№]*([012]\d{8})\b", re.I)


def _account(text, a, b, value, label):
    if not finance.ACCOUNT.fullmatch(value):
        return None
    kind = finance.account_kind(value)
    corr = kind == "КОРР_СЧЕТ"
    if corr != (label == "CORR_ACCOUNT"):
        return None
    # Контрольное число зависит от банка. Не переносим БИК из другой строки.
    end = text.find("\n", b)
    line = text[text.rfind("\n", 0, a)+1:end if end != -1 else None]
    banks = set(_BIK.findall(line))
    if len(banks) > 1:
        return None
    if banks:
        bik = banks.pop()
        prefix = "0" + bik[4:6] if corr else bik[-3:]
        digits = prefix + re.sub(r"\D", "", value)
        if sum(int(d) * (7, 1, 3)[i % 3] for i, d in enumerate(digits)) % 10:
            return None
    return kind


def _project(text, a, b, label, score):
    value = text[a:b].translate(NORMALIZE)
    # Не расширяем выбор модели за счет соседних цифр и не принимаем обрывки номеров.
    left = text[max(0, a-2):a].translate(NORMALIZE)
    right = text[b:b+2].translate(NORMALIZE)
    if re.search(r"[\d+][ .-]?\Z", left) or re.match(r"[ .-]?\d", right):
        return
    if label in _DOCUMENT:
        pair = _PAIR.fullmatch(value)
        if not pair or (label == "PASSPORT" and not pair["series"][-2:].isdigit()):
            return
        for key, suffix in (("series", "СЕРИЯ"), ("number", "НОМЕР")):
            lo, hi = pair.span(key)
            yield Span(a+lo, a+hi, f"{_DOCUMENT[label]}_{suffix}", score, "oeg")
        return

    digits = [int(d) for d in value if d.isdecimal()]
    if not value.isascii() or len(set(digits)) < 2:
        return
    if label == "INN" and finance.TAX_VALUE.fullmatch(value) and finance.inn(digits):
        kind = "ИНН_ЮЛ" if len(digits) == 10 else "ИНН_ФЛ"
    elif label == "SNILS" and re.fullmatch(r"\d{3}(?:[ .-]?\d{3}){2}[ .-]?\d{2}", value) and finance.snils(digits):
        kind = "СНИЛС"
    elif label in {"BANK_ACCOUNT", "CORR_ACCOUNT"}:
        kind = _account(text, a, b, value, label)
        if not kind:
            return
    else:
        return
    yield Span(a, b, kind, score, "oeg")


def _decode(text, words, labels):
    current = None
    for word, (tag, score) in zip(words, labels, strict=True):
        prefix, _, label = tag.partition("-")
        if label not in _FIELDS or score < .5:
            label = None
        if current:
            a, b, previous, confidence = current
            if label == previous and not text[b:word.start()].strip():
                # В OEG даже соседние B одного типа могут относиться к частям номера.
                current = a, word.end(), label, min(confidence, score)
                continue
            yield from _project(text, *current)
            current = None
        if label and prefix == "B":
            current = word.start(), word.end(), label, score
    if current:
        yield from _project(text, *current)


class OegFields:
    def __init__(self, path: Path):
        from transformers import AutoModelForTokenClassification, AutoTokenizer

        options = dict(local_files_only=True, trust_remote_code=False)
        self.tokenizer = AutoTokenizer.from_pretrained(path, use_fast=True, **options)
        self.model = AutoModelForTokenClassification.from_pretrained(
            path, use_safetensors=True, **options
        ).to("cpu").eval()
        if not self.tokenizer.is_fast or any(
            "B-" + name not in self.model.config.label2id for name in _FIELDS
        ):
            raise ValueError("Проверьте токенизатор и набор меток OEG")

    def _predict(self, rows):
        import torch

        batch = self.tokenizer.pad(rows, padding=True, return_tensors="pt")
        with torch.inference_mode():
            scores, ids = self.model(**batch).logits.float().softmax(-1).max(-1)
        if not torch.isfinite(scores).all():
            raise ValueError("OEG вернула нечисловую оценку")
        names = self.model.config.id2label
        return [[(names[i], p) for i, p in zip(keys, probs, strict=True)]
                for keys, probs in zip(ids.tolist(), scores.tolist(), strict=True)]

    def detect_many(self, texts: list[str]) -> list[list[Span]]:
        result = [[] for _ in texts]
        words = [list(_WORD.finditer(text)) for text in texts]
        active = [i for i, row in enumerate(words) if row]
        for first in range(0, len(active), 32):
            docs = active[first:first+32]
            encoded = self.tokenizer(
                [[m[0] for m in words[i]] for i in docs], is_split_into_words=True,
                truncation=True, max_length=512, stride=128, return_overflowing_tokens=True,
            )
            owners = encoded.pop("overflow_to_sample_mapping")
            labels = [[None] * len(words[i]) for i in docs]
            for start in range(0, len(owners), 8):
                rows = [{k: v[j] for k, v in encoded.items()}
                        for j in range(start, min(start+8, len(owners)))]
                for j, predictions in enumerate(self._predict(rows), start):
                    target = labels[owners[j]]
                    # В области перекрытия учитываем первое появление слова только один раз.
                    for pos, word in enumerate(encoded.word_ids(j)):
                        if word is not None and target[word] is None:
                            target[word] = predictions[pos]
            for i, row in zip(docs, labels, strict=True):
                tagged = [entry or ("O", 0.) for entry in row]
                result[i] = list(_decode(texts[i], words[i], tagged))
        return result

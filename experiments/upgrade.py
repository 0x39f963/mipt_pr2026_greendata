"""Общие ступени эксперимента для запуска и повторного подсчета по сохраненным ответам."""
import json
import os
from pathlib import Path

from pii.contracts import Span
from pii.labels import CLASSES
from experiments import team_updates
from experiments import (bank_roles, captions, contact_fields, dialogue,
                         passport_fields, pay_pass, repeat, role_fields)
from experiments.foreign_pass import take

CORE = ("passport", "contacts", "pay", "pin", "dialogue", "repeat",
        "captions", "bound", "window", "context_extra", "bank")
FULL = ("fastino",) + CORE + ("oeg",)
FOCUSED = tuple(name for name in FULL if name != "window")
# Сравниваем с максимальным набором шагов. Более строгий фильтр Fastino и
# отсутствие широкого окна снижают риск спутать дату договора со сроком карты.
BALANCED = ("fastino", "passport", "contacts", "pay", "pin", "dialogue",
            "repeat", "captions", "bound", "bank")


CANDIDATE = BALANCED + ("industry", "number_check")


def positions(spans):
    return [(s.start, s.end, s.type) for s in spans]


def as_rule(items, name):
    return [Span(a, b, k, 1.0, name) for a, b, k in items]


def restore(old, triples, source):
    # Сохраняем оценку и происхождение неизменившихся полей.
    index = {(s.start, s.end, s.type): s for s in old}
    return [index.get((a, b, k)) or Span(a, b, k, 1.0, source) for a, b, k in triples]


def extra_context(model, text):
    from experiments import r18_context as ctx
    if model is None or not text.strip():
        return []
    return [Span(a, b, k, p, "context:extended")
            for a, b, k, p in ctx.scored(model, text)
            if p >= ctx.THRESHOLD and k in ctx.EXCLUDED]


def read_captions(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    result = {}
    for words, kind in data:
        if (not isinstance(words, list) or not words or
                not all(isinstance(w, str) and w for w in words) or kind not in CLASSES):
            raise ValueError("Неверная запись словаря подписей")
        result[tuple(words)] = kind
    return result


def combine(text, original, steps, *, dictionary=None, registry=None, proposals=None):
    """Последовательно применяем включенные шаги. Исключение при конфликте типов — паспорт."""
    found = list(original)
    proposals = proposals or {}
    for step in steps:
        triples = positions(found)
        if step == "passport":
            found = restore(found, passport_fields.apply(text, triples), step)
        elif step == "contacts":
            found = restore(found, contact_fields.apply(text, triples), step)
        elif step == "pay":
            found = pay_pass.apply_text(text, found)
        elif step in ("window", "bound"):
            found = take(role_fields.propose(text, found, mode=step), found)
        elif step in ("dialogue", "repeat"):
            module = dialogue if step == "dialogue" else repeat
            found = take(as_rule(module.propose(text, triples), step), found)
        elif step == "captions":
            if dictionary is not None:
                found = take(as_rule(captions.propose(text, triples, dictionary), step), found)
        elif step == "bank":
            if registry is not None:
                found = take(as_rule(bank_roles.find(text, registry), step), found)
        elif step == "number_check":
            from experiments.candidate import number_conflict
            found = [s for s in found if not number_conflict(text, s)]
        elif step in ("pin", "context_extra", "fastino", "oeg", "industry"):
            found = take(proposals[step], found)
        else:
            raise ValueError("Неизвестная ступень " + step)
    # Подпись из диалога и словаря не должна вернуть PIN, отвергнутый у Nym.
    # Ранее подтвержденные базовые поля не меняем.
    if "pin" in steps:
        from experiments.candidate import pin_allowed
        found = [s for s in found if s.type != "КАРТА_PIN" or s in original or pin_allowed(text, s)]
    return found


class Upgraded:
    """Все дополнительные ресурсы загружаются локально при создании обработчика."""

    def __init__(self, base, steps, dictionary=None, registry=None, fastino=None, oeg=None, industry=None):
        resources = {"industry": industry, "oeg": oeg, "fastino": fastino, "bank": registry,
                     "context_extra": getattr(base, "context", None), "captions": dictionary}
        for step in steps:
            if step in resources and resources[step] is None:
                raise ValueError("Не хватает ресурса для шага " + step)
        if "pin" in steps:
            from experiments.candidate import validate_nym
            validate_nym(getattr(base, "nym", None))
        self.base = base
        self.steps = steps
        self.team_variant = None
        self.dictionary = dictionary
        self.registry = registry
        self.fastino = fastino
        self.oeg = oeg
        self.industry = industry

    def detect_many(self, texts):
        texts = list(texts)
        if not texts:
            return []
        original = self.base.detect_many(texts)
        votes = {}
        if "pin" in self.steps:
            votes["pin"] = role_fields.pin_votes(texts, self.base.nym, strict=True)
            from experiments.candidate import pin_allowed
            votes["pin"] = [[s for s in row if pin_allowed(t, s)]
                            for t, row in zip(texts, votes["pin"], strict=True)]
        if "industry" in self.steps:
            votes["industry"] = self.industry.detect_many(texts, original)
        if "context_extra" in self.steps:
            votes["context_extra"] = [extra_context(self.base.context, t) for t in texts]
        if "oeg" in self.steps:
            votes["oeg"] = self.oeg.detect_many(texts)
        if "fastino" in self.steps:
            from experiments.foreign_pass import detect
            model, accept = self.fastino
            import torch
            with torch.inference_mode():
                candidates, _ = detect(model, texts, mode="full", batch_size=8)
            votes["fastino"] = [
                [s for s in row if s.type == "КАРТА_СРОК" and accept(t, s)]
                for t, row in zip(texts, candidates, strict=True)]
        if any(len(rows) != len(texts) for rows in votes.values()):
            raise ValueError("Нарушен размер пакета")
        result = [combine(t, spans, self.steps, dictionary=self.dictionary, registry=self.registry,
                        proposals={k: rows[i] for k, rows in votes.items()})
                for i, (t, spans) in enumerate(zip(texts, original, strict=True))]
        if not self.team_variant:
            return result
        return [team_updates.apply(text, found, self.team_variant)
                for text, found in zip(texts, result, strict=True)]


def _path(name, default):
    return Path(os.getenv(name) or default)


def build(detectors, root):
    from pii.text_pipeline import TextPipeline
    profile = os.environ.get("PII_PROFILE", "main")
    variant = os.environ.get("PII_TEAM_VARIANT")
    if variant and (profile != "candidate" or variant not in team_updates.VARIANTS):
        raise ValueError("Для PII_TEAM_VARIANT нужен профиль candidate и известный вариант")
    if profile == "main":
        return TextPipeline(detectors)
    if profile not in ("upgrade", "full", "fastino", "balanced", "focused", "candidate"):
        raise ValueError("Неизвестный профиль PII_PROFILE")
    base = TextPipeline(detectors, model_root=root)
    dictionary = read_captions(_path("PII_CAPTIONS", root / "captions.json"))
    registry = bank_roles.load(_path("PII_BANKS", root / "banks.jsonl"))
    fastino = oeg = industry = None
    steps = CORE
    if profile in ("full", "fastino", "balanced", "focused", "candidate"):
        from gliner2 import GLiNER2
        from experiments.expiry_runtime import load_filter
        weights = _path("PII_EXPIRY", root / "expiry.json")
        accept = load_filter(weights, "conservative" if profile in ("balanced", "candidate") else "original")
        folder = _path("PII_FASTINO", root / "fastino")
        if not folder.is_dir():
            raise FileNotFoundError("Нет локальной модели Fastino")
        fastino = (GLiNER2.from_pretrained(str(folder.resolve()), local_files_only=True).to("cpu").eval(), accept)
        steps = BALANCED if profile in ("balanced", "candidate") else ("fastino",) + CORE
    if profile in ("full", "focused"):
        from experiments.oeg_fields import OegFields
        oeg = OegFields(_path("PII_OEG", root / "oeg-pii-ru-lite"))
        steps = FULL if profile == "full" else FOCUSED
    if profile == "candidate":
        from experiments.industry import Industry
        industry = Industry(base.guard, _path("PII_INDUSTRY", root / "industry.npz"))
        steps = CANDIDATE
    result = Upgraded(base, steps, dictionary, registry, fastino, oeg, industry)
    result.team_variant = variant
    return result

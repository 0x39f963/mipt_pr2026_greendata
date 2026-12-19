"""Общие ступени эксперимента для запуска и повторного подсчета по сохраненным ответам."""
import json
import os
from pathlib import Path

from pii.contracts import Span
from pii.labels import CLASSES
from experiments import audit_updates, team_updates
from experiments import (bank_roles, captions, contact_fields, dialogue,
                         passport_fields, pay_pass, repeat, role_fields)
from experiments.foreign_pass import take

DELIVERY_PROFILE = "release"
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_FALSE_FLAGS = frozenset({"", "0", "false", "no", "off"})


class ResourceLoadError(RuntimeError):
    """Ошибка загрузки обязательной модели или ресурса без раскрытия текстов."""

    def __init__(self, resource: str, cause: Exception):
        self.resource = resource
        self.cause = cause
        self.public_message = f"ресурс «{resource}» не загружен ({type(cause).__name__})"
        super().__init__(self.public_message)


def current_profile() -> str:
    raw = os.environ.get("PII_PROFILE")
    return DELIVERY_PROFILE if raw in (None, "") else raw


def is_delivery_profile() -> bool:
    return current_profile() == DELIVERY_PROFILE


def _disable_pan() -> bool:
    raw = os.environ.get("PII_DISABLE_PAN")
    if raw is None:
        return False
    value = raw.strip().lower()
    if value in _TRUE_FLAGS:
        return True
    if value in _FALSE_FLAGS:
        return False
    raise ValueError("Недопустимое значение PII_DISABLE_PAN (допустимы 0/1, false/true)")


def _load_resource(name: str, loader):
    try:
        return loader()
    except ResourceLoadError:
        raise
    except Exception as exc:
        raise ResourceLoadError(name, exc) from exc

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
        self.audit_variant = None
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
        if self.team_variant:
            result = [team_updates.apply(text, found, self.team_variant)
                      for text, found in zip(texts, result, strict=True)]
        if self.audit_variant:
            result = [audit_updates.apply(text, found, self.audit_variant)
                      for text, found in zip(texts, result, strict=True)]
        return result


def _path(name, default):
    return Path(os.getenv(name) or default)


def build(detectors, root):
    from pii.text_pipeline import TextPipeline
    profile = current_profile()
    variant = os.environ.get("PII_TEAM_VARIANT") or None
    audit_variant = os.environ.get("PII_AUDIT_VARIANT") or None
    disable_pan_raw = os.environ.get("PII_DISABLE_PAN")
    if profile == DELIVERY_PROFILE:
        if variant or audit_variant:
            raise ValueError(
                "В режиме поставки release не задаются PII_TEAM_VARIANT и PII_AUDIT_VARIANT; "
                "для отключения PAN используйте PII_DISABLE_PAN=1"
            )
        disable_pan = _disable_pan()
        variant = "combined"
        audit_variant = "guard2" if disable_pan else "pan_guard2"
    else:
        if disable_pan_raw not in (None, ""):
            raise ValueError("Переключатель PII_DISABLE_PAN поддерживается только в режиме поставки release")
        if variant and (profile != "candidate" or variant not in team_updates.VARIANTS):
            raise ValueError("Для PII_TEAM_VARIANT нужен профиль candidate и известный вариант")
        if audit_variant and (profile != "candidate" or audit_variant not in audit_updates.VARIANTS):
            raise ValueError("Для PII_AUDIT_VARIANT нужен профиль candidate и известный вариант")
        if profile == "main":
            return TextPipeline(detectors)
        if profile not in ("upgrade", "full", "fastino", "balanced", "focused", "candidate"):
            raise ValueError("Неизвестный профиль PII_PROFILE")

    root = Path(root)
    nym_path = _path("PII_NYM", root / "nym-pii-multilingual")
    if not nym_path.is_dir():
        raise ResourceLoadError("nym-pii-multilingual", FileNotFoundError("нет локальной модели Nym"))
    context_path = _path("PII_CONTEXT", root / "context.npz")
    if not context_path.is_file():
        raise ResourceLoadError("context.npz", FileNotFoundError("нет файла весов context.npz"))
    base = _load_resource("text_pipeline (nym-pii-multilingual, context.npz)",
                          lambda: TextPipeline(detectors, model_root=root))
    dictionary = _load_resource("captions.json",
                                lambda: read_captions(_path("PII_CAPTIONS", root / "captions.json")))
    registry = _load_resource("banks.jsonl",
                              lambda: bank_roles.load(_path("PII_BANKS", root / "banks.jsonl")))
    fastino = oeg = industry = None
    steps = CORE
    is_candidate = profile in ("candidate", DELIVERY_PROFILE)
    if profile in ("full", "fastino", "balanced", "focused", "candidate", DELIVERY_PROFILE):
        from gliner2 import GLiNER2
        from experiments.expiry_runtime import load_filter
        weights = _path("PII_EXPIRY", root / "expiry.json")
        expiry_mode = "conservative" if profile in ("balanced", "candidate", DELIVERY_PROFILE) else "original"
        accept = _load_resource("expiry.json", lambda: load_filter(weights, expiry_mode))
        folder = _path("PII_FASTINO", root / "fastino")
        if not folder.is_dir():
            raise ResourceLoadError("fastino", FileNotFoundError("нет локальной модели Fastino"))
        fastino_model = _load_resource(
            "fastino",
            lambda: GLiNER2.from_pretrained(str(folder.resolve()), local_files_only=True).to("cpu").eval(),
        )
        fastino = (fastino_model, accept)
        steps = BALANCED if profile in ("balanced", "candidate", DELIVERY_PROFILE) else ("fastino",) + CORE
    if profile in ("full", "focused"):
        from experiments.oeg_fields import OegFields
        oeg = _load_resource("oeg-pii-ru-lite",
                             lambda: OegFields(_path("PII_OEG", root / "oeg-pii-ru-lite")))
        steps = FULL if profile == "full" else FOCUSED
    if is_candidate:
        from experiments.industry import Industry
        industry = _load_resource("industry.npz",
                                  lambda: Industry(base.guard, _path("PII_INDUSTRY", root / "industry.npz")))
        steps = CANDIDATE
    result = _load_resource(
        "nym-pii-multilingual (валидация меток)",
        lambda: Upgraded(base, steps, dictionary, registry, fastino, oeg, industry),
    )
    result.team_variant = variant
    result.audit_variant = audit_variant
    return result

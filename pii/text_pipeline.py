"""Последовательность проверок для текстовых сообщений. Страницы идут по своему пути."""
from copy import copy
import os
from pathlib import Path

from experiments import (card_context, finance_pass, guard_pass, international_context,
                         login_context, number_pass, password_context)
from experiments.foreign_pass import take
from . import pipeline
from .contracts import ResourceLoadError, Span
from .ner.nym import ACCESS, PAYMENT, Nym
from .role_filters import filter_access, filter_roles, prefer_licence
from .rules.crypto import yield_to


def additions(text, spans):
    """Для отраслей и должностей разрешаем второй порог только с поддержкой контекста."""
    return [s for s in spans if
            (s.type == "ОТРАСЛЬ" and s.confidence >= .85 and guard_pass.allow_industry(text, s))
            or (s.type == "ДОЛЖНОСТЬ" and .85 <= s.confidence < .95 and guard_pass.allow_job(text, s))]


def supplement(text, base, primary, numbers, payment, access):
    """Числовые проверки и модели не должны менять интервал, занятый предыдущим шагом."""
    result = take(finance_pass.supplement(text, primary), primary)
    result = take(numbers, result)
    fields = []
    for module in (card_context, international_context):
        bounds = module.windows(text, base)
        # Совпадение типа без совпадения окна ненадежно.
        votes = [s for s in payment if any(a <= s.start and s.end <= b for a, b in bounds)]
        fields.extend(module.supplement(text, base, votes))
    result = take(fields, result)
    for module in (login_context, password_context):
        more = module.supplement(text, base, access)
        # Поздний шаг добавляет только на свободное место: адрес, занявший место секрета, уступает заранее.
        result = take(more, yield_to(text, result, more))
    return result


class TextPipeline:
    """Дополнительные веса включаются явным путем. Никаких запросов на скачивание."""

    def __init__(self, detectors, *, model_root=None, final_access=True):
        self.detectors = detectors
        # Внутри Upgraded логин и пароль проверяются один раз, после всех его правил.
        self.final_access = final_access
        # Меняем порог у копии оболочки, веса общие. OCR сохраняет исходный порог.
        self.guard = copy(detectors[2].detector)
        self.guard.threshold = .85
        nym_path = os.getenv("PII_NYM")
        context_path = os.getenv("PII_CONTEXT")
        if model_root is not None:
            nym_path = nym_path or model_root / "nym-pii-multilingual"
            context_path = context_path or model_root / "context.npz"
        self.nym = None
        if nym_path:
            try:
                self.nym = Nym(Path(nym_path))
            except ResourceLoadError:
                raise
            except Exception as exc:
                raise ResourceLoadError("nym-pii-multilingual", exc) from exc
        self.context = None
        if context_path:
            try:
                from experiments.r18_context import load_weights
                self.context = load_weights(Path(context_path))
            except ResourceLoadError:
                raise
            except Exception as exc:
                raise ResourceLoadError("context.npz", exc) from exc

    def _windows(self, texts, base, modules, mapping):
        if self.nym is None:
            return [[] for _ in texts]
        windows = [[cut for module in modules for cut in module.windows(text, spans)]
                   for text, spans in zip(texts, base, strict=True)]
        return self.nym.detect(texts, windows, mapping)

    def _context(self, text, found):
        if self.context is None or not text.strip():
            return found
        from experiments import r18_context as ctx

        # Даты договоров и суммы платежей слишком часто попадали в эти два типа.
        more = [Span(a, b, k, p, "context") for a, b, k, p in ctx.scored(self.context, text)
                if p >= ctx.THRESHOLD and k not in ctx.EXCLUDED]
        more = filter_roles(text, more)
        # Классификатор контекста добавляет только на свободное место: адрес уступает его секрету заранее.
        found = yield_to(text, found, [s for s in more if s.confidence >= .5])
        return take(more, prefer_licence(found, more))

    def detect_many(self, texts):
        raw = pipeline._collect(texts, self.detectors)
        base = [pipeline._finalize(t, v) for t, v in zip(texts, raw, strict=True)]
        low = pipeline._safe(self.guard, texts)
        numbers, _ = number_pass.supplement_numbers(self.detectors[1], texts, base)
        # Перекрывающиеся окна могут дать разные метки для одного и того же интервала.
        cards = self._windows(texts, base, (card_context,),
                              {k: PAYMENT[k] for k in ("CVV", "CREDIT_DEBIT_CARD")})
        banks = self._windows(texts, base, (international_context,),
                              {k: PAYMENT[k] for k in ("IBAN", "SWIFT_BIC")})
        logins = self._windows(texts, base, (login_context,), {"USERNAME": ACCESS["USERNAME"]})
        passwords = self._windows(texts, base, (password_context,), {"PASSWORD": ACCESS["PASSWORD"]})
        result = []
        for text, candidates, old, extra, nums, card_votes, bank_votes, login_votes, password_votes in zip(
                texts, raw, base, low, numbers, cards, banks, logins, passwords, strict=True):
            primary = pipeline._finalize(text, candidates + additions(text, extra))
            found = supplement(text, old, primary, nums, card_votes + bank_votes,
                               login_votes + password_votes)
            found = filter_roles(text, self._context(text, found))
            result.append(filter_access(text, found) if self.final_access else found)
        return result

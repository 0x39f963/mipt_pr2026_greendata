"""Сравнение на одном пакете. Явный вызов, без подмены основной программы."""

from collections import Counter
from dataclasses import dataclass
from time import perf_counter

from pii import pipeline
from pii.contracts import Span
from experiments.finance_pass import supplement
from experiments.number_pass import supplement_numbers
from experiments.guard_pass import allow_industry, allow_job
from experiments.pay_pass import apply_table, apply_text


@dataclass
class Batch:
    variants: dict[str, list[list[Span]]]
    counters: Counter
    times: dict[str, float]


def _check(text, spans):
    end = 0
    for s in spans:
        if s.start < end or s.end > len(text):
            raise ValueError("Лишнее перекрытие или выход за границу")
        end = s.end


def compare(texts, detectors, *, job_cut=.85, industry_cut=.85):
    """Эталон и эксперименты используют одинаковые исходные ответы детекторов.

    Вызывать на частном экземпляре моделей в одном потоке. Отбор по порогу
    здесь исследовательский. Отдельный вызов Guard не нужен штатному пути.
    """
    if not (0 < job_cut <= .95 and 0 < industry_cut <= .95):
        raise ValueError("Ожидаются пороги в (0, 0.95]")
    rules, bert, wrapped = detectors
    guard = wrapped.detector
    if guard.threshold != .95:
        raise ValueError("Нужна исходная конфигурация Guard")
    counters = Counter()
    t0 = perf_counter()
    r = [rules.detect(t) for t in texts]
    b = bert.detect_many(texts)
    g = wrapped.detect_many(texts)
    baseline = []
    for text, by_rule, by_bert, by_guard in zip(texts, r, b, g, strict=True):
        raw = by_rule + by_bert + by_guard
        if any(s.end > len(text) for s in raw):
            raise ValueError("Кандидат вне текста")
        baseline.append(pipeline._finalize(text, raw))
    t1 = perf_counter()

    # При проверке второго мнения кандидаты с занятыми координатами исключаются.
    numbers, n = supplement_numbers(bert, texts, baseline)
    counters["number_windows"] = n
    t2 = perf_counter()
    original = guard.threshold
    try:
        guard.threshold = min(job_cut, industry_cut)
        raw_guard = guard.detect_many(texts)
    finally:
        guard.threshold = original
    t3 = perf_counter()
    output = {}
    for text, main, by_rule, by_bert, by_guard, low, extra in zip(
            texts, baseline, r, b, g, raw_guard, numbers, strict=True):
        finance = supplement(text, main)
        inn = [s for s in finance if s.type.startswith("ИНН_")]
        bank = [s for s in finance if not s.type.startswith("ИНН_")]
        industries = [s for s in low if s.type == "ОТРАСЛЬ" and s.confidence >= industry_cut]
        jobs = [s for s in low if s.type == "ДОЛЖНОСТЬ" and job_cut <= s.confidence < original]
        kept_industries = [s for s in industries if allow_industry(text, s)]
        kept_jobs = [s for s in jobs if allow_job(text, s)]
        counters.update(industry=len(industries), industry_accepted=len(kept_industries),
                        jobs=len(jobs), jobs_accepted=len(kept_jobs), number_accepted=len(extra))

        def resolve(add):
            return pipeline._finalize(text, by_rule + by_bert + by_guard + add)

        def append(add):
            return sorted(main + add, key=lambda s: s.start)

        # Совместный вариант заново проверяет занятость после сведения.
        combined = resolve(kept_jobs + kept_industries)
        combined = sorted(combined + supplement(text, combined), key=lambda s: s.start)
        variants = {
            "base": main,
            "bank_fields": append(bank),
            "tax_labels": append(inn),
            "numeric_bert": append(extra),
            "pay_text": apply_text(text, main),
            "pay_table": apply_table(text, main),
            "industry_all": resolve(industries),
            "industry_role": resolve(kept_industries),
            "job_all": resolve(jobs),
            "job_role": resolve(kept_jobs),
            "combined": combined,
        }
        for name, result in variants.items():
            _check(text, result)
            output.setdefault(name, []).append(result)
    return Batch(output, counters, {"base": t1-t0, "number": t2-t1,
                                    "guard_repeat": t3-t2, "variants": perf_counter()-t3})

"""Независимое сравнение дополнительных проверок на одной выдаче.

Функции получают только текст, позиции D0 и предложения моделей.
Набор, разметка и итоговые оценки известны исключительно внешнему оценщику.
"""
from collections.abc import Sequence

from experiments import card_context, international_context
from experiments.finance_pass import supplement as bank
from experiments.foreign_pass import take
from pii.contracts import Span


def ambiguous_regions(text: str, baseline: list[Span]) -> list[tuple[int, int]]:
    """Собираем окна обеих проверок. Одинаковые границы читаем один раз."""
    cuts = card_context.windows(text, baseline) + international_context.windows(text, baseline)
    if any(not 0 <= a < b <= len(text) for a, b in cuts):
        raise ValueError("Границы окна не соответствуют документу")
    return sorted(set(cuts))


def _append(text: str, baseline: list[Span], candidates: Sequence[Span]) -> list[Span]:
    """При любом конфликте сохраняем исходный ответ, в том числе соседний тип."""
    if any(s.end > len(text) for s in candidates):
        raise ValueError("Кандидат вышел за границы текста")
    return take(candidates, baseline)


def compare(text: str, baseline: list[Span], full: list[Span],
            targeted: list[Span], numbers: list[Span]) -> dict[str, list[Span]]:
    """Вернуть разные варианты целиком. Все координаты уже переведены в исходную строку."""
    if any(s.end > len(text) for s in baseline):
        raise ValueError("База вышла за границы текста")
    if any(a.end > b.start for a, b in zip(baseline, baseline[1:])):
        raise ValueError("Исходная выдача пересекается или не отсортирована")
    if any(s.end > len(text) for s in full + targeted + numbers):
        raise ValueError("Чужое предложение вышло за границы документа")
    # Не даем ответу из окна одного детектора подтвердить поле другого.
    def inside(cuts):
        return [s for s in targeted if s.confidence >= .5
                and any(a <= s.start and s.end <= b for a, b in cuts)]

    def fields(mode, proposals=()):
        card = card_context.supplement(text, baseline, proposals, mode=mode)
        wire = international_context.supplement(text, baseline, proposals, mode=mode)
        return card + wire

    shape = fields('format')
    rule = fields('rule')
    scoped = (card_context.supplement(text, baseline, inside(card_context.windows(text, baseline))) +
              international_context.supplement(text, baseline, inside(international_context.windows(text, baseline))))
    # Согласие — совпадение границ и типа. Оно строже совпадения по IoU в оценщике.
    votes = {(s.start, s.end, s.type) for s in full if s.confidence >= .5}
    agree = [s for s in shape if (s.start, s.end, s.type) in votes]
    direct = bank(text, baseline)
    result = {
        'D0': list(baseline),
        'format': _append(text, baseline, shape),
        'rule': _append(text, baseline, rule),
        'nym_full': _append(text, baseline, full),
        'nym_window': _append(text, baseline, targeted),
        'shape_and_nym': _append(text, baseline, agree),
        'role_full': _append(text, baseline, fields('combined', full)),
        'role_window': _append(text, baseline, scoped),
        'bank': _append(text, baseline, direct),
        'second_bert': _append(text, baseline, numbers),
    }
    for mode in ('country', 'checksum', 'label'):
        result[mode] = _append(text, baseline, international_context.supplement(
            text, baseline, mode=mode))
    # Сначала подпись, затем подтверждение модели только на свободной позиции.
    result['bank_or_bert'] = _append(text, result['bank'], numbers)
    result['all_checks'] = _append(text, result['bank_or_bert'], scoped)
    return result

"""Реестр автономных правил группы b34 (ORDER_IDX=66..68)."""
from __future__ import annotations

import os
from types import ModuleType
from typing import Iterable, Sequence

if __package__:
    from . import (
        r_clean_cookie,
        r_clean_salary,
        r_v1_industry,
    )
else:
    import r_clean_cookie
    import r_clean_salary
    import r_v1_industry

try:
    from pii.contracts import Span
except ImportError:  # pragma: no cover
    from typing import Any as Span  # type: ignore[assignment]

GROUP: str = "b34"

# Строгий порядок трех правил группы; они идут после правил группы tc3:
RULES: tuple[ModuleType, ...] = (
    r_clean_cookie,   # ORDER_IDX=66: COOKIE
    r_clean_salary,   # ORDER_IDX=67: ЗАРПЛАТА
    r_v1_industry,    # ORDER_IDX=68: ОТРАСЛЬ (с весами model.npz)
)

RULES_BY_ID: dict[str, ModuleType] = {rule.RULE_ID: rule for rule in RULES}
RULES_BY_ENV: dict[str, ModuleType] = {rule.ENV_FLAG: rule for rule in RULES}

_ENABLED_VALUES = frozenset({"1", "true", "on", "yes"})
_DISABLED_VALUES = frozenset({"0", "false", "off", "no"})


def is_rule_enabled(rule: ModuleType, *, default: bool = False) -> bool:
    """Проверяет флаг окружения ENV_FLAG (по умолчанию правило выключено: OFF)."""
    raw = os.environ.get(rule.ENV_FLAG)
    if raw is None or not raw.strip():
        return default
    val = raw.strip().lower()
    if val in _ENABLED_VALUES:
        return True
    if val in _DISABLED_VALUES:
        return False
    raise ValueError(
        f"Недопустимое значение {rule.ENV_FLAG}: {raw!r} (допустимы 0/1, false/true, off/on, no/yes)"
    )


def apply_group(
    text: str,
    spans: Sequence[Span],
    enabled_ids: Iterable[str] | None = None,
) -> list[Span]:
    """Последовательно применяет три правила группы b34 в строгом порядке."""
    cur = list(spans)
    if enabled_ids is not None:
        allowed = {enabled_ids} if isinstance(enabled_ids, str) else set(enabled_ids)
        selected = [
            rule for rule in RULES
            if rule.RULE_ID in allowed or rule.ENV_FLAG in allowed
        ]
    else:
        selected = [rule for rule in RULES if is_rule_enabled(rule)]

    for rule in selected:
        cur = rule.apply_spans(text, cur)
    return cur

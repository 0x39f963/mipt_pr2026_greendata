"""Реестр автономных правил группы reserve (ORDER_IDX=56..62) в строгом порядке применения."""
from __future__ import annotations

import os
from types import ModuleType
from typing import Iterable, Sequence

if __package__:
    from . import (
        r_birth_date_fn,
        r_card_cvv_fn,
        r_card_expiry_fn,
        r_card_pan_fn,
        r_organization_fp,
        r_password_fn,
    )
else:
    import r_birth_date_fn
    import r_card_cvv_fn
    import r_card_expiry_fn
    import r_card_pan_fn
    import r_organization_fp
    import r_password_fn

try:
    from pii.contracts import Span
except ImportError:  # pragma: no cover
    from typing import Any as Span  # type: ignore[assignment]

GROUP: str = "reserve"

# Строгий порядок шести правил группы (ORDER_IDX=61 в группу не входит):
RULES: tuple[ModuleType, ...] = (
    r_organization_fp,  # ORDER_IDX=56: ОРГАНИЗАЦИЯ-FP
    r_card_expiry_fn,   # ORDER_IDX=57: КАРТА_СРОК-FN (с встроенным базовым КАРТА_СРОК)
    r_card_cvv_fn,      # ORDER_IDX=58: КАРТА_CVV-FN
    r_password_fn,      # ORDER_IDX=59: ПАРОЛЬ-FN (с встроенным базовым ПАРОЛЬ)
    r_birth_date_fn,    # ORDER_IDX=60: ДАТА_РОЖДЕНИЯ-FN
    r_card_pan_fn,      # ORDER_IDX=62: КАРТА_PAN-FN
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
    """Последовательно применяет правила группы reserve в строгом порядке RULES.

    - Если enabled_ids is None: применяются правила, явно включённые через ENV_FLAG
      (по умолчанию все OFF).
    - Если enabled_ids задан: применяются только правила, чей RULE_ID (или ENV_FLAG)
      присутствует в enabled_ids, в строгом порядке RULES.
    - Входной список spans не мутируется.
    """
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

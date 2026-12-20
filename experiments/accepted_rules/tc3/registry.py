"""Реестр автономных правил группы tc3 (ORDER_IDX=63..65); правило для ТОКЕН сюда не входит."""
from __future__ import annotations

import os
from types import ModuleType
from typing import Iterable, Sequence

if __package__:
    from . import (
        r_tc3_login_fn,
        r_tc3_password_fn,
        r_tc3_tech_fp,
    )
else:
    import r_tc3_login_fn
    import r_tc3_password_fn
    import r_tc3_tech_fp

try:
    from pii.contracts import Span
except ImportError:  # pragma: no cover
    from typing import Any as Span  # type: ignore[assignment]

GROUP: str = "tc3"

# Строгий порядок трех правил группы; правило для ТОКЕН отклонено и не входит:
RULES: tuple[ModuleType, ...] = (
    r_tc3_login_fn,     # ORDER_IDX=63: ЛОГИН-FN
    r_tc3_tech_fp,      # ORDER_IDX=64: TECH-FP
    r_tc3_password_fn,  # ORDER_IDX=65: ПАРОЛЬ (включено в виде исключения, причина в шапке модуля)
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
    """Последовательно применяет правила группы tc3 в строгом порядке.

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

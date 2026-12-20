"""Реестр правил группы g6: список правил в порядке применения и включение по флагам окружения."""
from __future__ import annotations

import os
from types import ModuleType
from typing import Iterable, Sequence

if __package__:
    from . import (
        r_bik,
        r_card_pin_fn,
        r_cookie_fn,
        r_corr_account,
        r_index_fn,
        r_location_fn,
        r_token_fp,
        r_vu_fn,
    )
else:
    import r_bik
    import r_card_pin_fn
    import r_cookie_fn
    import r_corr_account
    import r_index_fn
    import r_location_fn
    import r_token_fp
    import r_vu_fn

try:
    from pii.contracts import Span
except ImportError:  # pragma: no cover
    from typing import Any as Span  # type: ignore[assignment]

GROUP: str = "g6"

# Порядок важен: каждое правило работает поверх результата предыдущих.
RULES: tuple[ModuleType, ...] = (
    r_corr_account,  # ORDER_IDX=47: КОРР_СЧЕТ
    r_bik,           # ORDER_IDX=48: БИК
    r_token_fp,      # ORDER_IDX=49: ТОКЕН, снятие лишних ответов
    r_cookie_fn,     # ORDER_IDX=51: COOKIE, добор пропусков
    r_card_pin_fn,   # ORDER_IDX=52: КАРТА_PIN, добор пропусков
    r_vu_fn,         # ORDER_IDX=53: ВУ_СЕРИЯ и ВУ_НОМЕР, добор пропусков
    r_location_fn,   # ORDER_IDX=54: МЕСТОПОЛОЖЕНИЕ, добор пропусков
    r_index_fn,      # ORDER_IDX=55: ИНДЕКС, добор пропусков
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
    """Последовательно применяет правила группы g6 в порядке RULES.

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

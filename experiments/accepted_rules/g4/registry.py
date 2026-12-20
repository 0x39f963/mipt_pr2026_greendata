"""Реестр правил группы g4: список правил в порядке применения и включение по флагам окружения."""
from __future__ import annotations

import os
from types import ModuleType
from typing import Iterable

if __package__:
    from . import (
        r_card_cvv,
        r_card_pin,
        r_email,
        r_iban,
        r_login,
        r_passport_div_code,
    )
else:
    import r_card_cvv
    import r_card_pin
    import r_email
    import r_iban
    import r_login
    import r_passport_div_code

try:
    from pii.contracts import Span
except ImportError:  # pragma: no cover
    from typing import Any as Span  # type: ignore[assignment]

GROUP: str = "g4"

# Порядок важен: каждое правило работает поверх результата предыдущих.
RULES: tuple[ModuleType, ...] = (
    r_card_cvv,           # ORDER_IDX=31: КАРТА_CVV
    r_card_pin,           # ORDER_IDX=32: КАРТА_PIN
    r_login,              # ORDER_IDX=33: ЛОГИН
    r_passport_div_code,  # ORDER_IDX=34: ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ
    r_iban,               # ORDER_IDX=35: IBAN
    r_email,              # ORDER_IDX=36: EMAIL
)

RULES_BY_ID: dict[str, ModuleType] = {rule.RULE_ID: rule for rule in RULES}
RULES_BY_ENV: dict[str, ModuleType] = {rule.ENV_FLAG: rule for rule in RULES}

_DISABLED_VALUES = frozenset({"0", "false", "off", "no"})


def is_rule_enabled(rule: ModuleType) -> bool:
    """Проверяет флаг окружения ENV_FLAG (по умолчанию правило включено)."""
    raw = os.environ.get(rule.ENV_FLAG)
    if raw is None or not raw.strip():
        return True
    return raw.strip().lower() not in _DISABLED_VALUES


def apply_group(
    text: str,
    spans: list[Span],
    enabled_ids: Iterable[str] | None = None,
) -> list[Span]:
    """Последовательно применяет правила группы g4 в порядке RULES.

    - Если enabled_ids is None: применяются все правила, у которых ENV_FLAG не выключен.
    - Если enabled_ids задан: применяются только правила, чей RULE_ID (или ENV_FLAG)
      присутствует в enabled_ids, в строгом порядке RULES.
    - Входной список spans не мутируется.
    """
    cur = list(spans)
    if enabled_ids is not None:
        allowed = set(enabled_ids)
        selected = [
            rule for rule in RULES
            if rule.RULE_ID in allowed or rule.ENV_FLAG in allowed
        ]
    else:
        selected = [rule for rule in RULES if is_rule_enabled(rule)]

    for rule in selected:
        cur = rule.apply_spans(text, cur)
    return cur

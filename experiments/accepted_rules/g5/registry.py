"""Реестр правил группы g5: список правил в порядке применения и включение по флагам окружения."""
from __future__ import annotations

import os
from types import ModuleType
from typing import Iterable

if __package__:
    from . import (
        r_account,
        r_card_pan,
        r_esp,
        r_first_name,
        r_ip,
        r_password_fp,
        r_patronymic,
        r_phone,
        r_settlement_account,
    )
else:
    import r_account
    import r_card_pan
    import r_esp
    import r_first_name
    import r_ip
    import r_password_fp
    import r_patronymic
    import r_phone
    import r_settlement_account

try:
    from pii.contracts import Span
except ImportError:  # pragma: no cover
    from typing import Any as Span  # type: ignore[assignment]

GROUP: str = "g5"

# Порядок важен: каждое правило работает поверх результата предыдущих.
RULES: tuple[ModuleType, ...] = (
    r_card_pan,            # ORDER_IDX=37: КАРТА_PAN
    r_first_name,          # ORDER_IDX=39: ИМЯ
    r_ip,                  # ORDER_IDX=40: IP
    r_patronymic,          # ORDER_IDX=41: ОТЧЕСТВО
    r_phone,               # ORDER_IDX=42: ТЕЛЕФОН
    r_esp,                 # ORDER_IDX=43: ЭСП
    r_settlement_account,  # ORDER_IDX=44: РАСЧЕТНЫЙ_СЧЕТ
    r_account,             # ORDER_IDX=45: СЧЕТ
    r_password_fp,         # ORDER_IDX=46: ПАРОЛЬ, снятие лишних ответов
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
    """Последовательно применяет правила группы g5 в порядке RULES.

    - Если enabled_ids is None: применяются все правила, у которых ENV_FLAG не выключен.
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

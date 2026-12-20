"""Реестр третьей группы правил постобработки: модули перечислены в порядке применения."""
from __future__ import annotations

import os
from types import ModuleType
from typing import Iterable

if __package__:
    from . import (
        r_birth_date,
        r_card_expiry,
        r_inn_ul,
        r_mac,
        r_osago,
        r_password,
        r_pts,
        r_snils,
        r_token,
        r_url,
        r_vu_number,
        r_vu_series,
    )
else:
    import r_birth_date
    import r_card_expiry
    import r_inn_ul
    import r_mac
    import r_osago
    import r_password
    import r_pts
    import r_snils
    import r_token
    import r_url
    import r_vu_number
    import r_vu_series

try:
    from pii.contracts import Span
except ImportError:  # pragma: no cover
    from typing import Any as Span  # type: ignore[assignment]

GROUP: str = "g3"

# Порядок применения важен: следующее правило видит ответы, уже добавленные предыдущими.
RULES: tuple[ModuleType, ...] = (
    r_token,        # ORDER_IDX=19: ТОКЕН
    r_birth_date,   # ORDER_IDX=20: ДАТА_РОЖДЕНИЯ
    r_inn_ul,       # ORDER_IDX=21: ИНН_ЮЛ
    r_card_expiry,  # ORDER_IDX=22: КАРТА_СРОК
    r_snils,        # ORDER_IDX=23: СНИЛС
    r_vu_number,    # ORDER_IDX=24: ВУ_НОМЕР
    r_vu_series,    # ORDER_IDX=25: ВУ_СЕРИЯ
    r_pts,          # ORDER_IDX=26: ПТС
    r_password,     # ORDER_IDX=27: ПАРОЛЬ
    r_mac,          # ORDER_IDX=28: MAC
    r_url,          # ORDER_IDX=29: URL
    r_osago,        # ORDER_IDX=30: ОСАГО
)

RULES_BY_ID: dict[str, ModuleType] = {rule.RULE_ID: rule for rule in RULES}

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
    """Последовательно применяет правила третьей группы в порядке списка RULES.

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

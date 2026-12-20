"""Реестр второй группы правил постобработки.

Правила применяются строго в порядке списка RULES:
  ПАСПОРТ_НОМЕР (+ ПАСПОРТ_СЕРИЯ) -> SWIFT -> МЕСТОПОЛОЖЕНИЕ -> БАНК ->
  ИНН_ФЛ -> ОГРН -> ГОРОД -> ОТРАСЛЬ -> ФАМИЛИЯ -> ОРГАНИЗАЦИЯ.
Порядок важен: следующее правило видит ответы, уже исправленные предыдущими.

Работает без внешних путей, GPU и сети.
"""
from __future__ import annotations

import os
from types import ModuleType
from typing import Collection, Mapping, Sequence

from pii.contracts import Span

if __package__:
    from . import (
        r_bank,
        r_city,
        r_industry,
        r_inn_fl,
        r_location,
        r_ogrn,
        r_organization,
        r_passport_number_series,
        r_surname,
        r_swift,
    )
else:
    import r_bank
    import r_city
    import r_industry
    import r_inn_fl
    import r_location
    import r_ogrn
    import r_organization
    import r_passport_number_series
    import r_surname
    import r_swift

GROUP: str = "g2"

RULES: list[ModuleType] = [
    r_passport_number_series,  # 1:  ПАСПОРТ_НОМЕР + ПАСПОРТ_СЕРИЯ
    r_swift,                   # 2:  SWIFT
    r_location,                # 3:  МЕСТОПОЛОЖЕНИЕ
    r_bank,                    # 4:  БАНК
    r_inn_fl,                  # 5:  ИНН_ФЛ
    r_ogrn,                    # 6:  ОГРН
    r_city,                    # 7:  ГОРОД
    r_industry,                # 8:  ОТРАСЛЬ
    r_surname,                 # 9:  ФАМИЛИЯ
    r_organization,            # 10: ОРГАНИЗАЦИЯ
]

RULES_BY_ID: dict[str, ModuleType] = {rule.RULE_ID: rule for rule in RULES}
ENV_FLAGS: tuple[str, ...] = tuple(rule.ENV_FLAG for rule in RULES)

_TRUE_FLAGS: frozenset[str] = frozenset({"1", "true", "yes", "on"})
_FALSE_FLAGS: frozenset[str] = frozenset({"", "0", "false", "no", "off"})


def enabled_ids_from_env(
    env: Mapping[str, str] | None = None,
    *,
    default: bool = False,
) -> list[str]:
    """Разбирает переменные окружения PII_B19_* в упорядоченный список RULE_ID."""
    source = os.environ if env is None else env
    enabled: list[str] = []
    for rule in RULES:
        raw = source.get(rule.ENV_FLAG)
        if raw is None:
            if default:
                enabled.append(rule.RULE_ID)
            continue
        val = raw.strip().lower()
        if val in _TRUE_FLAGS:
            enabled.append(rule.RULE_ID)
        elif val in _FALSE_FLAGS:
            continue
        else:
            raise ValueError(
                f"Недопустимое значение {rule.ENV_FLAG}: {raw!r} (допустимы 0/1, false/true)"
            )
    return enabled


def apply_group(
    text: str,
    spans: Sequence[Span],
    enabled_ids: Collection[str] | None = None,
) -> list[Span]:
    """Последовательно применяет правила второй группы в порядке списка RULES.

    Если enabled_ids is None, применяются все правила группы.
    Если enabled_ids задан, применяются только правила с RULE_ID из enabled_ids
    (в каноническом порядке RULES).
    """
    text_len = len(text)
    if text_len == 0:
        return []

    cur: list[Span] = [
        sp for sp in spans if 0 <= int(sp.start) < int(sp.end) <= text_len
    ]
    allowed = None if enabled_ids is None else set(enabled_ids)

    for rule in RULES:
        if allowed is not None and rule.RULE_ID not in allowed:
            continue
        cur = rule.apply_spans(text, cur)
    return cur

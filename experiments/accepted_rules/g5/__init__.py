"""Группа правил g5: автономные правила последнего шага и функция их последовательного применения."""
from __future__ import annotations

from .registry import GROUP, RULES, RULES_BY_ENV, RULES_BY_ID, apply_group, is_rule_enabled

__all__ = [
    "GROUP",
    "RULES",
    "RULES_BY_ENV",
    "RULES_BY_ID",
    "apply_group",
    "is_rule_enabled",
]

"""Автономные правила группы tc3 для журналов и технических текстов (ORDER_IDX=63..65)."""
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

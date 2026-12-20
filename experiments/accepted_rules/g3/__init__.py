"""Третья группа правил постобработки: автономные модули правил и их реестр."""
from __future__ import annotations

from .registry import GROUP, RULES, RULES_BY_ID, apply_group, is_rule_enabled

__all__ = ["GROUP", "RULES", "RULES_BY_ID", "apply_group", "is_rule_enabled"]

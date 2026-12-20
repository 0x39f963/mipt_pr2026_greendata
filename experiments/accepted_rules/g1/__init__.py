"""Первая группа правил постобработки: автономные модули правил и их реестр."""
from .registry import GROUP, RULES, RULES_BY_FLAG, RULES_BY_ID, apply_group

__all__ = ["GROUP", "RULES", "RULES_BY_ID", "RULES_BY_FLAG", "apply_group"]

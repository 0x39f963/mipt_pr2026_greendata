"""Вторая группа правил постобработки: автономные модули правил и их реестр."""
from __future__ import annotations

from .registry import ENV_FLAGS, GROUP, RULES, RULES_BY_ID, apply_group, enabled_ids_from_env

__all__ = [
    "GROUP",
    "RULES",
    "RULES_BY_ID",
    "ENV_FLAGS",
    "apply_group",
    "enabled_ids_from_env",
]

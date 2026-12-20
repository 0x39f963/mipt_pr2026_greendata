"""Пакет автономных правил группы b34: COOKIE, ЗАРПЛАТА и ОТРАСЛЬ."""
from . import (
    r_clean_cookie,
    r_clean_salary,
    r_v1_industry,
    registry,
    v1_industry_cands,
)
from .registry import GROUP, RULES, RULES_BY_ENV, RULES_BY_ID, apply_group

__all__ = [
    "GROUP",
    "RULES",
    "RULES_BY_ENV",
    "RULES_BY_ID",
    "apply_group",
    "r_clean_cookie",
    "r_clean_salary",
    "r_v1_industry",
    "registry",
    "v1_industry_cands",
]

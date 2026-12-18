"""Сравнение дополнений после завершения полного конвейера candidate."""

from experiments import team_salary

VARIANTS = {"salary": (team_salary.apply,)}


def apply(text, found, variant):
    for step in VARIANTS[variant]:
        found = step(text, found)
    return found

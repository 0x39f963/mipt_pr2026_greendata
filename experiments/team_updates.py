"""Сравнение дополнений после завершения полного конвейера candidate."""

from experiments import team_banks, team_salary

VARIANTS = {
    "salary": (team_salary.apply,),
    "banks": (team_banks.apply,),
    "combined": (team_salary.apply, team_banks.apply),
}


def apply(text, found, variant):
    for step in VARIANTS[variant]:
        found = step(text, found)
    return found

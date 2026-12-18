"""Проверка ячейки под зарплатным заголовком по методу из PR №1."""

from experiments import pay_pass
from pii.contracts import Span


def _salary_column(header: str) -> str | None:
    # Роль цены позволила бы apply_table удалить прежнюю находку.
    if pay_pass._role(header) == "salary" and pay_pass._SUFFIX.search(header):
        return "salary_unit"
    return None


def apply(text: str, found: list[Span]) -> list[Span]:
    """Дополняем готовый ответ только целыми суммами в подтверждённой колонке."""
    if not any(sep in text for sep in ("|", "\t", ";")):
        return found
    return pay_pass.apply_table(text, sorted(found, key=lambda s: s.start), role=_salary_column)

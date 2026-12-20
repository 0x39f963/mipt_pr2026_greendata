"""Реестр первой группы правил: модули перечислены в порядке применения (по ORDER_IDX)."""
from __future__ import annotations

from types import ModuleType
from typing import Iterable, Sequence

from pii.contracts import Span

if __package__:
    from . import (
        r_dom_kvartira,
        r_geolokaciya,
        r_indeks,
        r_pasport_kem_vydan,
        r_r3,
        r_r4,
        r_ulica,
        r_vin,
    )
else:
    import r_dom_kvartira
    import r_geolokaciya
    import r_indeks
    import r_pasport_kem_vydan
    import r_r3
    import r_r4
    import r_ulica
    import r_vin

GROUP = "g1"

RULES: list[ModuleType] = [
    r_r3,
    r_r4,
    r_geolokaciya,
    r_vin,
    r_indeks,
    r_pasport_kem_vydan,
    r_dom_kvartira,
    r_ulica,
]

RULES_BY_ID: dict[str, ModuleType] = {mod.RULE_ID: mod for mod in RULES}
RULES_BY_FLAG: dict[str, ModuleType] = {mod.ENV_FLAG: mod for mod in RULES}


def apply_group(
    text: str,
    spans: Sequence[Span],
    enabled_ids: Iterable[str] | None = None,
) -> list[Span]:
    """Последовательно применяет правила первой группы в порядке списка RULES.

    Если enabled_ids is None, применяются все правила группы.
    Иначе применяются только правила, чьи RULE_ID или ENV_FLAG входят в enabled_ids.
    """
    text_len = len(text)
    if text_len == 0:
        return []
    cur: list[Span] = [s for s in spans if 0 <= s.start < s.end <= text_len]
    if enabled_ids is None:
        selected = RULES
    else:
        allowed = {enabled_ids} if isinstance(enabled_ids, str) else set(enabled_ids)
        selected = [m for m in RULES if m.RULE_ID in allowed or m.ENV_FLAG in allowed]
    for mod in selected:
        cur = mod.apply_spans(text, cur)
    return cur

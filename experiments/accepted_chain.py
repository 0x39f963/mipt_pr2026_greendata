"""Единая точка вызова цепочки принятых правил постобработки и дополнительных групп правил.

Модуль автономен: не читает внешних путей, не требует видеокарты и сети, поэтому работает в образе поставки.
Все переключатели по умолчанию выключены, и тогда результат совпадает с конвейером без цепочки.

Переключатели:
- общие флаги принятой цепочки; каждый следующий включает больше правил, чем предыдущий. Вместе с ними
  включаются и обязательные предварительные фильтры (R18, правило оклада K, границы города R2), если их
  явно не выключили значением 0:
  * PII_B19_ALL=1       — группы g1..g4 (36 правил);
  * PII_B20_ALL=1       — плюс КАРТА_PAN, ИМЯ, IP, ОТЧЕСТВО, ТЕЛЕФОН, ЭСП (42);
  * PII_B21_ALL=1       — плюс РАСЧЕТНЫЙ_СЧЕТ и СЧЕТ (44);
  * PII_B22_ALL=1       — плюс снятие ложных ПАРОЛЬ (45);
  * PII_B25_ALL=1       — плюс группа g6: КОРР_СЧЕТ, БИК, снятие ложных ТОКЕН (48);
  * PII_B28_ALL=1       — плюс добор COOKIE, КАРТА_PIN и ВУ (51);
  * PII_B30_ALL=1       — плюс добор МЕСТОПОЛОЖЕНИЕ и ИНДЕКС (53);
  * PII_ACCEPTED_ALL=1  — все принятые правила (53) и границы города R2_geo, без резервной группы;
- резервная группа из 6 правил, независимая от общих флагов:
  * PII_RESERVE_ALL=1   — включает резервные правила строго после принятой цепочки. Вместе с
                          PII_ACCEPTED_ALL=1 получается полная цепочка: R2_geo, 53 принятых и 6 резервных.
                          Без PII_ACCEPTED_ALL включаются только резервные правила, без предварительных фильтров;
- группа tc3 из 3 правил (без правила для ТОКЕН, оно отклонено):
  * PII_B32_ALL=1       — предварительные фильтры, R2_geo, группы g1..g6, резерв и tc3
                          (tc3_login_fn -> tc3_tech_fp -> tc3_password_fn). Отдельные правила можно выключить,
                          например PII_B32_ALL=1 PII_TC3_PASSWORD_FN=0.
                          Правило ПАРОЛЬ в tc3 включено как исключение: на отложенной выборке у него 16 верных
                          добавлений на 4 ошибочных (25 % при допустимых 20 %), на трёх остальных срезах 96 на 1;
- флаги отдельных правил (rule.ENV_FLAG: PII_B19_*, PII_B20_*, PII_B23_*, PII_RESERVE_*, PII_TC3_*)
  переопределяют общий флаг: 0 выключает правило, 1 включает одно это правило.
Недопустимое значение или неподдерживаемый профиль сразу поднимают ValueError: запуск останавливается с кодом 1,
а не продолжается с непонятным составом правил.
"""
from __future__ import annotations

from importlib import import_module
import os
from types import ModuleType
from typing import Mapping, Sequence

from experiments.accepted_rules.b34 import registry as b34_reg
from experiments.accepted_rules.g1 import registry as g1_reg
from experiments.accepted_rules.g2 import registry as g2_reg
from experiments.accepted_rules.g3 import registry as g3_reg
from experiments.accepted_rules.g4 import registry as g4_reg
from experiments.accepted_rules.g5 import registry as g5_reg
from experiments.accepted_rules.reserve import registry as reserve_reg
from experiments.accepted_rules.tc3 import registry as tc3_reg
from pii.contracts import Span

_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_FALSE_FLAGS = frozenset({"", "0", "false", "no", "off"})

# Дополнительные группы подключаются по имени: достаточно добавить пакет experiments/accepted_rules/gN
# с registry.py (список RULES), и он встанет в конец цепочки. Отсутствующие пакеты пропускаются.
EXTRA_GROUPS: tuple[str, ...] = ("g6", "g7")


def _load_extra_groups() -> tuple[tuple[str, tuple[ModuleType, ...]], ...]:
    loaded: list[tuple[str, tuple[ModuleType, ...]]] = []
    for gname in EXTRA_GROUPS:
        try:
            reg = import_module(f"experiments.accepted_rules.{gname}.registry")
        except ModuleNotFoundError:
            continue
        loaded.append((gname, tuple(reg.RULES)))
    return tuple(loaded)


_EXTRA_LOADED = _load_extra_groups()

# Порядок правил закреплен: g1, g2, g3, g4, g5, затем дополнительные группы из EXTRA_GROUPS (g6).
# Правила меняют общий список интервалов, поэтому от порядка зависит итоговый ответ.
ALL_RULES: tuple[ModuleType, ...] = (
    tuple(g1_reg.RULES)
    + tuple(g2_reg.RULES)
    + tuple(g3_reg.RULES)
    + tuple(g4_reg.RULES)
    + tuple(g5_reg.RULES)
    + tuple(mod for _, mods in _EXTRA_LOADED for mod in mods)
)

# Сколько первых правил цепочки включает каждый общий флаг.
B19_COUNT = 36  # группы g1..g4
B20_COUNT = 42  # + КАРТА_PAN, ИМЯ, IP, ОТЧЕСТВО, ТЕЛЕФОН, ЭСП
B21_COUNT = 44  # + РАСЧЕТНЫЙ_СЧЕТ, СЧЕТ
B22_COUNT = 45  # + снятие ложных ПАРОЛЬ
B25_COUNT = 48  # + g6: КОРР_СЧЕТ, БИК, снятие ложных ТОКЕН
B28_COUNT = 51  # + g6: добор COOKIE, КАРТА_PIN, ВУ
B30_COUNT = 53  # + g6: добор МЕСТОПОЛОЖЕНИЕ, ИНДЕКС
ACCEPTED_COUNT = len(ALL_RULES)

assert ACCEPTED_COUNT == B30_COUNT == 53, f"Ожидалось 53 чистых правил, получено {ACCEPTED_COUNT}"

MASTER_TIERS: tuple[tuple[str, int], ...] = (
    ("PII_B19_ALL", B19_COUNT),
    ("PII_B20_ALL", B20_COUNT),
    ("PII_B21_ALL", B21_COUNT),
    ("PII_B22_ALL", B22_COUNT),
    ("PII_B25_ALL", B25_COUNT),
    ("PII_B28_ALL", B28_COUNT),
    ("PII_B30_ALL", B30_COUNT),
    ("PII_ACCEPTED_ALL", ACCEPTED_COUNT),
)
MASTER_FLAGS: tuple[str, ...] = tuple(name for name, _ in MASTER_TIERS)
RULES_BY_ID: dict[str, ModuleType] = {mod.RULE_ID: mod for mod in ALL_RULES}
RULES_BY_ENV: dict[str, ModuleType] = {mod.ENV_FLAG: mod for mod in ALL_RULES}

# Резервная группа не входит в PII_ACCEPTED_ALL: ее включает PII_RESERVE_ALL или флаги PII_RESERVE_* по одному.
RESERVE_MASTER_FLAG: str = "PII_RESERVE_ALL"
RESERVE_RULES: tuple[ModuleType, ...] = tuple(reserve_reg.RULES)
RESERVE_COUNT: int = len(RESERVE_RULES)
assert RESERVE_COUNT == 6, f"Ожидалось 6 чистых резервных правил, получено {RESERVE_COUNT}"
RESERVE_BY_ID: dict[str, ModuleType] = {mod.RULE_ID: mod for mod in RESERVE_RULES}
RESERVE_BY_ENV: dict[str, ModuleType] = {mod.ENV_FLAG: mod for mod in RESERVE_RULES}

# Группа tc3: 3 правила, выполняются после резервной группы.
B32_MASTER_FLAG: str = "PII_B32_ALL"
TC3_RULES: tuple[ModuleType, ...] = tuple(tc3_reg.RULES)
TC3_COUNT: int = len(TC3_RULES)
assert TC3_COUNT == 3, f"Ожидалось 3 правила TC3, получено {TC3_COUNT}"
TC3_BY_ID: dict[str, ModuleType] = {mod.RULE_ID: mod for mod in TC3_RULES}
TC3_BY_ENV: dict[str, ModuleType] = {mod.ENV_FLAG: mod for mod in TC3_RULES}

# Поставляемый состав под PII_B34_ALL: 53 правила g1..g6 (с добором COOKIE), 6 резервных, 3 из tc3
# (в tc3_tech_fp 21 подправило) и 3 правила группы b34: COOKIE -> ЗАРПЛАТА -> ОТРАСЛЬ.
# Итого 65 модулей accepted_rules и R2_geo, всего 66 правил.
B34_MASTER_FLAG: str = "PII_B34_ALL"
B34_RULES: tuple[ModuleType, ...] = tuple(b34_reg.RULES)
B34_COUNT: int = len(B34_RULES)
assert B34_COUNT == 3, f"Ожидалось 3 новых правила B34, получено {B34_COUNT}"
B34_BY_ID: dict[str, ModuleType] = {mod.RULE_ID: mod for mod in B34_RULES}
B34_BY_ENV: dict[str, ModuleType] = {mod.ENV_FLAG: mod for mod in B34_RULES}
B34_CHAIN_LEN: int = ACCEPTED_COUNT + RESERVE_COUNT + TC3_COUNT + B34_COUNT
assert B34_CHAIN_LEN == 65, f"Ожидалось 65 модулей в B34 accepted_rules, получено {B34_CHAIN_LEN}"


def _parse_bool_raw(name: str, raw: str | None) -> bool | None:
    if raw is None:
        return None
    val = raw.strip().lower()
    if val in _TRUE_FLAGS:
        return True
    if val in _FALSE_FLAGS:
        return False
    raise ValueError(f"Недопустимое значение {name} (допустимы 0/1, false/true)")


def resolve_accepted_rules(
    profile: str,
    allowed_profiles: Sequence[str],
    env: Mapping[str, str] | None = None,
) -> tuple[tuple[ModuleType, ...], bool]:
    """Возвращает (упорядоченный кортеж включённых правил, включён ли какой-либо общий флаг цепочки)."""
    source = os.environ if env is None else env
    is_allowed = profile in allowed_profiles

    max_tier = 0
    for flag_name, count in MASTER_TIERS:
        raw = source.get(flag_name)
        if not is_allowed:
            if raw not in (None, ""):
                raise ValueError(
                    f"Переключатель {flag_name} поддерживается только в профилях " + " и ".join(allowed_profiles)
                )
            continue
        parsed = _parse_bool_raw(flag_name, raw)
        if parsed:
            max_tier = max(max_tier, count)

    raw_b32_master = source.get(B32_MASTER_FLAG)
    if not is_allowed:
        if raw_b32_master not in (None, ""):
            raise ValueError(
                f"Переключатель {B32_MASTER_FLAG} поддерживается только в профилях " + " и ".join(allowed_profiles)
            )
        b32_master = False
    else:
        b32_master = bool(_parse_bool_raw(B32_MASTER_FLAG, raw_b32_master))

    raw_b34_master = source.get(B34_MASTER_FLAG)
    if not is_allowed:
        if raw_b34_master not in (None, ""):
            raise ValueError(
                f"Переключатель {B34_MASTER_FLAG} поддерживается только в профилях " + " и ".join(allowed_profiles)
            )
        b34_master = False
    else:
        b34_master = bool(_parse_bool_raw(B34_MASTER_FLAG, raw_b34_master))

    if b32_master and b34_master:
        raise ValueError(f"Нельзя одновременно включать {B32_MASTER_FLAG} и {B34_MASTER_FLAG}")

    if b32_master or b34_master:
        max_tier = max(max_tier, ACCEPTED_COUNT)

    master_enabled = max_tier > 0
    selected: list[ModuleType] = []
    for idx, mod in enumerate(ALL_RULES):
        flag_name = mod.ENV_FLAG
        raw = source.get(flag_name)
        if not is_allowed:
            if raw not in (None, ""):
                raise ValueError(
                    f"Переключатель {flag_name} поддерживается только в профилях " + " и ".join(allowed_profiles)
                )
            continue
        parsed = _parse_bool_raw(flag_name, raw)
        if parsed is None:
            enabled = idx < max_tier
        else:
            enabled = parsed
        if enabled:
            selected.append(mod)

    # Резервная группа (6 правил) идет после принятой цепочки и не зависит от PII_ACCEPTED_ALL.
    raw_res_master = source.get(RESERVE_MASTER_FLAG)
    if not is_allowed:
        if raw_res_master not in (None, ""):
            raise ValueError(
                f"Переключатель {RESERVE_MASTER_FLAG} поддерживается только в профилях " + " и ".join(allowed_profiles)
            )
        reserve_master = False
    else:
        reserve_master = bool(_parse_bool_raw(RESERVE_MASTER_FLAG, raw_res_master))
    reserve_master = reserve_master or b32_master or b34_master

    for mod in RESERVE_RULES:
        flag_name = mod.ENV_FLAG
        raw = source.get(flag_name)
        if not is_allowed:
            if raw not in (None, ""):
                raise ValueError(
                    f"Переключатель {flag_name} поддерживается только в профилях " + " и ".join(allowed_profiles)
                )
            continue
        parsed = _parse_bool_raw(flag_name, raw)
        enabled = reserve_master if parsed is None else parsed
        if enabled:
            selected.append(mod)

    # Группа tc3 идет после резервной: tc3_login_fn -> tc3_tech_fp -> tc3_password_fn.
    tc3_master = b32_master or b34_master
    for mod in TC3_RULES:
        flag_name = mod.ENV_FLAG
        raw = source.get(flag_name)
        if not is_allowed:
            if raw not in (None, ""):
                raise ValueError(
                    f"Переключатель {flag_name} поддерживается только в профилях " + " и ".join(allowed_profiles)
                )
            continue
        parsed = _parse_bool_raw(flag_name, raw)
        enabled = tc3_master if parsed is None else parsed
        if enabled:
            selected.append(mod)

    # Группа b34 идет последней, после правила ПАРОЛЬ из tc3: COOKIE -> ЗАРПЛАТА -> ОТРАСЛЬ.
    for mod in B34_RULES:
        flag_name = mod.ENV_FLAG
        raw = source.get(flag_name)
        if not is_allowed:
            if raw not in (None, ""):
                raise ValueError(
                    f"Переключатель {flag_name} поддерживается только в профилях " + " и ".join(allowed_profiles)
                )
            continue
        parsed = _parse_bool_raw(flag_name, raw)
        enabled = b34_master if parsed is None else parsed
        if enabled:
            selected.append(mod)

    return tuple(selected), master_enabled


def apply(text: str, spans: Sequence[Span], rules: Sequence[ModuleType]) -> list[Span]:
    """Последовательно применяет выбранные правила цепочки в закрепленном порядке."""
    if not rules:
        return list(spans)
    text_len = len(text)
    if text_len == 0:
        return []
    cur: list[Span] = [s for s in spans if 0 <= s.start < s.end <= text_len]
    for mod in rules:
        cur = mod.apply_spans(text, cur)
    return cur


def stage_modules() -> dict[str, str]:
    """Карта каталогов и модулей accepted_rules для tools/stage_upgrade.py."""
    groups = {
        "g1": g1_reg.RULES,
        "g2": g2_reg.RULES,
        "g3": g3_reg.RULES,
        "g4": g4_reg.RULES,
        "g5": g5_reg.RULES,
        **{gname: mods for gname, mods in _EXTRA_LOADED},
        "reserve": RESERVE_RULES,
        "tc3": TC3_RULES,
        "b34": B34_RULES,
    }
    out: dict[str, str] = {"experiments/accepted_rules": "__init__"}
    for gname, mods in groups.items():
        names = ["__init__", "registry"] + [m.__name__.rsplit(".", 1)[-1] for m in mods]
        if gname == "b34":
            names.append("v1_industry_cands")
        out[f"experiments/accepted_rules/{gname}"] = " ".join(names)
    return out

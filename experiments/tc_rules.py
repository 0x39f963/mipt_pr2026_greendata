"""Переключатель для подключения внешних файлов правил постобработки (по умолчанию выключен).

Включается переменной окружения PII_TC_RULES со списком спецификаций через запятую:
    PII_TC_RULES=/path/to/rules.py,/path/to/other.py:rule_fn

Каждое правило имеет контракт fn(text: str, spans: list) -> list, где элементы входного списка
поддерживают одновременно атрибуты (.start, .end, .type, .confidence, .source) и
индексацию ([0], [1], [2], list(s)): так подходят правила, написанные в любом из двух стилей.
Несуществующий файл, пустая запись или отсутствующая функция немедленно останавливают запуск
(fail-closed, код 1). Работает только на CPU, без GPU и без сети.
"""
from __future__ import annotations

import hashlib
import importlib.util
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, NamedTuple, Sequence

from pii.contracts import ResourceLoadError, Span
from pii.labels import CLASSES


class SpanView(NamedTuple):
    """Адаптер спана: поддерживает одновременно .start/.end/.type и [0]/[1]/[2]/list(s)."""

    start: int
    end: int
    type: str
    confidence: float
    source: str


@dataclass(frozen=True)
class TCRuleSpec:
    """Проверенная спецификация одного внешнего правила."""

    path: Path
    func_name: str
    label: str


@dataclass(frozen=True)
class LoadedTCRule:
    """Загруженная функция внешнего правила."""

    spec: TCRuleSpec
    func: Callable[[str, list[SpanView]], Any]


def parse_tc_specs(raw: str) -> tuple[TCRuleSpec, ...]:
    """Разбирает PII_TC_RULES и проверяет существование файлов до загрузки моделей."""
    parts = [p.strip() for p in raw.split(",")]
    if not parts or any(not p for p in parts):
        raise ValueError("Некорректный список PII_TC_RULES (обнаружен пустой элемент)")
    specs: list[TCRuleSpec] = []
    for item in parts:
        # Допускаем формат PATH или PATH:func_name (двоеточие отделяет имя Python-функции).
        func_name = "apply"
        raw_path = item
        if ":" in item:
            left, right = item.rsplit(":", 1)
            if not left.strip() or not right.strip() or not right.strip().isidentifier():
                raise ValueError(f"Некорректная спецификация правила в PII_TC_RULES: {item!r}")
            raw_path, func_name = left.strip(), right.strip()
        p = Path(raw_path)
        if not p.is_file():
            raise ValueError(f"Файл правила PII_TC_RULES не найден: {p}")
        label = f"{p.parent.name}:{p.stem}:{func_name}"
        specs.append(TCRuleSpec(path=p, func_name=func_name, label=label))
    return tuple(specs)


def resolve_tc_specs(profile: str, allowed_profiles: Sequence[str]) -> tuple[TCRuleSpec, ...]:
    """Проверяет переменную окружения PII_TC_RULES (по умолчанию пусто -> OFF)."""
    raw = os.environ.get("PII_TC_RULES")
    if raw is None or not raw.strip():
        return ()
    if profile not in allowed_profiles:
        raise ValueError(
            "Переключатель PII_TC_RULES поддерживается только в профилях " + " и ".join(allowed_profiles)
        )
    return parse_tc_specs(raw)


def load_rules(specs: Sequence[TCRuleSpec]) -> tuple[LoadedTCRule, ...]:
    """Загружает модули правил с диска; любая ошибка даёт ResourceLoadError (fail-closed)."""
    loaded: list[LoadedTCRule] = []
    for idx, spec in enumerate(specs):
        try:
            digest = hashlib.sha256(str(spec.path.resolve()).encode("utf-8")).hexdigest()[:12]
            mod_name = f"_pii_tc_rule_{idx}_{digest}"
            mod_spec = importlib.util.spec_from_file_location(mod_name, spec.path)
            if mod_spec is None or mod_spec.loader is None:
                raise ImportError(f"Не удалось создать загрузчик для {spec.path}")
            module = importlib.util.module_from_spec(mod_spec)
            mod_spec.loader.exec_module(module)
            fn = getattr(module, spec.func_name, None)
            if not callable(fn):
                raise AttributeError(f"В {spec.path.name} отсутствует вызываемая функция {spec.func_name}")
            loaded.append(LoadedTCRule(spec=spec, func=fn))
        except ResourceLoadError:
            raise
        except Exception as exc:
            raise ResourceLoadError(f"PII_TC_RULES ({spec.label})", exc) from exc
    return tuple(loaded)


def _to_span(item: Any, text_len: int, index: dict[tuple[int, int, str], Span], default_source: str) -> Span:
    if isinstance(item, Span):
        if not (0 <= item.start < item.end <= text_len):
            raise ValueError(f"Правило TC вернуло границы вне текста: ({item.start}, {item.end}) при len={text_len}")
        return item
    if hasattr(item, "start") and hasattr(item, "end") and hasattr(item, "type"):
        a, b, typ = int(item.start), int(item.end), str(item.type)
        conf = getattr(item, "confidence", None)
        src = getattr(item, "source", None)
    else:
        a, b, typ = int(item[0]), int(item[1]), str(item[2])
        conf = item[3] if len(item) >= 4 else None
        src = item[4] if len(item) >= 5 else None
    if not (0 <= a < b <= text_len):
        raise ValueError(f"Правило TC вернуло границы вне текста: ({a}, {b}) при len={text_len}")
    if typ not in CLASSES:
        raise ValueError(f"Правило TC вернуло неизвестный тип: {typ!r}")
    prev = index.get((a, b, typ))
    if prev is not None and conf is None and src is None:
        return prev
    eff_conf = float(conf) if conf is not None else (prev.confidence if prev is not None else 0.9)
    eff_src = str(src) if src is not None else (prev.source if prev is not None else default_source)
    return Span(a, b, typ, eff_conf, eff_src)


def apply(text: str, found: Sequence[Span], rules: Sequence[LoadedTCRule]) -> list[Span]:
    """Последовательно применяет загруженные внешние правила к спанам одного документа."""
    cur = list(found)
    text_len = len(text)
    for rule in rules:
        index = {(s.start, s.end, s.type): s for s in cur}
        views = [SpanView(s.start, s.end, s.type, s.confidence, s.source) for s in cur]
        raw_out = rule.func(text, views)
        cur = [
            _to_span(item, text_len, index, default_source=f"tc:{rule.spec.label}")
            for item in raw_out
        ]
    return cur

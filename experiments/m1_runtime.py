"""Необязательная ступень дообученной модели M1 по 51 типу ПДн (по умолчанию выключена).

Включается переменными окружения:
- PII_M1=<путь к весам .pt>
- PII_M1_TYPES=<список типов через запятую или ALL>
- PII_M1_THR=<путь к файлу явных порогов по типам (JSON или ТИП=порог; без default)>
- PII_M1_MODEL_DIR=<опциональный путь к каталогу базового энкодера/токенизатора>

Ступень стоит в самом конце конвейера: после PAN, GUARD2, фильтров R18, правила оклада K, границ R2 и правил PII_TC_RULES.
Добавляет находки только на свободные интервалы (базовые находки не удаляются и не меняются),
спор двух новых ответов решает запас над порогом (score - thr[type]); добавленные находки проходят лёгкую
проверку: CONTAINERS, without_captions, pan_context, pin_allowed,
форматный фильтр (_loose_ok). Работает на GPU и без GPU на CPU.
"""
from __future__ import annotations

import json
import math
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Sequence

import numpy as np

from experiments import audit_updates
from experiments.candidate import pin_allowed
from pii.contracts import ResourceLoadError, Span
from pii.labels import CLASSES
from pii.pipeline import _inside as _inside_container
from pii.rules.scope import without_captions

TYPES_51: tuple[str, ...] = tuple(sorted(CLASSES))
ASSEMBLY_THRESHOLD: float = 0.5
BEGIN_THRESHOLD: float = 0.5
POSITION_ONLY_TYPE: str = "ДОЛЖНОСТЬ"
POSITION_ONLY_THRESHOLD: float = 0.7
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_FALSE_FLAGS = frozenset({"", "0", "false", "no", "off"})

# Деление на слова то же, что при подготовке обучающей разметки: иначе границы слов модели и сборки разойдутся.
_WORD_RE = re.compile(r"[^\W_]+|[^\s]", re.UNICODE)

# Подрезка краёв поля по правилам разметки: подпись поля («Токен:», «ФИО» и т. п.) в ответ не входит.
# Совпадает с подрезкой, которая применялась при обучении модели.
_CAPTION_PREFIXES: dict[str, re.Pattern[str]] = {
    "ТОКЕН": re.compile(
        r"^(?:authorization\s*[:=]\s*)?(?:bearer|token|basic|api[_ -]?key|access[_ -]?token|auth[_ -]?token|secret[_ -]?key|токен|ключ)\s*[:=\s]\s*",
        re.I,
    ),
    "ПАРОЛЬ": re.compile(r"^(?:password|passwd|pass|pwd|пароль|секрет)\s*[:=]\s*|^пароль\s+", re.I),
    "ЛОГИН": re.compile(
        r"^(?:login|username|user[_ -]?name|user|account|логин|пользователь|уч[её]тная\s+запись)\s*[:=]\s*|^логин\s+",
        re.I,
    ),
    "ИНН_ФЛ": re.compile(r"^(?:инн(?:\s+фл)?|inn)\s*[:=№#]?\s*", re.I),
    "ИНН_ЮЛ": re.compile(r"^(?:инн(?:\s+юл)?|inn)\s*[:=№#]?\s*", re.I),
    "ОГРН": re.compile(r"^(?:огрн(?:ип)?|ogrn)\s*[:=№#]?\s*", re.I),
    "СНИЛС": re.compile(r"^(?:снилс|snils)\s*[:=№#]?\s*", re.I),
    "БИК": re.compile(r"^(?:бик|bik)\s*[:=№#]?\s*", re.I),
    "SWIFT": re.compile(r"^(?:swift(?:/bic)?|bic)\s*[:=]\s*|^swift\s+", re.I),
    "IBAN": re.compile(r"^iban\s*[:=]?\s*", re.I),
    "ТЕЛЕФОН": re.compile(
        r"^(?:тел(?:ефон)?\.?|моб(?:ильный)?\.?|phone|tel\.?|mob\.?)\s*[:=]\s*|^(?:тел\.?|телефон)\s+",
        re.I,
    ),
    "EMAIL": re.compile(r"^(?:e-?mail|эл\.?\s*почта|почта|mailto)\s*[:=]\s*", re.I),
    "ГОСНОМЕР": re.compile(r"^(?:гос\.?\s*номер|г/н|грз|номер\s+авто)\s*[:=№#]?\s*", re.I),
    "VIN": re.compile(r"^(?:vin(?:-?код)?|вин)\s*[:=]\s*|^vin\s+", re.I),
    "ОСАГО": re.compile(r"^(?:осаго|полис(?:\s+осаго)?)\s*[:=№#]?\s*", re.I),
    "ПТС": re.compile(r"^(?:э?птс|паспорт\s+тс)\s*[:=№#]?\s*", re.I),
    "КАРТА_PAN": re.compile(r"^(?:карта|номер\s+карты|pan|card(?:\s+number)?)\s*[:=№#]?\s*", re.I),
    "КАРТА_CVV": re.compile(r"^(?:cvv2?|cvc2?|код)\s*[:=]?\s*", re.I),
    "КАРТА_PIN": re.compile(r"^(?:pin(?:-?код)?|пин(?:-?код)?)\s*[:=]?\s*", re.I),
    "КАРТА_СРОК": re.compile(
        r"^(?:срок(?:\s+действия)?|valid\s+thru|exp(?:iry|ires)?\.?|действ\.?\s*до|до)\s*[:=]?\s*",
        re.I,
    ),
    "СЧЕТ": re.compile(r"^(?:сч[её]т|номер\s+сч[её]та|л/с|account)\s*[:=№#]?\s*", re.I),
    "РАСЧЕТНЫЙ_СЧЕТ": re.compile(r"^(?:р/?с|расч[её]тный\s+сч[её]т)\s*[:=№#]?\s*", re.I),
    "КОРР_СЧЕТ": re.compile(r"^(?:к/?с|корр\.?\s*сч[её]т)\s*[:=№#]?\s*", re.I),
    "ПАСПОРТ_СЕРИЯ": re.compile(r"^(?:паспорт\s+)?(?:серия|сер\.?)\s*[:=№#]?\s*", re.I),
    "ПАСПОРТ_НОМЕР": re.compile(r"^(?:номер|ном\.?|№)\s*[:=]?\s*", re.I),
    "ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ": re.compile(r"^(?:код\s+подразделения|к/?п)\s*[:=№#]?\s*", re.I),
    "ПАСПОРТ_КЕМ_ВЫДАН": re.compile(r"^(?:кем\s+выдан|выдан)\s*[:=]?\s*", re.I),
    "ВУ_СЕРИЯ": re.compile(r"^(?:ву\s+)?(?:серия|сер\.?)\s*[:=№#]?\s*", re.I),
    "ВУ_НОМЕР": re.compile(r"^(?:номер|ном\.?|№)\s*[:=]?\s*", re.I),
    "ДАТА_РОЖДЕНИЯ": re.compile(r"^(?:дата\s+рождения|д\.?\s*р\.?|род\.?|dob)\s*[:=]?\s*", re.I),
    "МЕСТО_РОЖДЕНИЯ": re.compile(r"^(?:место\s+рождения|м\.?\s*р\.?|уроженец)\s*[:=]?\s*", re.I),
    "ЗАРПЛАТА": re.compile(r"^(?:зарплата|заработная\s+плата|з/?п|оклад|доход|salary)\s*[:=]?\s*", re.I),
    "ДОЛЖНОСТЬ": re.compile(r"^(?:должность|позиция|position|title|role)\s*[:=]\s*", re.I),
    "ОТРАСЛЬ": re.compile(r"^(?:отрасль|сфера(?:\s+деятельности)?|industry)\s*[:=]\s*", re.I),
    "ФАМИЛИЯ": re.compile(r"^(?:фамилия|фио|ф\.?\s*и\.?\s*о\.?|surname|last\s+name)\s*[:=]\s*", re.I),
    "ИМЯ": re.compile(r"^(?:имя|first\s+name|name)\s*[:=]\s*", re.I),
    "ОТЧЕСТВО": re.compile(r"^(?:отчество|middle\s+name)\s*[:=]\s*", re.I),
    "ИНДЕКС": re.compile(r"^(?:индекс|почтовый\s+индекс|zip)\s*[:=]?\s*", re.I),
    "IP": re.compile(r"^(?:ip(?:-?адрес|-?address)?)\s*[:=]\s*", re.I),
    "MAC": re.compile(r"^(?:mac(?:-?адрес|-?address)?)\s*[:=]\s*", re.I),
}

_QUOTE_PAIRS: dict[str, str] = {'"': '"', "'": "'", "«": "»", "„": "“", "“": "”", "‘": "’", "`": "`"}
_BRACKET_PAIRS: dict[str, str] = {"(": ")", "[": "]", "{": "}", "<": ">"}
_OPEN_QUOTES = frozenset(_QUOTE_PAIRS.keys())
_CLOSE_QUOTES = frozenset(_QUOTE_PAIRS.values())
_OPEN_BRACKETS = frozenset(_BRACKET_PAIRS.keys())
_CLOSE_BRACKETS = frozenset(_BRACKET_PAIRS.values())
_DOT_ABBREV_TYPES = frozenset({
    "ЗАРПЛАТА", "ДОМ_КВАРТИРА", "ГОРОД", "УЛИЦА", "МЕСТОПОЛОЖЕНИЕ",
    "МЕСТО_РОЖДЕНИЯ", "ОРГАНИЗАЦИЯ", "БАНК", "ПАСПОРТ_КЕМ_ВЫДАН",
    "ДОЛЖНОСТЬ", "ОТРАСЛЬ",
})
_TRAILING_ABBREV_RE = re.compile(
    r"(?:руб|коп|тыс|млн|мес|год|г|ул|д|кв|корп|стр|обл|р-н|пос|пер|пр|пл|наб|бул|ш|мкр|т\.д|т\.п|inc|ltd|llc|corp|co)\.$",
    re.I,
)


@dataclass(frozen=True)
class M1Config:
    """Проверенная конфигурация ступени PII_M1."""

    weights_path: Path
    types: tuple[str, ...]
    thresholds: dict[str, float]
    model_dir: Path | None = None


def parse_types(raw: str) -> tuple[str, ...]:
    """Разбирает PII_M1_TYPES (список типов через запятую или ALL). Fail-closed."""
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError("Переключатель PII_M1_TYPES не может быть пустым при включённом PII_M1")
    if cleaned.upper() == "ALL":
        return TYPES_51
    items = [item.strip() for item in cleaned.split(",") if item.strip()]
    if not items:
        raise ValueError("Переключатель PII_M1_TYPES не содержит ни одного типа")
    unknown = [t for t in items if t not in CLASSES]
    if unknown:
        raise ValueError(f"Неизвестные типы в PII_M1_TYPES: {', '.join(unknown)}")
    return tuple(dict.fromkeys(items))


def load_thresholds(path: str | Path, types: Iterable[str]) -> dict[str, float]:
    """Читает файл явных порогов PII_M1_THR (JSON-словарь или строки ТИП=порог; без default)."""
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"Файл порогов PII_M1_THR не найден: {p}")
    try:
        text = p.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ValueError(f"Не удалось прочитать файл порогов PII_M1_THR: {exc}") from exc
    if not text:
        raise ValueError(f"Файл порогов PII_M1_THR пуст: {p}")

    raw_map: dict[str, float] = {}
    parsed = None
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        parsed = None

    if parsed is not None:
        if not isinstance(parsed, dict):
            raise ValueError("Файл порогов PII_M1_THR должен быть словарём {тип: порог} (скаляр запрещён)")
        for k, v in parsed.items():
            key = str(k).strip()
            if key in ("default", "*"):
                raise ValueError(f"Запрещён порог по умолчанию ({key!r}) в PII_M1_THR")
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(float(v)):
                raise ValueError(f"Некорректный порог в PII_M1_THR для типа {key!r}")
            fv = float(v)
            if not (ASSEMBLY_THRESHOLD <= fv <= 1.0):
                raise ValueError(f"Порог в PII_M1_THR для {key!r} вне [{ASSEMBLY_THRESHOLD}, 1.0]: {fv}")
            raw_map[key] = fv
    else:
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            matched = False
            for sep in ("=", ":", ";", ","):
                if sep in line:
                    k, v = line.split(sep, 1)
                    k, v = k.strip(), v.strip()
                    if k.lower() in ("type", "тип") and v.lower() in ("thr", "threshold", "порог"):
                        matched = True
                        break
                    if k in ("default", "*"):
                        raise ValueError(f"Запрещён порог по умолчанию ({k!r}) в PII_M1_THR")
                    try:
                        fv = float(v)
                    except ValueError as exc:
                        raise ValueError(f"Некорректное число порога в PII_M1_THR для {k!r}") from exc
                    if not math.isfinite(fv) or not (ASSEMBLY_THRESHOLD <= fv <= 1.0):
                        raise ValueError(f"Порог в PII_M1_THR для {k!r} вне [{ASSEMBLY_THRESHOLD}, 1.0]: {fv}")
                    raw_map[k] = fv
                    matched = True
                    break
            if not matched:
                raise ValueError("Не удалось разобрать строку в файле порогов PII_M1_THR (ожидается ТИП=порог)")

    unknown_keys = [k for k in raw_map if k not in CLASSES]
    if unknown_keys:
        raise ValueError(f"Неизвестные типы в PII_M1_THR: {', '.join(sorted(unknown_keys))}")

    resolved: dict[str, float] = {}
    missing: list[str] = []
    for t in types:
        if t not in raw_map:
            missing.append(t)
        else:
            resolved[t] = raw_map[t]
    if missing:
        raise ValueError(f"В PII_M1_THR отсутствуют явные пороги для типов: {', '.join(missing)}")
    return resolved


def _parse_bool_flag(name: str, raw: str | None) -> bool:
    if raw is None:
        return False
    val = raw.strip().lower()
    if val in _TRUE_FLAGS:
        return True
    if val in _FALSE_FLAGS:
        return False
    raise ValueError(f"Недопустимое значение {name} (допустимы 0/1, false/true)")


def _parse_single_type_scalar_thr(raw: str, single_type: str) -> dict[str, float]:
    try:
        fv = float(raw)
    except ValueError as exc:
        raise ValueError(f"Файл порогов PII_M1_THR не найден: {raw}") from exc
    if not math.isfinite(fv) or not (ASSEMBLY_THRESHOLD <= fv <= 1.0):
        raise ValueError(f"Порог PII_M1_THR для {single_type!r} вне [{ASSEMBLY_THRESHOLD}, 1.0]: {fv}")
    return {single_type: fv}


def resolve_m1_config(profile: str, allowed_profiles: Sequence[str]) -> M1Config | None:
    """Проверяет переменные PII_M1, PII_M1_POSITION_ONLY, PII_M1_TYPES, PII_M1_THR, PII_M1_MODEL_DIR до загрузки."""
    raw_weights = os.environ.get("PII_M1")
    raw_pos_only = os.environ.get("PII_M1_POSITION_ONLY")
    raw_types = os.environ.get("PII_M1_TYPES")
    raw_thr = os.environ.get("PII_M1_THR")
    raw_model_dir = os.environ.get("PII_M1_MODEL_DIR")

    any_set = any(v not in (None, "") for v in (raw_weights, raw_pos_only, raw_types, raw_thr, raw_model_dir))
    if not any_set:
        return None
    if profile not in allowed_profiles:
        raise ValueError(
            "Переключатель PII_M1 поддерживается только в профилях " + " и ".join(allowed_profiles)
        )

    pos_only = _parse_bool_flag("PII_M1_POSITION_ONLY", raw_pos_only)

    if not raw_weights or not raw_weights.strip():
        if not pos_only and not any(v not in (None, "") for v in (raw_types, raw_thr, raw_model_dir)):
            return None
        raise ValueError("Заданы PII_M1_POSITION_ONLY/PII_M1_TYPES/PII_M1_THR/PII_M1_MODEL_DIR без указания PII_M1")

    w_str = raw_weights.strip()
    if w_str.lower() in _FALSE_FLAGS:
        if pos_only or any(v not in (None, "") for v in (raw_types, raw_thr, raw_model_dir)):
            raise ValueError("PII_M1 выключен (=0), но заданы зависимые переменные PII_M1_*")
        return None
    if w_str.lower() in _TRUE_FLAGS:
        models_env = os.environ.get("PII_MODELS")
        default_root = Path(models_env) if models_env else (Path(__file__).resolve().parents[1] / "models")
        weights_path = default_root / "m1.pt"
        if not weights_path.is_file():
            raise ValueError(f"Файл весов PII_M1 не найден по пути по умолчанию: {weights_path}")
    else:
        weights_path = Path(w_str)
        if not weights_path.is_file():
            raise ValueError(f"Файл весов PII_M1 не найден: {weights_path}")

    if pos_only:
        # Пресет кандидата в выпуск: строго ДОЛЖНОСТЬ, свободные места, порог 0.7.
        if raw_types and raw_types.strip():
            parsed_t = parse_types(raw_types)
            if parsed_t != (POSITION_ONLY_TYPE,):
                raise ValueError(
                    f"PII_M1_POSITION_ONLY=1 допускает только тип {POSITION_ONLY_TYPE} в PII_M1_TYPES"
                )
        sel_types = (POSITION_ONLY_TYPE,)
        if raw_thr and raw_thr.strip():
            thr_str = raw_thr.strip()
            p_thr = Path(thr_str)
            thresholds = load_thresholds(p_thr, sel_types) if p_thr.is_file() else _parse_single_type_scalar_thr(thr_str, POSITION_ONLY_TYPE)
        else:
            thresholds = {POSITION_ONLY_TYPE: POSITION_ONLY_THRESHOLD}
    else:
        if not raw_types or not raw_types.strip():
            raise ValueError("При включённом PII_M1 обязан быть задан список типов PII_M1_TYPES (или PII_M1_POSITION_ONLY=1)")
        if not raw_thr or not raw_thr.strip():
            raise ValueError("При включённом PII_M1 обязан быть задан порог/файл порогов PII_M1_THR")
        sel_types = parse_types(raw_types)
        thr_str = raw_thr.strip()
        p_thr = Path(thr_str)
        if p_thr.is_file():
            thresholds = load_thresholds(p_thr, sel_types)
        elif len(sel_types) == 1:
            thresholds = _parse_single_type_scalar_thr(thr_str, sel_types[0])
        else:
            raise ValueError(f"Файл порогов PII_M1_THR не найден (для нескольких типов требуется файл): {p_thr}")

    model_dir: Path | None = None
    if raw_model_dir and raw_model_dir.strip():
        model_dir = Path(raw_model_dir.strip())
        if not model_dir.is_dir():
            raise ValueError(f"Каталог энкодера PII_M1_MODEL_DIR не найден: {model_dir}")

    return M1Config(
        weights_path=weights_path,
        types=sel_types,
        thresholds=thresholds,
        model_dir=model_dir,
    )


def _is_balanced_pair(s: str, open_ch: str, close_ch: str) -> bool:
    if open_ch == close_ch:
        return s.count(open_ch) % 2 == 0
    depth = 0
    for ch in s:
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


def trim_span(text: str, start: int, end: int, ent_type: str) -> tuple[int, int] | None:
    """Подрезает края поля по правилам разметки; пустые после подрезки поля отбрасываются."""
    n = len(text)
    a = max(0, min(int(start), n))
    b = max(0, min(int(end), n))

    def _strip_ws(lo: int, hi: int) -> tuple[int, int]:
        while lo < hi and text[lo].isspace():
            lo += 1
        while hi > lo and text[hi - 1].isspace():
            hi -= 1
        return lo, hi

    a, b = _strip_ws(a, b)
    if a >= b:
        return None

    pat = _CAPTION_PREFIXES.get(ent_type)
    if pat is not None:
        for _ in range(2):
            m = pat.match(text[a:b])
            if m and m.end() > 0:
                if a + m.end() >= b:
                    return None
                a += m.end()
                a, b = _strip_ws(a, b)
            else:
                break

    for _ in range(8):
        prev_a, prev_b = a, b
        a, b = _strip_ws(a, b)
        if a >= b:
            return None
        first, last = text[a], text[b - 1]
        if first in _QUOTE_PAIRS and _QUOTE_PAIRS[first] == last and b - a >= 2:
            if _is_balanced_pair(text[a + 1 : b - 1], first, last):
                a += 1
                b -= 1
                continue
        if first in _BRACKET_PAIRS and _BRACKET_PAIRS[first] == last and b - a >= 2:
            if _is_balanced_pair(text[a + 1 : b - 1], first, last):
                a += 1
                b -= 1
                continue
        if first in ",;:•|":
            a += 1
            continue
        if ent_type != "ПАРОЛЬ" and first in "!?":
            a += 1
            continue
        if first in _CLOSE_BRACKETS:
            a += 1
            continue
        if first in _OPEN_QUOTES:
            close_q = _QUOTE_PAIRS[first]
            if first == close_q:
                if text[a:b].count(first) % 2 == 1:
                    a += 1
                    continue
            elif text[a + 1 : b].count(close_q) == 0:
                a += 1
                continue
        if first in _CLOSE_QUOTES and first not in _OPEN_QUOTES:
            a += 1
            continue
        if last in ",;":
            b -= 1
            continue
        if ent_type not in ("ПАРОЛЬ", "URL", "COOKIE") and last in ":!?|":
            b -= 1
            continue
        if ent_type == "URL" and last in ":!?":
            b -= 1
            continue
        if last == ".":
            keep_dot = ent_type in _DOT_ABBREV_TYPES and _TRAILING_ABBREV_RE.search(text[a:b]) is not None
            if not keep_dot and ent_type != "ПАРОЛЬ":
                b -= 1
                continue
        if last in _OPEN_BRACKETS:
            b -= 1
            continue
        if last in _CLOSE_BRACKETS:
            open_b = next(k for k, v in _BRACKET_PAIRS.items() if v == last)
            if text[a : b - 1].count(open_b) < text[a:b].count(last):
                b -= 1
                continue
        if last in _CLOSE_QUOTES:
            open_q = next(k for k, v in _QUOTE_PAIRS.items() if v == last)
            if open_q == last:
                if text[a:b].count(last) % 2 == 1:
                    b -= 1
                    continue
            elif text[a : b - 1].count(open_q) < text[a:b].count(last):
                b -= 1
                continue
        if last in _OPEN_QUOTES and last not in _CLOSE_QUOTES:
            b -= 1
            continue
        if (a, b) == (prev_a, prev_b):
            break

    a, b = _strip_ws(a, b)
    if a >= b or not text[a:b].strip():
        return None
    if not (0 <= a < b <= n):
        return None
    return a, b


def assemble_doc_spans(
    text: str,
    token_offsets: Sequence[tuple[int, int]],
    token_probs: np.ndarray,
    is_word_first: Sequence[bool],
    *,
    types: Sequence[str] = TYPES_51,
    assembly_thr: float = ASSEMBLY_THRESHOLD,
    begin_thr: float = BEGIN_THRESHOLD,
    source: str = "m1",
) -> list[Span]:
    """Собирает интервалы из ответов двух голов; `start` берется только с первого подтокена каждого слова."""
    n_tok = len(token_offsets)
    if n_tok == 0 or not text:
        return []
    p_in_all = token_probs[:, :, 0]
    p_st_all = token_probs[:, :, 1]
    active_type_indices = np.flatnonzero(p_in_all.max(axis=0) >= assembly_thr)

    out: list[Span] = []
    for ci in active_type_indices:
        ent_type = types[int(ci)]
        p_in = p_in_all[:, int(ci)]
        p_st = p_st_all[:, int(ci)]
        raw_spans: list[tuple[int, int, float]] = []
        cur_start: int | None = None
        cur_end = 0
        cur_scores: list[float] = []

        for ti in range(n_tok):
            a, b = token_offsets[ti]
            if a >= b or text[a:b].isspace():
                continue
            sc = float(p_in[ti])
            if sc >= assembly_thr:
                is_begin = bool(is_word_first[ti]) and (float(p_st[ti]) >= begin_thr)
                if cur_start is None or is_begin:
                    if cur_start is not None:
                        raw_spans.append((cur_start, cur_end, sum(cur_scores) / len(cur_scores)))
                    cur_start, cur_end, cur_scores = a, b, [sc]
                else:
                    cur_end = b
                    cur_scores.append(sc)
            elif cur_start is not None:
                raw_spans.append((cur_start, cur_end, sum(cur_scores) / len(cur_scores)))
                cur_start = None
                cur_scores = []

        if cur_start is not None:
            raw_spans.append((cur_start, cur_end, sum(cur_scores) / len(cur_scores)))

        seen: set[tuple[int, int]] = set()
        for rs, re_, score in raw_spans:
            if score < assembly_thr:
                continue
            trimmed = trim_span(text, rs, re_, ent_type)
            if trimmed is None or trimmed in seen:
                continue
            seen.add(trimmed)
            ts, te = trimmed
            out.append(Span(ts, te, ent_type, min(1.0, max(0.0, round(float(score), 6))), source))

    out.sort(key=lambda sp: (sp.start, sp.end, sp.type))
    return out


def light_filter_candidates(text: str, candidates: Sequence[Span]) -> list[Span]:
    """Лёгкая проверка кандидатов M1: подписи формы, контекст карты, PIN и форматный фильтр."""
    if not candidates:
        return []
    # 1. Подписи формы (ФИО, Пол и т. п.)
    kept = list(without_captions(text, candidates))
    # 2. Контекст карты (отсеивает полисы ОМС и короткие номера без слов о карте)
    kept = audit_updates.pan_context(text, kept)
    # 3. Проверка PIN (pin_allowed) + форматный фильтр (audit_updates._loose_ok: ГЕОЛОКАЦИЯ, IBAN, MAC, COOKIE, UUID-ТОКЕН)
    out: list[Span] = []
    for sp in kept:
        if sp.type == "КАРТА_PIN" and not pin_allowed(text, sp):
            continue
        if not audit_updates._loose_ok(text, sp):
            continue
        out.append(sp)
    return out


def merge_m1_spans(
    text: str,
    existing: Sequence[Span],
    candidates: Sequence[Span],
    *,
    types: frozenset[str] | set[str],
    thresholds: dict[str, float],
    apply_light_checks: bool = True,
) -> list[Span]:
    """Добавляет кандидатов M1 только на свободные места (спор по запасу над порогом, лёгкая проверка, CONTAINERS).

    Существующие находки `existing` не удаляются и не изменяются.
    """
    result = list(existing)
    eligible = [
        sp for sp in candidates
        if sp.type in types and sp.confidence >= thresholds[sp.type] and 0 <= sp.start < sp.end <= len(text)
    ]
    if apply_light_checks:
        eligible = light_filter_candidates(text, eligible)
        # Отсекаем кандидатов, вложенных внутрь уже существующего контейнера или более широкого
        # не пересекающегося с existing контейнера M1 (pii.pipeline.CONTAINERS).
        free_cands = [
            sp for sp in eligible
            if not any(sp.start < p.end and p.start < sp.end for p in result)
        ]
        containers = [sp for sp in result] + free_cands
        eligible = [
            sp for sp in free_cands
            if not any(sp is not o and _inside_container(sp, o) for o in containers)
        ]

    # При споре двух новых ответов побеждает больший запас над порогом (score - thr[type]): у типов разные пороги,
# поэтому сырые уверенности сравнивать нельзя.
    ordered = sorted(
        eligible,
        key=lambda sp: (
            -round(sp.confidence - thresholds[sp.type], 12),
            -sp.confidence,
            sp.start,
            -sp.end,
            sp.type,
        ),
    )
    for sp in ordered:
        if not any(sp.start < p.end and p.start < sp.end for p in result):
            result.append(sp)
    return sorted(result, key=lambda sp: sp.start)


def _trim_tok_offset(text: str, a: int, b: int) -> tuple[int, int]:
    if a >= b:
        return (0, 0)
    while a < b and text[a].isspace():
        a += 1
    while b > a and text[b - 1].isspace():
        b -= 1
    return (a, b) if a < b else (0, 0)


class M1Detector:
    """Локальный инференс модели M1 (51 тип, 2 бинарные головы inside/start) на GPU или CPU."""

    def __init__(
        self,
        model: Any,
        tokenizer: Any,
        config: M1Config,
        *,
        types_order: Sequence[str] = TYPES_51,
        max_length: int = 512,
        window_step: int = 384,
        device: str = "cpu",
        token_budget: int = 16384,
        max_batch_windows: int = 32,
        apply_light_checks: bool = True,
    ):
        self.model = model
        self.tokenizer = tokenizer
        self.config = config
        self.types_order = tuple(types_order)
        self.allowed_types = frozenset(config.types)
        self.thresholds = dict(config.thresholds)
        self.max_length = int(max_length)
        self.window_step = int(window_step)
        self.device = device
        self.token_budget = int(token_budget)
        self.max_batch_windows = int(max_batch_windows)
        self.apply_light_checks = bool(apply_light_checks)

    def _tokenize_windows(self, text: str) -> list[tuple[list[int], list[tuple[int, int]], list[bool], list[int]]]:
        if not text:
            return []
        stride = max(0, self.max_length - self.window_step)
        if stride >= self.max_length - 2:
            stride = max(0, (self.max_length - 2) // 2)
        enc = self.tokenizer(
            text,
            max_length=self.max_length,
            stride=stride,
            truncation=True,
            return_overflowing_tokens=True,
            return_offsets_mapping=True,
            return_attention_mask=False,
        )
        words = [(m.start(), m.end()) for m in _WORD_RE.finditer(text)]
        if words:
            w_arr = np.asarray(words, dtype=np.int64)
            w_starts, w_ends = w_arr[:, 0], w_arr[:, 1]
        else:
            w_starts = w_ends = np.empty((0,), dtype=np.int64)

        windows = []
        for ids, raw_offs in zip(enc["input_ids"], enc["offset_mapping"], strict=True):
            seq_len = len(raw_offs)
            offs: list[tuple[int, int]] = []
            w_first: list[bool] = []
            margins: list[int] = []
            for j, (ra, rb) in enumerate(raw_offs):
                a, b = _trim_tok_offset(text, int(ra), int(rb))
                offs.append((a, b))
                margins.append(min(j, seq_len - 1 - j))
                if a < b and len(w_starts) > 0:
                    lo = int(np.searchsorted(w_ends, a, side="right"))
                    hi = int(np.searchsorted(w_starts, b, side="left"))
                    w_first.append(lo < hi and a == int(w_starts[lo]))
                else:
                    w_first.append(False)
            windows.append((list(ids), offs, w_first, margins))
        return windows

    def predict_many(self, texts: Sequence[str]) -> list[list[Span]]:
        import torch

        texts = list(texts)
        if not texts:
            return []
        pad_id = int(self.tokenizer.pad_token_id if self.tokenizer.pad_token_id is not None else 0)
        dev = torch.device(self.device)
        all_wins: list[tuple[int, list[int], list[tuple[int, int]], list[bool], list[int]]] = []
        for di, tx in enumerate(texts):
            for ids, offs, wf, margins in self._tokenize_windows(tx):
                all_wins.append((di, ids, offs, wf, margins))

        doc_best: list[dict[tuple[int, int], tuple[int, np.ndarray, bool]]] = [{} for _ in texts]
        if all_wins:
            lengths = [len(w[1]) for w in all_wins]
            order = sorted(range(len(all_wins)), key=lengths.__getitem__)
            batches: list[list[int]] = []
            cur: list[int] = []
            for idx in order:
                if cur and (
                    len(cur) >= self.max_batch_windows or lengths[idx] * (len(cur) + 1) > self.token_budget
                ):
                    batches.append(cur)
                    cur = []
                cur.append(idx)
            if cur:
                batches.append(cur)

            use_amp = dev.type == "cuda"
            amp_dtype = torch.bfloat16 if (use_amp and torch.cuda.is_bf16_supported()) else torch.float16
            self.model.eval()
            with torch.inference_mode():
                for w_indices in batches:
                    bsz = len(w_indices)
                    max_l = max(lengths[i] for i in w_indices)
                    in_ids = np.full((bsz, max_l), pad_id, dtype=np.int64)
                    attn = np.zeros((bsz, max_l), dtype=np.int64)
                    for bi, wi in enumerate(w_indices):
                        ids = all_wins[wi][1]
                        in_ids[bi, : len(ids)] = ids
                        attn[bi, : len(ids)] = 1
                    in_t = torch.from_numpy(in_ids).to(dev)
                    at_t = torch.from_numpy(attn).to(dev)
                    with torch.amp.autocast(device_type=dev.type, dtype=amp_dtype, enabled=use_amp):
                        logits = self.model(input_ids=in_t, attention_mask=at_t)
                    probs = torch.sigmoid(logits.float()).cpu().numpy()
                    for bi, wi in enumerate(w_indices):
                        di, _, offs, wf, margins = all_wins[wi]
                        best_map = doc_best[di]
                        for j, (a, b) in enumerate(offs):
                            if a >= b:
                                continue
                            m = margins[j]
                            prev = best_map.get((a, b))
                            if prev is None or m > prev[0]:
                                best_map[(a, b)] = (m, probs[bi, j], bool(wf[j]))

        out: list[list[Span]] = []
        for di, tx in enumerate(texts):
            best_map = doc_best[di]
            if not best_map:
                out.append([])
                continue
            sorted_offs = sorted(best_map.keys())
            tok_probs = np.stack([best_map[k][1] for k in sorted_offs], axis=0)
            tok_first = [best_map[k][2] for k in sorted_offs]
            out.append(
                assemble_doc_spans(
                    tx,
                    sorted_offs,
                    tok_probs,
                    tok_first,
                    types=self.types_order,
                    assembly_thr=ASSEMBLY_THRESHOLD,
                    begin_thr=BEGIN_THRESHOLD,
                    source="m1",
                )
            )
        return out

    def apply_many(self, texts: Sequence[str], existing_batch: Sequence[Sequence[Span]]) -> list[list[Span]]:
        preds = self.predict_many(texts)
        return [
            merge_m1_spans(
                tx,
                existing,
                cand,
                types=self.allowed_types,
                thresholds=self.thresholds,
                apply_light_checks=self.apply_light_checks,
            )
            for tx, existing, cand in zip(texts, existing_batch, preds, strict=True)
        ]


def _build_m1_module(encoder: Any, num_types: int, dropout: float = 0.1):
    import torch
    import torch.nn as nn

    class _M1TokenClassifier(nn.Module):
        def __init__(self, enc: nn.Module, n_types: int, drop: float):
            super().__init__()
            self.encoder = enc
            self.num_types = int(n_types)
            self.dropout = nn.Dropout(drop)
            self.head = nn.Linear(int(enc.config.hidden_size), self.num_types * 2)

        def forward(self, input_ids: torch.Tensor, attention_mask: torch.Tensor) -> torch.Tensor:
            out = self.encoder(input_ids=input_ids, attention_mask=attention_mask)
            hidden = out.last_hidden_state if hasattr(out, "last_hidden_state") else out[0]
            logits = self.head(self.dropout(hidden))
            bsz, seq_len, _ = logits.shape
            return logits.view(bsz, seq_len, self.num_types, 2)

    return _M1TokenClassifier(encoder, num_types, dropout)


def load_detector(
    config: M1Config,
    *,
    models_root: Path | None = None,
    device: str | None = None,
) -> M1Detector:
    """Загружает локальный чекпоинт M1 без сети. При любой ошибке поднимает ResourceLoadError."""
    import torch
    from transformers import AutoConfig, AutoModel, AutoTokenizer, BertConfig, BertModel

    try:
        ckpt = torch.load(config.weights_path, map_location="cpu", weights_only=False)
        if not isinstance(ckpt, dict) or "model_state_dict" not in ckpt or "types" not in ckpt:
            raise ValueError("Неверный формат чекпоинта M1 (нужны types и model_state_dict)")
        types = tuple(ckpt["types"])
        if types != TYPES_51:
            raise ValueError(f"Набор типов чекпоинта M1 не совпадает с 51 классом (получено {len(types)})")

        model_meta = dict(ckpt.get("model_meta") or {})
        model_dir: Path | None = config.model_dir
        if model_dir is None:
            raw_md = model_meta.get("model_dir")
            if raw_md:
                cand = Path(raw_md)
                if cand.is_dir():
                    model_dir = cand
        if model_dir is None and models_root is not None:
            fallback = Path(models_root) / "rubert-base-pii-ner"
            if fallback.is_dir():
                model_dir = fallback
        if model_dir is None or not model_dir.is_dir():
            raise FileNotFoundError("Не найден локальный каталог энкодера/токенизатора для PII_M1")

        tok = AutoTokenizer.from_pretrained(
            model_dir, use_fast=True, local_files_only=True, trust_remote_code=False
        )
        max_length = int(ckpt.get("max_length", 512))
        window_step = int(ckpt.get("window_step", 384))

        if model_meta.get("is_tiny_dummy"):
            cfg = BertConfig(
                vocab_size=max(int(tok.vocab_size), len(tok)),
                hidden_size=int(model_meta.get("hidden_size", 64)),
                num_hidden_layers=int(model_meta.get("num_layers", 2)),
                num_attention_heads=int(model_meta.get("num_heads", 2)),
                intermediate_size=int(model_meta.get("hidden_size", 64)) * 2,
                max_position_embeddings=max_length,
                pad_token_id=int(tok.pad_token_id or 0),
            )
            encoder = BertModel(cfg, add_pooling_layer=False)
            model = _build_m1_module(encoder, len(types), dropout=0.1)
        else:
            cfg = AutoConfig.from_pretrained(model_dir, local_files_only=True, trust_remote_code=False)
            extra = {"add_pooling_layer": False} if getattr(cfg, "model_type", None) == "bert" else {}
            encoder = AutoModel.from_pretrained(
                model_dir, config=cfg, local_files_only=True, trust_remote_code=False, **extra
            )
            drop = getattr(cfg, "classifier_dropout", None) or getattr(cfg, "hidden_dropout_prob", None) or 0.1
            model = _build_m1_module(encoder, len(types), dropout=float(drop))

        model.load_state_dict(ckpt["model_state_dict"])
        eff_device = device if device is not None else ("cuda" if torch.cuda.is_available() else "cpu")
        if eff_device == "cuda" and not torch.cuda.is_available():
            raise RuntimeError("CUDA запрошена для M1, но недоступна")
        model.to(eff_device).eval()
        return M1Detector(
            model,
            tok,
            config,
            types_order=types,
            max_length=max_length,
            window_step=window_step,
            device=eff_device,
        )
    except ResourceLoadError:
        raise
    except Exception as exc:
        raise ResourceLoadError("PII_M1", exc) from exc

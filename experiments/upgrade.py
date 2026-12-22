"""Общие ступени эксперимента для запуска и повторного подсчета по сохраненным ответам."""
from contextlib import contextmanager, nullcontext
import json
import os
from pathlib import Path

from pii.contracts import ResourceLoadError, Span
from pii.labels import CLASSES
from pii.role_filters import filter_access, filter_expiry, filter_roles
from pii.rules.crypto import place_wallets
from experiments import (accepted_chain, audit_r18, audit_updates, geo_bounds,
                         m1_runtime, salary_rule_k, tc_rules, team_updates)
from experiments import (bank_roles, captions, contact_fields, dialogue,
                         passport_fields, pay_pass, repeat, role_fields)
from experiments.foreign_pass import take

DELIVERY_PROFILE = "release"
KNOWN_PROFILES = frozenset({"main", "upgrade", "fastino", "balanced", "focused", "full", "candidate", DELIVERY_PROFILE})
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_FALSE_FLAGS = frozenset({"", "0", "false", "no", "off"})
# Отдельные опциональные фильтры R18 в фиксированном порядке применения (все выключены по умолчанию).
R18_FLAGS: tuple[tuple[str, str], ...] = (
    ("PII_R18_PS_TOK5", "ps_tok5"),
    ("PII_R18_GOSNOMER", "gosnomer"),
    ("PII_R18_PHONE", "phone"),
)


def current_profile() -> str:
    raw = os.environ.get("PII_PROFILE")
    return DELIVERY_PROFILE if raw in (None, "") else raw


def is_delivery_profile() -> bool:
    return current_profile() == DELIVERY_PROFILE


def _parse_bool_env(name: str) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return False
    value = raw.strip().lower()
    if value in _TRUE_FLAGS:
        return True
    if value in _FALSE_FLAGS:
        return False
    raise ValueError(f"Недопустимое значение {name} (допустимы 0/1, false/true)")


def _disable_pan() -> bool:
    return _parse_bool_env("PII_DISABLE_PAN")


def resolve_disable_fastino() -> bool:
    """Возвращает состояние выключателя ступени Fastino (по умолчанию выключен)."""
    return _parse_bool_env("PII_DISABLE_FASTINO")


def resolve_fastino_prefilter() -> bool:
    """Возвращает состояние предфильтра окон Fastino (по умолчанию выключен)."""
    return _parse_bool_env("PII_FASTINO_PREFILTER")


def resolve_fastino_gpu() -> bool:
    """Возвращает состояние запуска Fastino на GPU (по умолчанию выключен, используется CPU)."""
    return _parse_bool_env("PII_FASTINO_GPU")


def resolve_guard_single_pass() -> bool:
    """Возвращает состояние одного прохода Guard вместо трёх (по умолчанию выключен)."""
    return _parse_bool_env("PII_GUARD_SINGLE_PASS")


# Строгий список strict_3: типы, для которых модельные детекторы на страницах не запускаются
# (SKIP_FROM_GLINER: ОТРАСЛЬ, МЕСТО_РОЖДЕНИЯ; industry.npz; Fastino: КАРТА_СРОК).
PAGE_ADD_TYPES: tuple[str, ...] = ("ОТРАСЛЬ", "МЕСТО_РОЖДЕНИЯ", "КАРТА_СРОК")


# Расширенный список: к строгим трём добавлены типы, которые текстовая цепочка находит на страницах,
# а детекторы страниц пропускают. Отбор по 870 открытым страницам: значение с проверяемой формой
# (контрольная сумма или синтаксис) либо ни одной лишней находки, верных потерь нет.
# БИК, КОРР_СЧЕТ, ЗАРПЛАТА, VIN и КАРТА_PIN не входят: цепочка даёт по ним лишние на бланках и страницах.
PAGE_ADD_TYPES_WIDE: tuple[str, ...] = PAGE_ADD_TYPES + (
    "ИНН_ФЛ", "ИНН_ЮЛ", "ОГРН", "EMAIL", "URL", "SWIFT", "IBAN", "MAC", "ТОКЕН",
    "ИНДЕКС", "ПАСПОРТ_НОМЕР", "РАСЧЕТНЫЙ_СЧЕТ", "ДОЛЖНОСТЬ", "СЧЕТ", "ДАТА_РОЖДЕНИЯ", "ГОРОД",
)


def resolve_page_add() -> bool:
    """Возвращает состояние добавлений текстовой цепочки на страницах (по умолчанию выключен)."""
    return _parse_bool_env("PII_PAGE_ADD")


def resolve_page_add_wide() -> bool:
    """Возвращает состояние расширенного списка типов добавлений (по умолчанию выключен)."""
    return _parse_bool_env("PII_PAGE_ADD_WIDE")


def resolve_page_add_types() -> tuple[str, ...]:
    """Возвращает список типов для добавлений на страницах (по умолчанию строгие три типа).

    Явный список PII_PAGE_ADD_TYPES важнее переключателя PII_PAGE_ADD_WIDE.
    """
    wide = resolve_page_add_wide()
    raw = os.environ.get("PII_PAGE_ADD_TYPES")
    if raw is None or not raw.strip():
        return PAGE_ADD_TYPES_WIDE if wide else PAGE_ADD_TYPES
    from pii.labels import CLASS_TO_CATEGORY

    result: list[str] = []
    seen: set[str] = set()
    for part in raw.split(","):
        item = part.strip()
        if not item:
            raise ValueError("Пустое значение элемента в PII_PAGE_ADD_TYPES")
        if item not in CLASS_TO_CATEGORY:
            raise ValueError(f"Неизвестный тип в PII_PAGE_ADD_TYPES: {item}")
        if item not in seen:
            seen.add(item)
            result.append(item)
    return tuple(result)


@contextmanager
def guard_single_pass_scope(detectors, base_guard, industry_guard, texts: list[str]):
    """Выполняет один проход Guard на минимальном пороге и раздаёт сырые кандидаты оболочкам."""
    if not texts:
        yield
        return
    primary_guard = getattr(detectors[2], "detector", detectors[2]) if detectors and len(detectors) > 2 else None
    targets = [
        g for g in (primary_guard, base_guard, industry_guard)
        if g is not None and hasattr(g, "_extract_raw") and hasattr(g, "model")
    ]
    if len(targets) < 2:
        yield
        return
    ref = targets[0]
    if not all(
        g.model is ref.model
        and g.labels == ref.labels
        and g.select == ref.select
        and g.russian_only == ref.russian_only
        for g in targets[1:]
    ):
        yield
        return
    min_threshold = min(float(g.threshold) for g in targets)
    raw_items = ref._extract_raw(texts, min_threshold)
    payload = (tuple(texts), raw_items, min_threshold)
    for g in targets:
        g._single_pass_cache = payload
    try:
        yield
    finally:
        for g in targets:
            g._single_pass_cache = None


def resolve_r18_variants(profile: str, *, default_on: bool = False) -> tuple[str, ...]:
    """Возвращает включённые фильтры audit_r18 в строгом порядке ps_tok5 -> gosnomer -> phone (по умолчанию все OFF)."""
    enabled = []
    for env_name, variant in R18_FLAGS:
        raw = os.environ.get(env_name)
        if profile not in (DELIVERY_PROFILE, "candidate"):
            if raw not in (None, ""):
                raise ValueError(f"Переключатель {env_name} поддерживается только в профилях release и candidate")
            continue
        if raw is None:
            if default_on:
                enabled.append(variant)
        elif _parse_bool_env(env_name):
            enabled.append(variant)
    return tuple(enabled)


def resolve_salary_rule_k(profile: str, *, default_on: bool = False) -> bool:
    """Возвращает состояние опционального правила зарплаты K (по умолчанию выключено)."""
    raw = os.environ.get("PII_SALARY_RULE_K")
    if profile not in (DELIVERY_PROFILE, "candidate"):
        if raw not in (None, ""):
            raise ValueError("Переключатель PII_SALARY_RULE_K поддерживается только в профилях release и candidate")
        return False
    if raw is None:
        return default_on
    return _parse_bool_env("PII_SALARY_RULE_K")


def resolve_r2_geo_bounds(profile: str, *, default_on: bool = False) -> bool:
    """Возвращает состояние опционального правила границ города/местоположения R2 (по умолчанию выключено)."""
    raw = os.environ.get("PII_R2_GEO_BOUNDS")
    if profile not in (DELIVERY_PROFILE, "candidate"):
        if raw not in (None, ""):
            raise ValueError("Переключатель PII_R2_GEO_BOUNDS поддерживается только в профилях release и candidate")
        return False
    if raw is None:
        return default_on
    return _parse_bool_env("PII_R2_GEO_BOUNDS")


def resolve_accepted_rules(profile: str) -> tuple[tuple, bool]:
    """Проверяет переключатели цепочки принятых правил (по умолчанию все выключены)."""
    return accepted_chain.resolve_accepted_rules(profile, (DELIVERY_PROFILE, "candidate"))


def resolve_m1_config(profile: str) -> m1_runtime.M1Config | None:
    """Проверяет переключатель PII_M1 (+ PII_M1_TYPES, PII_M1_THR, PII_M1_MODEL_DIR), по умолчанию OFF."""
    return m1_runtime.resolve_m1_config(profile, (DELIVERY_PROFILE, "candidate"))


def resolve_tc_specs(profile: str) -> tuple[tc_rules.TCRuleSpec, ...]:
    """Проверяет переключатель внешних файлов правил PII_TC_RULES (по умолчанию выключен)."""
    return tc_rules.resolve_tc_specs(profile, (DELIVERY_PROFILE, "candidate"))


def resolve_config() -> tuple[str, str | None, str | None]:
    """Централизованно проверяет профиль и переключатели до выбора режима и обработки входов."""
    if os.getenv("PII_GUARD_PROFILE") not in (None, "", "standard"):
        raise ValueError("Для рабочего конвейера нужен стандартный набор меток Guard")
    ocr_size = os.environ.get("PII_OCR", "small")
    if ocr_size not in ("small", "medium"):
        raise ValueError("Недопустимое значение PII_OCR (ожидается small или medium)")
    profile = current_profile()
    if profile not in KNOWN_PROFILES:
        raise ValueError("Неизвестный профиль PII_PROFILE")
    variant = os.environ.get("PII_TEAM_VARIANT") or None
    audit_variant = os.environ.get("PII_AUDIT_VARIANT") or None
    disable_pan_raw = os.environ.get("PII_DISABLE_PAN")
    if profile == DELIVERY_PROFILE:
        if variant or audit_variant:
            raise ValueError(
                "В режиме поставки release не задаются PII_TEAM_VARIANT и PII_AUDIT_VARIANT; "
                "для отключения PAN используйте PII_DISABLE_PAN=1"
            )
        disable_pan = _disable_pan()
        resolve_disable_fastino()
        resolve_fastino_prefilter()
        resolve_fastino_gpu()
        resolve_guard_single_pass()
        resolve_page_add()
        resolve_page_add_types()
        resolve_r18_variants(profile)
        resolve_salary_rule_k(profile)
        resolve_r2_geo_bounds(profile)
        resolve_accepted_rules(profile)
        resolve_tc_specs(profile)
        resolve_m1_config(profile)
        return profile, "combined", ("guard2" if disable_pan else "pan_guard2")
    if disable_pan_raw not in (None, ""):
        raise ValueError("Переключатель PII_DISABLE_PAN поддерживается только в режиме поставки release")
    if variant and (profile != "candidate" or variant not in team_updates.VARIANTS):
        raise ValueError("Для PII_TEAM_VARIANT нужен профиль candidate и известный вариант")
    if audit_variant and (profile != "candidate" or audit_variant not in audit_updates.VARIANTS):
        raise ValueError("Для PII_AUDIT_VARIANT нужен профиль candidate и известный вариант")
    resolve_disable_fastino()
    resolve_fastino_prefilter()
    resolve_fastino_gpu()
    resolve_guard_single_pass()
    resolve_page_add()
    resolve_page_add_types()
    resolve_r18_variants(profile)
    resolve_salary_rule_k(profile)
    resolve_r2_geo_bounds(profile)
    resolve_accepted_rules(profile)
    resolve_tc_specs(profile)
    resolve_m1_config(profile)
    return profile, variant, audit_variant


def _load_resource(name: str, loader):
    try:
        return loader()
    except ResourceLoadError:
        raise
    except Exception as exc:
        raise ResourceLoadError(name, exc) from exc

CORE = ("passport", "contacts", "pay", "pin", "dialogue", "repeat",
        "captions", "bound", "window", "context_extra", "bank")
FULL = ("fastino",) + CORE + ("oeg",)
FOCUSED = tuple(name for name in FULL if name != "window")
# Сравниваем с максимальным набором шагов. Более строгий фильтр Fastino и
# отсутствие широкого окна снижают риск спутать дату договора со сроком карты.
BALANCED = ("fastino", "passport", "contacts", "pay", "pin", "dialogue",
            "repeat", "captions", "bound", "bank")


CANDIDATE = BALANCED + ("industry", "number_check")


def positions(spans):
    return [(s.start, s.end, s.type) for s in spans]


def as_rule(items, name):
    return [Span(a, b, k, 1.0, name) for a, b, k in items]


def restore(old, triples, source):
    # Сохраняем оценку и происхождение неизменившихся полей.
    index = {(s.start, s.end, s.type): s for s in old}
    return [index.get((a, b, k)) or Span(a, b, k, 1.0, source) for a, b, k in triples]


def extra_context(model, text):
    from experiments import r18_context as ctx
    if model is None or not text.strip():
        return []
    return [Span(a, b, k, p, "context:extended")
            for a, b, k, p in ctx.scored(model, text)
            if p >= ctx.THRESHOLD and k in ctx.EXCLUDED]


def read_captions(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    result = {}
    for words, kind in data:
        if (not isinstance(words, list) or not words or
                not all(isinstance(w, str) and w for w in words) or kind not in CLASSES):
            raise ValueError("Неверная запись словаря подписей")
        result[tuple(words)] = kind
    return result


def combine(text, original, steps, *, dictionary=None, registry=None, proposals=None):
    """Последовательно применяем включенные шаги. Исключение при конфликте типов — паспорт."""
    found = list(original)
    proposals = proposals or {}
    for step in steps:
        triples = positions(found)
        if step == "passport":
            found = restore(found, passport_fields.apply(text, triples), step)
        elif step == "contacts":
            found = restore(found, contact_fields.apply(text, triples), step)
        elif step == "pay":
            found = pay_pass.apply_text(text, found)
        elif step in ("window", "bound"):
            found = take(role_fields.propose(text, found, mode=step), found)
        elif step in ("dialogue", "repeat"):
            module = dialogue if step == "dialogue" else repeat
            found = take(as_rule(module.propose(text, triples), step), found)
        elif step == "captions":
            if dictionary is not None:
                found = take(as_rule(captions.propose(text, triples, dictionary), step), found)
        elif step == "bank":
            if registry is not None:
                found = take(as_rule(bank_roles.find(text, registry), step), found)
        elif step == "number_check":
            from experiments.candidate import number_conflict
            found = [s for s in found if not number_conflict(text, s)]
        elif step in ("pin", "context_extra", "fastino", "oeg", "industry"):
            found = take(proposals[step], found)
        else:
            raise ValueError("Неизвестная ступень " + step)
    # Подпись из диалога и словаря не должна вернуть PIN, отвергнутый у Nym.
    # Ранее подтвержденные базовые поля не меняем.
    if "pin" in steps:
        from experiments.candidate import pin_allowed
        found = [s for s in found if s.type != "КАРТА_PIN" or s in original or pin_allowed(text, s)]
    return found


class Upgraded:
    """Все дополнительные ресурсы загружаются локально при создании обработчика."""

    def __init__(self, base, steps, dictionary=None, registry=None, fastino=None, oeg=None, industry=None):
        resources = {"industry": industry, "oeg": oeg, "fastino": fastino, "bank": registry,
                     "context_extra": getattr(base, "context", None), "captions": dictionary}
        for step in steps:
            if step in resources and resources[step] is None:
                raise ValueError("Не хватает ресурса для шага " + step)
        if "pin" in steps:
            from experiments.candidate import validate_nym
            validate_nym(getattr(base, "nym", None))
        self.base = base
        self.steps = steps
        self.team_variant = None
        self.audit_variant = None
        self.r18_variants: tuple[str, ...] = ()
        self.salary_rule_k: bool = False
        self.r2_geo_bounds: bool = False
        self.accepted_rules: tuple = ()
        self.tc_rules: tuple[tc_rules.LoadedTCRule, ...] = ()
        self.m1_detector: m1_runtime.M1Detector | None = None
        self.fastino_prefilter: bool = False
        self.guard_single_pass: bool = False
        self.dictionary = dictionary
        self.registry = registry
        self.fastino = fastino
        self.oeg = oeg
        self.industry = industry

    def detect_many(self, texts):
        texts = list(texts)
        if not texts:
            return []
        guard_ctx = (
            guard_single_pass_scope(
                getattr(self.base, "detectors", None),
                getattr(self.base, "guard", None),
                getattr(self.industry, "guard", None) if "industry" in self.steps else None,
                texts,
            )
            if self.guard_single_pass
            else nullcontext()
        )
        with guard_ctx:
            original = self.base.detect_many(texts)
            votes = {}
            if "pin" in self.steps:
                votes["pin"] = role_fields.pin_votes(texts, self.base.nym, strict=True)
                from experiments.candidate import pin_allowed
                votes["pin"] = [[s for s in row if pin_allowed(t, s)]
                                for t, row in zip(texts, votes["pin"], strict=True)]
            if "industry" in self.steps:
                votes["industry"] = self.industry.detect_many(texts, original)
        if "context_extra" in self.steps:
            votes["context_extra"] = [extra_context(self.base.context, t) for t in texts]
        if "oeg" in self.steps:
            votes["oeg"] = self.oeg.detect_many(texts)
        if "fastino" in self.steps:
            from experiments.foreign_pass import detect
            model, accept = self.fastino
            win_filter = None
            if self.fastino_prefilter:
                from experiments.fastino_prefilter import has_expiry_candidate
                win_filter = has_expiry_candidate
            import torch
            with torch.inference_mode():
                candidates, _ = detect(model, texts, mode="full", batch_size=8, window_filter=win_filter)
            votes["fastino"] = [
                [s for s in row if s.type == "КАРТА_СРОК" and accept(t, s)]
                for t, row in zip(texts, candidates, strict=True)]
        if any(len(rows) != len(texts) for rows in votes.values()):
            raise ValueError("Нарушен размер пакета")
        result = [combine(t, spans, self.steps, dictionary=self.dictionary, registry=self.registry,
                        proposals={k: rows[i] for k, rows in votes.items()})
                for i, (t, spans) in enumerate(zip(texts, original, strict=True))]
        if self.team_variant:
            result = [team_updates.apply(text, found, self.team_variant)
                      for text, found in zip(texts, result, strict=True)]
        if self.audit_variant:
            result = [audit_updates.apply(text, found, self.audit_variant)
                      for text, found in zip(texts, result, strict=True)]
        if self.r18_variants:
            for r18_variant in self.r18_variants:
                result = [audit_r18.apply(text, found, r18_variant)
                          for text, found in zip(texts, result, strict=True)]
        if self.salary_rule_k:
            result = [salary_rule_k.apply(text, found)
                      for text, found in zip(texts, result, strict=True)]
        if self.r2_geo_bounds:
            result = [geo_bounds.apply(text, found)
                      for text, found in zip(texts, result, strict=True)]
        if self.accepted_rules:
            result = [accepted_chain.apply(text, found, self.accepted_rules)
                      for text, found in zip(texts, result, strict=True)]
        if self.tc_rules:
            result = [tc_rules.apply(text, found, self.tc_rules)
                      for text, found in zip(texts, result, strict=True)]
        if self.m1_detector is not None:
            result = self.m1_detector.apply_many(texts, result)
        # Криптоадрес ставится после всех шагов и только на свободное место (pii.rules.crypto).
        return [place_wallets(t, filter_access(t, filter_expiry(t, filter_roles(t, row))))
                for t, row in zip(texts, result, strict=True)]


def _path(name, default):
    return Path(os.getenv(name) or default)


def build(detectors, root):
    from pii.text_pipeline import TextPipeline
    profile, variant, audit_variant = resolve_config()
    if profile == "main":
        return TextPipeline(detectors)

    root = Path(root)
    nym_path = _path("PII_NYM", root / "nym-pii-multilingual")
    if not nym_path.is_dir():
        raise ResourceLoadError("nym-pii-multilingual", FileNotFoundError("нет локальной модели Nym"))
    context_path = _path("PII_CONTEXT", root / "context.npz")
    if not context_path.is_file():
        raise ResourceLoadError("context.npz", FileNotFoundError("нет файла весов context.npz"))
    base = _load_resource("text_pipeline (nym-pii-multilingual, context.npz)",
                          lambda: TextPipeline(detectors, model_root=root))
    # Логин и пароль проверяются один раз, в конце Upgraded.detect_many, после правила зарплаты.
    base.final_access = False
    dictionary = _load_resource("captions.json",
                                lambda: read_captions(_path("PII_CAPTIONS", root / "captions.json")))
    registry = _load_resource("banks.jsonl",
                              lambda: bank_roles.load(_path("PII_BANKS", root / "banks.jsonl")))
    fastino = oeg = industry = None
    steps = CORE
    disable_fastino = resolve_disable_fastino()
    is_candidate = profile in ("candidate", DELIVERY_PROFILE)
    if profile in ("full", "fastino", "balanced", "focused", "candidate", DELIVERY_PROFILE):
        if not disable_fastino:
            from gliner2 import GLiNER2
            from experiments.expiry_runtime import load_filter
            weights = _path("PII_EXPIRY", root / "expiry.json")
            expiry_mode = "conservative" if profile in ("balanced", "candidate", DELIVERY_PROFILE) else "original"
            accept = _load_resource("expiry.json", lambda: load_filter(weights, expiry_mode))
            folder = _path("PII_FASTINO", root / "fastino")
            if not folder.is_dir():
                raise ResourceLoadError("fastino", FileNotFoundError("нет локальной модели Fastino"))
            fastino_device = "cpu"
            if resolve_fastino_gpu():
                import torch
                if torch.cuda.is_available():
                    fastino_device = "cuda"
            fastino_model = _load_resource(
                "fastino",
                lambda: GLiNER2.from_pretrained(str(folder.resolve()), local_files_only=True).to(fastino_device).eval(),
            )
            fastino = (fastino_model, accept)
        steps = BALANCED if profile in ("balanced", "candidate", DELIVERY_PROFILE) else ("fastino",) + CORE
    if profile in ("full", "focused"):
        from experiments.oeg_fields import OegFields
        oeg = _load_resource("oeg-pii-ru-lite",
                             lambda: OegFields(_path("PII_OEG", root / "oeg-pii-ru-lite")))
        steps = FULL if profile == "full" else FOCUSED
    if is_candidate:
        from experiments.industry import Industry
        industry = _load_resource("industry.npz",
                                  lambda: Industry(base.guard, _path("PII_INDUSTRY", root / "industry.npz")))
        steps = CANDIDATE
    if disable_fastino:
        steps = tuple(step for step in steps if step != "fastino")
    result = _load_resource(
        "nym-pii-multilingual (валидация меток)",
        lambda: Upgraded(base, steps, dictionary, registry, fastino, oeg, industry),
    )
    result.team_variant = variant
    result.audit_variant = audit_variant
    accepted_mods, master_on = resolve_accepted_rules(profile)
    result.r18_variants = resolve_r18_variants(profile, default_on=master_on)
    result.salary_rule_k = resolve_salary_rule_k(profile, default_on=master_on)
    result.r2_geo_bounds = resolve_r2_geo_bounds(profile, default_on=master_on)
    result.accepted_rules = accepted_mods
    tc_specs = resolve_tc_specs(profile)
    if tc_specs:
        result.tc_rules = _load_resource("PII_TC_RULES", lambda: tc_rules.load_rules(tc_specs))
    m1_cfg = resolve_m1_config(profile)
    if m1_cfg is not None:
        result.m1_detector = _load_resource(
            "PII_M1", lambda: m1_runtime.load_detector(m1_cfg, models_root=root)
        )
    result.fastino_prefilter = resolve_fastino_prefilter()
    result.guard_single_pass = resolve_guard_single_pass()
    return result

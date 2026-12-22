"""Точка входа: python predict.py --input /data/input --output /data/output"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from pii import pipeline, predict_text  # noqa: F401 (функция того же имени, что в примере заказчика)
from pii.contracts import ResourceLoadError
from pii.labels import CLASS_TO_CATEGORY
from pii.rules.crypto import place_wallets

IMAGE_SUFFIXES = {".pdf", ".png", ".jpg", ".jpeg"}


MODELS = Path(os.environ.get("PII_MODELS", Path(__file__).parent / "models"))
BATCH = 64  # текстов за один проход, чтобы память не зависела от размера теста
# Модель дает по этим типам слишком много лишнего, включать после независимой проверки.
SKIP_FROM_GLINER = {"ОТРАСЛЬ", "МЕСТО_РОЖДЕНИЯ"}


class Without:
    """Убирает из ответа детектора отключенные типы."""

    def __init__(self, detector, types):
        self.detector, self.types = detector, types

    def detect_many(self, texts):
        return [[s for s in spans if s.type not in self.types] for spans in self.detector.detect_many(texts)]

    def detect(self, text):
        return self.detect_many([text])[0]


def use_gpu() -> bool:
    import torch

    return torch.cuda.is_available()


def build_detectors() -> list:
    from pii.ner import GlinerDetector, RubertDetector
    from pii.rules import RuleDetector

    device = "cuda" if use_gpu() else "cpu"
    if os.getenv("PII_GUARD_PROFILE") not in (None, "", "standard"):
        raise ValueError("Для рабочего конвейера нужен стандартный набор меток Guard")
    try:
        rubert = RubertDetector(str(MODELS / "rubert-base-pii-ner"), device=device)
    except Exception as exc:
        raise ResourceLoadError("rubert-base-pii-ner", exc) from exc
    try:
        guard = GlinerDetector(str(MODELS / "gliner-guard-omni"), device=device)
    except Exception as exc:
        raise ResourceLoadError("gliner-guard-omni", exc) from exc
    return [
        RuleDetector(),
        rubert,
        Without(guard, SKIP_FROM_GLINER),
    ]


def build_reader():
    from pii.pages import PageReader

    size = os.environ.get("PII_OCR", "small")
    try:
        return PageReader(str(MODELS), size=size, use_gpu=use_gpu())
    except ResourceLoadError:
        raise
    except Exception as exc:
        raise ResourceLoadError(f"OCR ({size})", exc) from exc


class _DeliveryLoadStop(RuntimeError):
    """Остановка программы при сбое конфигурации или загрузки обязательной модели/ресурса."""


def _report_load_error(stage: str, exc: Exception) -> None:
    if isinstance(exc, ResourceLoadError):
        detail = exc.public_message
    elif isinstance(exc, ValueError) and any(
        marker in str(exc)
        for marker in ("PII_", "режиме поставки", "профиль", "метк", "ресурс", "ступень")
    ):
        detail = str(exc)
    else:
        detail = type(exc).__name__
    print(
        f"Остановка: ошибка загрузки ({stage}): {detail}. "
        "Переход на резервный поиск отключён.",
        file=sys.stderr,
    )


def _clear_outputs(dst: Path, failures: Counter | None = None) -> None:
    """При остановке на конфигурации/загрузке удаляет старые файлы результатов; об ошибке сообщает явно."""
    for name in ("text_pred.jsonl", "img_pred.jsonl"):
        path = dst / name
        try:
            if path.is_file() or path.is_symlink():
                path.unlink()
        except OSError as exc:
            print(
                f"Ошибка очистки предыдущего файла результата {name} ({type(exc).__name__}): "
                "старые ответы могли сохраниться в выходном каталоге.",
                file=sys.stderr,
            )
            if failures is not None:
                failures["очистка предыдущих результатов"] += 1


def batched(items, size):
    chunk = []
    for x in items:
        chunk.append(x)
        if len(chunk) == size:
            yield chunk
            chunk = []
    if chunk:
        yield chunk


def image_files(root: Path, warnings: Counter) -> list[Path]:
    """Каталог по регламенту images, в открытом примере он назван imgs."""
    found: dict[str, Path] = {}
    # images задан в спецификации. Синоним imgs нужен только для старого примера.
    folder = root / "images"
    if not folder.is_dir():
        folder = root / "imgs"
    for path in sorted(folder.glob("*")):
        if not path.is_file() or path.suffix.lower() not in IMAGE_SUFFIXES:
            continue
        if path.stem in found:
            warnings["повтор имени изображения"] += 1
            continue
        found[path.stem] = path
    return [found[k] for k in sorted(found)]


def entity(kind: str, confidence: float) -> dict:
    return {"type": kind, "category": CLASS_TO_CATEGORY[kind], "confidence": round(confidence, 4)}


def box_coordinates(box):
    """Сохраняем исходную точность, если округление схлопнуло бы узкую рамку."""
    rounded = [round(float(value), 3) for value in box.bbox]
    if rounded[0] >= rounded[2] or rounded[1] >= rounded[3]:
        return [float(value) for value in box.bbox]
    return rounded


def _line(record):
    # Ошибка сериализации должна обнаружиться до записи любой части строки.
    line = json.dumps(record, ensure_ascii=False, allow_nan=False) + "\n"
    return line.encode("utf-8")


def _text_rows(search, docs):
    if not all(isinstance(doc.get("text"), str) for doc in docs):
        raise ValueError("Нет текста")
    results = search.detect_many([doc["text"] for doc in docs])
    rows = []
    for doc, found in zip(docs, results, strict=True):
        ents = [{"start": s.start, "end": s.end, **entity(s.type, s.confidence)} for s in found]
        rows.append(_line({"id": doc["id"], "entities": ents}))
    return rows


class _CoreSearch:
    """Резервом служат уже загруженные детекторы, без каскада добавок."""

    def __init__(self, detectors):
        self.detectors = detectors

    def detect_many(self, texts):
        return pipeline.detect_many(texts, self.detectors)


def _valid_text(value) -> bool:
    if not isinstance(value, str):
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _texts(src, detectors, search, failures, warnings, strict):
    path = src / "text_input.jsonl"
    if not path.exists() or search is None:
        return
    reserve = _CoreSearch(detectors)
    seen_ids = set()
    # Декодируем по строке, иначе один неверный байт губит и соседние записи.
    try:
        stream = path.open("rb")
    except OSError:
        warnings["чтение текстов"] += 1
        return
    with stream as lines:
        def _iter_nonempty():
            while True:
                try:
                    raw = next(lines)
                except StopIteration:
                    return
                except OSError:
                    warnings["чтение текстов"] += 1
                    return
                if raw.strip():
                    yield raw

        for chunk in batched(_iter_nonempty(), BATCH):
            entries: list[tuple[dict, bool]] = []
            for raw in chunk:
                try:
                    doc = json.loads(raw.decode("utf-8"))
                    if type(doc["id"]) not in (str, int):
                        raise ValueError("Неверный идентификатор")
                    str(doc["id"]).encode("utf-8")
                except (ValueError, TypeError, KeyError, RecursionError):
                    warnings["нечитаемые строки"] += 1
                    continue
                if doc["id"] in seen_ids:
                    warnings["повтор идентификатора текста"] += 1
                seen_ids.add(doc["id"])
                ok_text = _valid_text(doc.get("text"))
                if not ok_text:
                    warnings["нечитаемые строки"] += 1
                entries.append((doc, ok_text))
            if not entries:
                continue
            valid_docs = [doc for doc, ok in entries if ok]
            valid_rows: list[bytes] = []
            if valid_docs:
                try:
                    with pipeline.count_detector_failures(failures):
                        valid_rows = _text_rows(search, valid_docs)
                except ResourceLoadError as exc:
                    _report_load_error("ресурсы поставки", exc)
                    failures["загрузка ресурсов поставки"] += 1
                    raise _DeliveryLoadStop() from exc
                except Exception:
                    # Пакет еще не записан. Повтор не оставит дубликатов при неверном числе ответов.
                    print("Повтор пакета по одному тексту", file=sys.stderr)
                    valid_rows = []
                    for doc in valid_docs:
                        try:
                            with pipeline.count_detector_failures(failures):
                                valid_rows.extend(_text_rows(search, [doc]))
                        except ResourceLoadError as exc:
                            _report_load_error("ресурсы поставки", exc)
                            failures["загрузка ресурсов поставки"] += 1
                            raise _DeliveryLoadStop() from exc
                        except Exception:
                            # При отказе добавки на валидном тексте сохраняем исправные базовые ответы,
                            # но фиксируем системную ошибку компонента.
                            if search is not reserve and detectors:
                                failures["отказ добавки"] += 1
                                try:
                                    with pipeline.count_detector_failures(failures):
                                        valid_rows.extend(_text_rows(reserve, [doc]))
                                    continue
                                except ResourceLoadError as exc:
                                    _report_load_error("основные детекторы", exc)
                                    failures["загрузка детекторов"] += 1
                                    raise _DeliveryLoadStop() from exc
                                except Exception:
                                    failures["резервный поиск"] += 1
                            else:
                                warnings["тексты"] += 1
                            valid_rows.append(_line({"id": doc["id"], "entities": []}))
            it = iter(valid_rows)
            for doc, ok in entries:
                yield next(it) if ok else _line({"id": doc["id"], "entities": []})


def _pages(reader, path, warnings):
    seen = False
    try:
        for page in reader.read_pages(str(path)):
            seen = True
            yield page
    except ResourceLoadError:
        raise
    except Exception:
        warnings["чтение страниц"] += 1
        return
    if not seen:
        warnings["файлы без страниц"] += 1


def _is_cuda_oom(exc: BaseException) -> bool:
    """Определяет ошибку нехватки видеопамяти для отдельного предупреждения и сохранения базового ответа."""
    msg = str(exc).lower()
    return (
        type(exc).__name__ in {"OutOfMemoryError", "CudaOutOfMemoryError"}
        or "out of memory" in msg
        or "cuda error: out of memory" in msg
    )


def merge_page_add(base_spans, chain_spans, text_len: int, allowed_types=None):
    """Добавляет не пересекающиеся находки цепочки только для разрешенных типов.

    Из взаимно пересекающихся новых предложений оставляет одно: с большей уверенностью,
    при равенстве более раннее.
    """
    from experiments.upgrade import PAGE_ADD_TYPES

    allowed = set(PAGE_ADD_TYPES if allowed_types is None else allowed_types)
    if not allowed or not chain_spans:
        return list(base_spans)
    occupied = bytearray(text_len)
    for span in base_spans:
        start = max(0, span.start)
        end = min(text_len, span.end)
        if end > start:
            occupied[start:end] = b"\1" * (end - start)
    candidates = [
        span
        for span in chain_spans
        if span.type in allowed and 0 <= span.start < span.end <= text_len
    ]
    candidates.sort(key=lambda s: (-float(s.confidence), s.start, s.end))
    extra = []
    for span in candidates:
        if not any(occupied[span.start : span.end]):
            extra.append(span)
            occupied[span.start : span.end] = b"\1" * (span.end - span.start)
    extra.sort(key=lambda s: (s.start, s.end))
    return list(base_spans) + extra


CELL_TYPES = {"ПАСПОРТ_СЕРИЯ", "ПАСПОРТ_НОМЕР", "ПАСПОРТ_КЕМ_ВЫДАН",
              "ДАТА_РОЖДЕНИЯ", "ОРГАНИЗАЦИЯ"}


def cell_additions(text, search):
    """Возвращаем на страницу только фрагменты значения, без подписей и соседних ячеек."""
    from pii.contracts import Span
    from pii.rules.cells import classify, heading

    batch = []
    for row, column, kind, parts in getattr(text, "cell_contexts", None) or ():
        title = ", ".join(s.rstrip(": ") for s in (row, column) if s)
        if not title or (kind and kind not in CELL_TYPES):
            continue
        prefix = title + ": "
        value = " ".join(text[a:b] for a, b in parts)
        batch.append((prefix + value, len(prefix), kind, heading(row), parts))
    for i in range(0, len(batch), BATCH):
        chunk = batch[i:i+BATCH]
        results = search.detect_many([item[0] for item in chunk])
        for (query, offset, kind, row_kind, parts), spans in zip(chunk, results):
            for span in spans:
                if span.type not in CELL_TYPES or span.start < offset or span.end > len(query):
                    continue
                if (kind and kind != span.type) or (row_kind and row_kind != span.type):
                    continue
                checked = classify(span.type, query[span.start:span.end])
                if (checked is not None and checked != span.type) or not (kind or checked):
                    continue
                pos = offset
                for a, b in parts:
                    left, right = max(a, a+span.start-pos), min(b, a+span.end-pos)
                    if left < right:
                        yield Span(left, right, span.type, span.confidence, "cell_context")
                    pos += b-a+1


def _images(files, reader, detectors, failures, warnings, strict, page_search=None, page_add_types=None,
            cell_search=None):
    if not files or reader is None:
        return
    lost = 0
    for path in files:
        try:
            pages = _pages(reader, path, warnings)
            for page in pages:
                if type(getattr(page, "page", None)) is not int or page.page < 0:
                    warnings["страницы без номера"] += 1
                    continue
                record = {"id": path.stem, "page": page.page, "entities": []}
                try:
                    # PageReader обозначает сбой чтения страницей нулевого размера.
                    if page.width <= 0 or page.height <= 0:
                        raise ValueError("Страница не прочитана")
                    with pipeline.count_detector_failures(failures):
                        spans = pipeline.detect_page(page, detectors)
                        if page_search is not None:
                            try:
                                chain_spans = [
                                    s for s in page_search.detect_many([page.text])[0]
                                    if s.end <= len(page.text)
                                ]
                                spans = merge_page_add(spans, chain_spans, len(page.text), allowed_types=page_add_types)
                            except ResourceLoadError:
                                raise
                            except Exception as exc:
                                if _is_cuda_oom(exc):
                                    torch_mod = sys.modules.get("torch")
                                    if torch_mod is not None:
                                        try:
                                            if torch_mod.cuda.is_initialized():
                                                torch_mod.cuda.empty_cache()
                                        except Exception:
                                            pass
                                    warnings["нехватка видеопамяти в добавлениях на странице"] += 1
                                else:
                                    warnings["добавления на странице не выполнены"] += 1
                        if cell_search is not None:
                            try:
                                extra = list(cell_additions(page.text, cell_search))
                                spans = merge_page_add(spans, extra, len(page.text), CELL_TYPES)
                            except ResourceLoadError:
                                raise
                            except Exception:
                                warnings["добавления в ячейках не выполнены"] += 1
                        # Криптоадрес ставится после всех добавлений и только на свободное место.
                        spans = place_wallets(page.text, spans)
                        placed = [pipeline.project(s, page) for s in spans]
                    lost += sum(not group for group in placed)
                    ents = [{"bbox": box_coordinates(b), **entity(b.type, b.confidence)}
                            for group in placed for b in group]
                    row = _line({**record, "entities": ents})
                except ResourceLoadError:
                    raise
                except Exception:
                    warnings["страницы"] += 1
                    row = _line(record)
                else:
                    # Сохранили текстовый слой. Полный отказ страницы уже учтён выше.
                    if getattr(reader, "partial_ocr_page", None) == page.page:
                        warnings["неполный OCR"] += 1
                yield row
        except ResourceLoadError as exc:
            _report_load_error("модели OCR", exc)
            failures["загрузка моделей OCR"] += 1
            raise _DeliveryLoadStop() from exc
    if lost:
        warnings["находок без места на странице"] += lost


def _records(producer, failures, stage):
    # Ошибки записи остаются снаружи, чтобы не опубликовать оборванную строку.
    try:
        yield from producer()
    except _DeliveryLoadStop:
        raise
    except ResourceLoadError as exc:
        _report_load_error(stage, exc)
        failures["загрузка ресурсов поставки"] += 1
        raise _DeliveryLoadStop() from exc
    except Exception:
        failures[stage] += 1


def _print_summary(failures: Counter, warnings: Counter) -> int:
    for stage, count in warnings.items():
        print(f"Предупреждение — {stage}: {count}", file=sys.stderr)
    if failures:
        for stage, count in failures.items():
            print(f"{stage}: {count}", file=sys.stderr)
        print(f"Всего ошибок: {sum(failures.values())}", file=sys.stderr)
        return 1
    return 0


def run(src: Path, dst: Path) -> int:
    from experiments import upgrade

    failures = Counter()
    warnings = Counter()

    # 1. Централизованная проверка конфигурации до выбора режима и обработки любых входов.
    try:
        profile, _, _ = upgrade.resolve_config()
    except ValueError as exc:
        _clear_outputs(dst, failures)
        _report_load_error("конфигурация", exc)
        failures["ошибка конфигурации"] += 1
        return _print_summary(failures, warnings)
    strict = profile == upgrade.DELIVERY_PROFILE

    # 2. Проверка входного каталога до создания/публикации выходных файлов.
    if not src.is_dir():
        _clear_outputs(dst, failures)
        failures["нет входного каталога"] += 1
        return _print_summary(failures, warnings)

    # 3. Загрузка основных моделей.
    try:
        detectors = build_detectors()
    except Exception as exc:
        _clear_outputs(dst, failures)
        _report_load_error("основные детекторы", exc)
        failures["загрузка детекторов"] += 1
        return _print_summary(failures, warnings)

    # 4. Предзагрузка всех обязательных ресурсов для присутствующих входов ДО публикации результатов.
    # Любая ошибка загрузки модели или явно заданного ресурса останавливает работу в любом профиле.
    has_texts = (src / "text_input.jsonl").exists()
    files = image_files(src, warnings)
    page_add = upgrade.resolve_page_add()
    cell_context = os.getenv("PII_CELL_CONTEXT") == "1"
    page_add_types = upgrade.resolve_page_add_types()
    search = None
    if has_texts or (files and (page_add or cell_context)):
        try:
            search = upgrade.build(detectors, MODELS)
        except Exception as exc:
            _clear_outputs(dst, failures)
            _report_load_error("ресурсы поставки" if strict else f"ресурсы ({profile})", exc)
            failures["загрузка ресурсов поставки" if strict else "загрузка ресурсов"] += 1
            return _print_summary(failures, warnings)

    reader = None
    if files:
        try:
            reader = build_reader()
            if hasattr(reader, "preload"):
                reader.preload()
        except Exception as exc:
            _clear_outputs(dst, failures)
            _report_load_error("модели OCR", exc)
            failures["загрузка моделей OCR"] += 1
            return _print_summary(failures, warnings)

    # 5. Обработка во временные файлы и публикация обоих файлов только при отсутствии фатальных сбоев загрузки.
    dst.mkdir(parents=True, exist_ok=True)
    staged: list[tuple[Path, Path]] = []
    with TemporaryDirectory(dir=dst) as temp:
        jobs = (
            (dst / "text_pred.jsonl",
             lambda: _texts(src, detectors, search, failures, warnings, strict),
             "обработка текстов"),
            (dst / "img_pred.jsonl",
             lambda: _images(
                 files, reader, detectors, failures, warnings, strict,
                 page_search=search if page_add else None,
                 page_add_types=page_add_types,
                 cell_search=search if cell_context else None,
             ),
             "обработка изображений"),
        )
        try:
            for path, producer, stage in jobs:
                partial = Path(temp) / path.name
                try:
                    with partial.open("wb") as out:
                        out.writelines(_records(producer, failures, stage))
                except _DeliveryLoadStop:
                    raise
                except OSError:
                    failures["запись результата"] += 1
                else:
                    staged.append((partial, path))
        except _DeliveryLoadStop:
            _clear_outputs(dst, failures)
            return _print_summary(failures, warnings)

        for partial, path in staged:
            try:
                os.replace(partial, path)
            except OSError:
                failures["запись результата"] += 1

    return _print_summary(failures, warnings)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--r18-ps-tok5", action="store_true",
                    help="Включить фильтр audit_r18 ps_tok5 (по умолчанию выключен)")
    ap.add_argument("--r18-gosnomer", action="store_true",
                    help="Включить фильтр audit_r18 gosnomer (по умолчанию выключен)")
    ap.add_argument("--r18-phone", action="store_true",
                    help="Включить фильтр audit_r18 phone (по умолчанию выключен)")
    ap.add_argument("--salary-rule-k", action="store_true",
                    help="Включить правило зарплаты K (по умолчанию выключено)")
    ap.add_argument("--r2-geo-bounds", action="store_true",
                    help="Включить правку границ ГОРОД и МЕСТОПОЛОЖЕНИЕ (R2, по умолчанию выключена)")
    ap.add_argument("--b19-all", action="store_true",
                    help="Включить принятые правила групп g1..g4 (36 правил) вместе с фильтрами R18, правилом K и правкой границ R2 (по умолчанию выключено)")
    ap.add_argument("--b20-all", action="store_true",
                    help="То же, что --b19-all, плюс КАРТА_PAN, ИМЯ, IP, ОТЧЕСТВО, ТЕЛЕФОН, ЭСП (42 правила, по умолчанию выключено)")
    ap.add_argument("--b21-all", action="store_true",
                    help="То же, что --b20-all, плюс РАСЧЕТНЫЙ_СЧЕТ и СЧЕТ (44 правила, по умолчанию выключено)")
    ap.add_argument("--b22-all", action="store_true",
                    help="То же, что --b21-all, плюс снятие ложных ПАРОЛЬ (45 правил, по умолчанию выключено)")
    ap.add_argument("--b25-all", action="store_true",
                    help="То же, что --b22-all, плюс КОРР_СЧЕТ, БИК и снятие ложных ТОКЕН (48 правил, по умолчанию выключено)")
    ap.add_argument("--b28-all", action="store_true",
                    help="То же, что --b25-all, плюс добор COOKIE, КАРТА_PIN и ВУ (51 правило, по умолчанию выключено)")
    ap.add_argument("--b30-all", action="store_true",
                    help="То же, что --b28-all, плюс добор МЕСТОПОЛОЖЕНИЕ и ИНДЕКС (53 правила, по умолчанию выключено)")
    ap.add_argument("--accepted-all", action="store_true",
                    help="Включить все 53 принятых правила и правку границ R2, без резервной группы (по умолчанию выключено)")
    ap.add_argument("--reserve-all", action="store_true",
                    help="Включить 6 резервных правил; они выполняются после принятых (по умолчанию выключено)")
    ap.add_argument("--b32-all", action="store_true",
                    help="Включить принятые правила, резервную группу и 3 правила группы tc3 (62 правила и правка границ R2, по умолчанию выключено)")
    ap.add_argument("--b34-all", action="store_true",
                    help="Включить поставляемый состав: принятые, резервные, группа tc3 и правила COOKIE, ЗАРПЛАТА и ОТРАСЛЬ (66 правил вместе с правкой границ R2, по умолчанию выключено)")
    ap.add_argument("--m1-position-only", action="store_true",
                    help="Пресет PII_M1: только ДОЛЖНОСТЬ на свободных местах при пороге 0.7 (по умолчанию выключен)")
    ap.add_argument("--disable-fastino", action="store_true",
                    help="Отключить ступень Fastino (по умолчанию выключено)")
    ap.add_argument("--fastino-prefilter", action="store_true",
                    help="Включить предфильтр окон Fastino по кандидатам срока карты (по умолчанию выключено)")
    ap.add_argument("--fastino-gpu", action="store_true",
                    help="Запускать Fastino на CUDA при наличии GPU (по умолчанию CPU)")
    ap.add_argument("--guard-single-pass", action="store_true",
                    help="Один проход Guard вместо трёх на батч (по умолчанию выключено)")
    args = ap.parse_args(argv)
    overrides: dict[str, str] = {}
    if args.r18_ps_tok5:
        overrides["PII_R18_PS_TOK5"] = "1"
    if args.r18_gosnomer:
        overrides["PII_R18_GOSNOMER"] = "1"
    if args.r18_phone:
        overrides["PII_R18_PHONE"] = "1"
    if args.salary_rule_k:
        overrides["PII_SALARY_RULE_K"] = "1"
    if args.r2_geo_bounds:
        overrides["PII_R2_GEO_BOUNDS"] = "1"
    if args.b19_all:
        overrides["PII_B19_ALL"] = "1"
    if args.b20_all:
        overrides["PII_B20_ALL"] = "1"
    if args.b21_all:
        overrides["PII_B21_ALL"] = "1"
    if args.b22_all:
        overrides["PII_B22_ALL"] = "1"
    if args.b25_all:
        overrides["PII_B25_ALL"] = "1"
    if args.b28_all:
        overrides["PII_B28_ALL"] = "1"
    if args.b30_all:
        overrides["PII_B30_ALL"] = "1"
    if args.accepted_all:
        overrides["PII_ACCEPTED_ALL"] = "1"
    if args.reserve_all:
        overrides["PII_RESERVE_ALL"] = "1"
    if args.b32_all:
        overrides["PII_B32_ALL"] = "1"
    if args.b34_all:
        overrides["PII_B34_ALL"] = "1"
    if args.m1_position_only:
        overrides["PII_M1_POSITION_ONLY"] = "1"
    if args.disable_fastino:
        overrides["PII_DISABLE_FASTINO"] = "1"
    if args.fastino_prefilter:
        overrides["PII_FASTINO_PREFILTER"] = "1"
    if args.fastino_gpu:
        overrides["PII_FASTINO_GPU"] = "1"
    if args.guard_single_pass:
        overrides["PII_GUARD_SINGLE_PASS"] = "1"
    previous = {k: os.environ.get(k) for k in overrides}
    try:
        os.environ.update(overrides)
        return run(args.input, args.output)
    except OSError:
        print("Ошибка файловой системы при записи результатов. Всего ошибок: 1", file=sys.stderr)
        return 1
    finally:
        for k, old in previous.items():
            if old is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = old


if __name__ == "__main__":
    sys.exit(main())

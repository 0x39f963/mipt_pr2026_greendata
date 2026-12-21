"""Юнит-тесты выключаемого флага PII_PAGE_ADD (по умолчанию строгий список strict_3)."""

from __future__ import annotations

import json
import os
import unittest
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

import predict
from experiments import upgrade
from pii.contracts import Glyph, Page, Span
from pii.pages.tables import PageText


def _fake_page(text: str = "отрасль ИТ, карта 12/28, БИК 044525225", cells=(("a", "b"),)) -> Page:
    pt = PageText(text)
    pt.cells = cells
    glyphs = [Glyph((i * 5.0, 10.0, i * 5.0 + 4.0, 22.0), 0, 0, "ocr") for i in range(len(text))]
    return Page(0, 600, 800, pt, glyphs)


class TestPageAddFlag(unittest.TestCase):
    def test_default_off_and_valid_values(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PII_PAGE_ADD", None)
            self.assertFalse(upgrade.resolve_page_add())
        for raw, expected in (("0", False), ("false", False), ("", False), ("1", True), ("true", True)):
            with patch.dict(os.environ, {"PII_PAGE_ADD": raw}):
                self.assertEqual(upgrade.resolve_page_add(), expected)

    def test_invalid_flag_raises_in_resolve_config(self):
        with patch.dict(os.environ, {"PII_PROFILE": "release", "PII_PAGE_ADD": "maybe"}):
            with self.assertRaises(ValueError):
                upgrade.resolve_config()

    def test_explicit_type_list_matches_p2b_strict3(self):
        self.assertEqual(
            upgrade.PAGE_ADD_TYPES,
            ("ОТРАСЛЬ", "МЕСТО_РОЖДЕНИЯ", "КАРТА_СРОК"),
        )

    def test_resolve_page_add_types_default_custom_and_invalid(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PII_PAGE_ADD_TYPES", None)
            self.assertEqual(upgrade.resolve_page_add_types(), upgrade.PAGE_ADD_TYPES)
        with patch.dict(os.environ, {"PII_PAGE_ADD_TYPES": "  "}):
            self.assertEqual(upgrade.resolve_page_add_types(), upgrade.PAGE_ADD_TYPES)
        with patch.dict(
            os.environ,
            {"PII_PAGE_ADD_TYPES": " ОТРАСЛЬ, МЕСТО_РОЖДЕНИЯ , КАРТА_СРОК, ИНН_ФЛ , ОТРАСЛЬ "},
        ):
            self.assertEqual(
                upgrade.resolve_page_add_types(),
                ("ОТРАСЛЬ", "МЕСТО_РОЖДЕНИЯ", "КАРТА_СРОК", "ИНН_ФЛ"),
            )
        for bad in ("ОТРАСЛЬ,НЕСУЩЕСТВУЮЩИЙ", "ОТРАСЛЬ,,ИНН_ФЛ", ",ИНН_ФЛ"):
            with patch.dict(os.environ, {"PII_PROFILE": "release", "PII_PAGE_ADD_TYPES": bad}):
                with self.assertRaises(ValueError):
                    upgrade.resolve_config()

    def test_wide_list_is_off_by_default_and_extends_strict3(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PII_PAGE_ADD_TYPES", None)
            os.environ.pop("PII_PAGE_ADD_WIDE", None)
            self.assertFalse(upgrade.resolve_page_add_wide())
            self.assertEqual(upgrade.resolve_page_add_types(), upgrade.PAGE_ADD_TYPES)
            for raw in ("0", "false", ""):
                with patch.dict(os.environ, {"PII_PAGE_ADD_WIDE": raw}):
                    self.assertEqual(upgrade.resolve_page_add_types(), upgrade.PAGE_ADD_TYPES)
            with patch.dict(os.environ, {"PII_PAGE_ADD_WIDE": "1"}):
                wide = upgrade.resolve_page_add_types()
        self.assertEqual(wide, upgrade.PAGE_ADD_TYPES_WIDE)
        self.assertEqual(wide[:3], upgrade.PAGE_ADD_TYPES)
        self.assertEqual(len(wide), len(set(wide)))
        self.assertEqual(len(wide), 19)
        self.assertTrue(set(wide) <= set(predict.CLASS_TO_CATEGORY))
        # Типы, по которым цепочка даёт лишние находки на страницах, в список не входят.
        self.assertFalse({"БИК", "КОРР_СЧЕТ", "ЗАРПЛАТА", "VIN", "КАРТА_PIN"} & set(wide))

    def test_explicit_list_overrides_wide_and_invalid_wide_raises(self):
        with patch.dict(os.environ, {"PII_PAGE_ADD_WIDE": "1", "PII_PAGE_ADD_TYPES": "ОТРАСЛЬ,ИНН_ФЛ"}):
            self.assertEqual(upgrade.resolve_page_add_types(), ("ОТРАСЛЬ", "ИНН_ФЛ"))
        for extra in ({}, {"PII_PAGE_ADD_TYPES": "ОТРАСЛЬ"}):
            with patch.dict(os.environ, {"PII_PROFILE": "release", "PII_PAGE_ADD_WIDE": "maybe", **extra}):
                with self.assertRaises(ValueError):
                    upgrade.resolve_config()

    def test_merge_adds_wide_types_only_on_free_places(self):
        base = [Span(0, 5, "ФАМИЛИЯ", 0.9, "rubert")]
        chain = [
            Span(3, 9, "ИНН_ФЛ", 0.9, "check"),    # пересекает готовую находку
            Span(10, 22, "ИНН_ФЛ", 0.8, "check"),  # свободное место
            Span(24, 33, "БИК", 0.9, "b23"),       # тип не из списка
        ]
        merged = predict.merge_page_add(base, chain, 40, allowed_types=upgrade.PAGE_ADD_TYPES_WIDE)
        self.assertEqual(merged, [base[0], chain[1]])
        self.assertEqual(predict.merge_page_add(base, chain, 40, allowed_types=upgrade.PAGE_ADD_TYPES), base)


class TestCellContext(unittest.TestCase):
    def test_batch_offsets_conflict_and_occupied(self):
        text = PageText("1234 5678 9012")
        series = "ПАСПОРТ_СЕРИЯ"
        text.cell_contexts = [
            ("Паспорт", "Серия", None, [(0, 4)]),
            ("Паспорт", "Номер", "ПАСПОРТ_НОМЕР", [(5, 9)]),
            ("Паспорт", "Серия", series, [(10, 14)]),
        ]
        queries = ["Паспорт, Серия: 1234", "Паспорт, Номер: 5678", "Паспорт, Серия: 9012"]
        search = Mock()
        search.detect_many.return_value = [
            [Span(0, 7, series, .9), Span(len(q)-4, len(q), series, .8)] for q in queries
        ]
        extra = list(predict.cell_additions(text, search))
        search.detect_many.assert_called_once_with(queries)
        self.assertEqual([(s.start, s.end) for s in extra], [(0, 4), (10, 14)])
        base = Span(10, 14, series, .5)
        self.assertEqual(predict.merge_page_add([base], extra, len(text), predict.CELL_TYPES),
                         [base, extra[0]])


class TestMergePageAdd(unittest.TestCase):
    def test_keeps_base_and_filters_allowed_non_overlapping(self):
        base = [Span(0, 7, "ОРГАНИЗАЦИЯ", 0.9, "base")]
        chain = [
            Span(0, 7, "ОТРАСЛЬ", 0.95, "chain"),       # перекрывается с base -> отбросить
            Span(8, 10, "ОТРАСЛЬ", 0.95, "chain"),      # разрешен, свободен -> добавить
            Span(12, 17, "КАРТА_СРОК", 0.9, "chain"),   # разрешен, свободен -> добавить
            Span(18, 22, "МЕСТО_РОЖДЕНИЯ", 0.9, "chain"),  # разрешен, свободен -> добавить
            Span(24, 33, "БИК", 0.99, "chain"),         # запрещен -> отбросить
            Span(34, 40, "КОРР_СЧЕТ", 0.99, "chain"),   # запрещен -> отбросить
            Span(41, 45, "VIN", 0.99, "chain"),         # запрещен -> отбросить
            Span(46, 50, "КАРТА_PIN", 0.99, "chain"),   # запрещен -> отбросить
            Span(51, 55, "ЗАРПЛАТА", 0.99, "chain"),    # запрещен -> отбросить
            Span(56, 99, "ОТРАСЛЬ", 0.9, "chain"),      # выходит за длину текста -> отбросить
        ]
        merged = predict.merge_page_add(base, chain, 60)
        self.assertEqual(
            [(s.start, s.end, s.type) for s in merged],
            [
                (0, 7, "ОРГАНИЗАЦИЯ"),
                (8, 10, "ОТРАСЛЬ"),
                (12, 17, "КАРТА_СРОК"),
                (18, 22, "МЕСТО_РОЖДЕНИЯ"),
            ],
        )

    def test_rejects_mutually_overlapping_chain_proposals(self):
        spans = [
            Span(2, 10, "ОТРАСЛЬ", 0.90, "chain"),
            Span(4, 8, "МЕСТО_РОЖДЕНИЯ", 0.95, "chain"),
            Span(10, 14, "КАРТА_СРОК", 0.92, "chain"),
        ]
        merged = predict.merge_page_add([], spans, 15)
        self.assertEqual(
            [(s.start, s.end, s.type) for s in merged],
            [
                (4, 8, "МЕСТО_РОЖДЕНИЯ"),
                (10, 14, "КАРТА_СРОК"),
            ],
        )
        # При равной уверенности остается более раннее предложение.
        tied = [
            Span(4, 8, "МЕСТО_РОЖДЕНИЯ", 0.95, "chain"),
            Span(2, 10, "ОТРАСЛЬ", 0.95, "chain"),
        ]
        self.assertEqual(
            [(s.start, s.end, s.type) for s in predict.merge_page_add([], tied, 15)],
            [(2, 10, "ОТРАСЛЬ")],
        )


class TestImagesIntegration(unittest.TestCase):
    def test_images_flag_off_vs_on_preserves_cells(self):
        page = _fake_page()
        seen_inputs = []

        class FakeSearch:
            def detect_many(self, texts):
                seen_inputs.extend(texts)
                return [[
                    Span(8, 10, "ОТРАСЛЬ", 0.95, "chain"),
                    Span(18, 23, "КАРТА_СРОК", 0.9, "chain"),
                    Span(29, 38, "БИК", 0.99, "chain"),
                ]]

        class FakeReader:
            def read_pages(self, _path):
                return [page]

        with patch.object(predict.pipeline, "detect_page", return_value=[]):
            off_rows = list(predict._images([Path("doc.jpg")], FakeReader(), [], Counter(), Counter(), False, page_search=None))
            self.assertEqual(seen_inputs, [])
            self.assertEqual(json.loads(off_rows[0])["entities"], [])

            on_rows = list(predict._images([Path("doc.jpg")], FakeReader(), [], Counter(), Counter(), False, page_search=FakeSearch()))
            self.assertEqual(len(seen_inputs), 1)
            self.assertIsInstance(seen_inputs[0], PageText)
            self.assertEqual(seen_inputs[0].cells, (("a", "b"),))
            types = [e["type"] for e in json.loads(on_rows[0])["entities"]]
            self.assertEqual(types, ["ОТРАСЛЬ", "КАРТА_СРОК"])

    def test_images_adds_inn_fl_only_when_configured(self):
        page = _fake_page("отрасль ИТ, ИНН 123456789012")

        class FakeSearch:
            def detect_many(self, _texts):
                return [[
                    Span(8, 10, "ОТРАСЛЬ", 0.95, "chain"),
                    Span(16, 28, "ИНН_ФЛ", 0.9, "chain"),
                ]]

        class FakeReader:
            def read_pages(self, _path):
                return [page]

        with patch.object(predict.pipeline, "detect_page", return_value=[]):
            default_rows = list(
                predict._images([Path("doc.jpg")], FakeReader(), [], Counter(), Counter(), False, page_search=FakeSearch())
            )
            self.assertEqual([e["type"] for e in json.loads(default_rows[0])["entities"]], ["ОТРАСЛЬ"])

            four_rows = list(
                predict._images(
                    [Path("doc.jpg")],
                    FakeReader(),
                    [],
                    Counter(),
                    Counter(),
                    False,
                    page_search=FakeSearch(),
                    page_add_types=("ОТРАСЛЬ", "МЕСТО_РОЖДЕНИЯ", "КАРТА_СРОК", "ИНН_ФЛ"),
                )
            )
            self.assertEqual([e["type"] for e in json.loads(four_rows[0])["entities"]], ["ОТРАСЛЬ", "ИНН_ФЛ"])

    def test_run_does_not_build_chain_when_flag_off_for_images_only(self):
        with TemporaryDirectory() as tmp:
            src = Path(tmp) / "in"
            dst = Path(tmp) / "out"
            (src / "images").mkdir(parents=True)
            (src / "images" / "a.jpg").write_bytes(b"fake")

            class FakeReader:
                def preload(self):
                    pass

                def read_pages(self, _path):
                    return [_fake_page()]

            build_calls = []
            with (
                patch.dict(os.environ, {"PII_PROFILE": "release", "PII_PAGE_ADD": "0"}),
                patch.object(predict, "build_detectors", return_value=[]),
                patch.object(predict, "build_reader", return_value=FakeReader()),
                patch.object(predict.pipeline, "detect_page", return_value=[]),
                patch.object(upgrade, "build", side_effect=lambda *a, **kw: build_calls.append(1) or object()),
            ):
                rc = predict.run(src, dst)
            self.assertEqual(rc, 0)
            self.assertEqual(build_calls, [])

    def test_run_builds_chain_when_flag_on_for_images_only(self):
        with TemporaryDirectory() as tmp:
            src = Path(tmp) / "in"
            dst = Path(tmp) / "out"
            (src / "images").mkdir(parents=True)
            (src / "images" / "a.jpg").write_bytes(b"fake")

            class FakeReader:
                def preload(self):
                    pass

                def read_pages(self, _path):
                    return [_fake_page()]

            class FakeSearch:
                def detect_many(self, texts):
                    return [[Span(8, 10, "ОТРАСЛЬ", 0.95, "chain")]]

            build_calls = []
            with (
                patch.dict(os.environ, {"PII_PROFILE": "release", "PII_PAGE_ADD": "1"}),
                patch.object(predict, "build_detectors", return_value=[]),
                patch.object(predict, "build_reader", return_value=FakeReader()),
                patch.object(predict.pipeline, "detect_page", return_value=[]),
                patch.object(upgrade, "build", side_effect=lambda *a, **kw: build_calls.append(1) or FakeSearch()),
            ):
                rc = predict.run(src, dst)
            self.assertEqual(rc, 0)
            self.assertEqual(build_calls, [1])
            row = json.loads((dst / "img_pred.jsonl").read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual([e["type"] for e in row["entities"]], ["ОТРАСЛЬ"])

    def test_optional_page_search_error_keeps_base_findings(self):
        from pii.contracts import ResourceLoadError

        page = _fake_page()
        base_span = Span(0, 7, "ОРГАНИЗАЦИЯ", 0.9, "base")

        class FaultSearch:
            def detect_many(self, _texts):
                raise RuntimeError("synthetic failure")

        class LoadFaultSearch:
            def detect_many(self, _texts):
                raise ResourceLoadError("synthetic", RuntimeError("missing"))

        class FakeReader:
            def read_pages(self, _path):
                return [page]

        failures = Counter()
        warnings = Counter()
        with patch.object(predict.pipeline, "detect_page", return_value=[base_span]):
            rows = list(predict._images([Path("doc.jpg")], FakeReader(), [], failures, warnings, True, page_search=FaultSearch()))
        self.assertEqual(len(json.loads(rows[0])["entities"]), 1)
        self.assertEqual(sum(failures.values()), 0)
        self.assertEqual(warnings["добавления на странице не выполнены"], 1)

        class OomSearch:
            def detect_many(self, _texts):
                raise RuntimeError("CUDA out of memory.")

        class OutOfMemoryError(RuntimeError):
            pass

        class TypedOomSearch:
            def detect_many(self, _texts):
                raise OutOfMemoryError("device memory exhausted")

        for search_cls in (OomSearch, TypedOomSearch):
            oom_failures = Counter()
            oom_warn = Counter()
            with patch.object(predict.pipeline, "detect_page", return_value=[base_span]):
                oom_rows = list(
                    predict._images([Path("doc.jpg")], FakeReader(), [], oom_failures, oom_warn, True, page_search=search_cls())
                )
            self.assertEqual(oom_warn["добавления на странице не выполнены"], 0)
            self.assertEqual(oom_warn["страницы"], 0)
            self.assertEqual(oom_warn["нехватка видеопамяти в добавлениях на странице"], 1)
            self.assertEqual(sum(oom_failures.values()), 0)
            entities = json.loads(oom_rows[0])["entities"]
            self.assertEqual(len(entities), 1)
            self.assertEqual(entities[0]["type"], "ОРГАНИЗАЦИЯ")

        with patch.object(predict.pipeline, "detect_page", return_value=[base_span]):
            with self.assertRaises(predict._DeliveryLoadStop) as ctx:
                list(predict._images([Path("doc.jpg")], FakeReader(), [], Counter(), Counter(), True, page_search=LoadFaultSearch()))
        self.assertIsInstance(ctx.exception.__cause__, ResourceLoadError)


if __name__ == "__main__":
    unittest.main()

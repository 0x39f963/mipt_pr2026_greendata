import os
import unittest
from unittest.mock import patch

from pii import pipeline
from pii.contracts import Glyph, Page, Span
from pii.pages.tables import PageText, bind


FILLER = [[(10, "Анкета участника")], [(10, "Заполняется печатными буквами")],
          [(10, "Подпись заявителя")], [(10, "Отметка о приёме")]]


def page_with_rows(rows, step=20):
    text = ""
    glyphs = []
    for n, row in enumerate(rows):
        y = step*n
        for x, label in row:
            text += label + "\n"
            glyphs.extend(Glyph((x+5*i, y, x+5*i+5, y+10), len(text))
                          for i in range(len(label)))
            glyphs.append(None)
    return Page(0, 600, 800, text, glyphs)


def found(rows, **flags):
    page = page_with_rows(rows)
    env = {"PII_TABLE_FORM": "1", **flags}
    with patch.dict(os.environ, env):
        bind(page)
    return page, [(s.type, page.text[s.start:s.end]) for s in getattr(page.text, "form_candidates", [])]


class TestTableForm(unittest.TestCase):
    def test_flag_off_keeps_page(self):
        rows = FILLER[:2] + [[(10, "Паспорт: серия 12 34"), (200, "номер 567890")]] + FILLER[2:]
        for env in ({}, {"PII_TABLE_HEADER": "1"}):
            page = page_with_rows(rows)
            with patch.dict(os.environ, env):
                os.environ.pop("PII_TABLE_FORM", None)
                bind(page)
            self.assertFalse(hasattr(page.text, "form_candidates"))

    def test_series_and_number_in_neighbour_lines(self):
        rows = FILLER[:2] + [[(10, "Паспорт: серия 12 34"), (200, "номер 567890")]] + FILLER[2:]
        _, spans = found(rows)
        self.assertEqual(spans, [("ПАСПОРТ_СЕРИЯ", "12 34"), ("ПАСПОРТ_НОМЕР", "567890")])

    def test_labels_in_separate_cells(self):
        rows = FILLER[:2] + [[(10, "Серия"), (60, "12 34"), (150, "Номер"), (200, "567890")]] + FILLER[2:]
        _, spans = found(rows)
        self.assertEqual(spans, [("ПАСПОРТ_СЕРИЯ", "12 34"), ("ПАСПОРТ_НОМЕР", "567890")])

    def test_zero_series_is_placeholder(self):
        rows = FILLER[:2] + [[(10, "Паспорт: серия 00 00"), (200, "номер 567890")]] + FILLER[2:]
        _, spans = found(rows)
        self.assertEqual(spans, [("ПАСПОРТ_НОМЕР", "567890")])
        _, spans = found(rows, PII_FORM_ZERO_SERIES="1")
        self.assertIn(("ПАСПОРТ_СЕРИЯ", "00 00"), spans)

    def test_neighbour_number_needs_series(self):
        # Соседние числовые поля без подписи серии остаются правилам текста.
        rows = FILLER[:2] + [[(10, "Лицевой счёт 4321"), (200, "номер 567890")],
                             [(10, "Индекс"), (200, "123456")]] + FILLER[2:]
        _, spans = found(rows)
        self.assertEqual(spans, [])

    def test_other_document_is_skipped(self):
        rows = FILLER[:2] + [[(10, "Водительское удостоверение: серия 12 34"), (300, "номер 567890")],
                             [(10, "Свидетельство"), (150, "серия 12 34"), (300, "номер 567890")]] + FILLER[2:]
        _, spans = found(rows)
        self.assertEqual(spans, [])

    def test_issuer_with_wrapped_place(self):
        rows = FILLER[:2] + [[(10, "кем и когда выдан Заречный отдел")],
                             [(12, "г. Ладожск 01.02.2010")]] + FILLER[2:]
        _, spans = found(rows)
        self.assertEqual(spans, [("ПАСПОРТ_КЕМ_ВЫДАН", "Заречный отдел"), ("ПАСПОРТ_КЕМ_ВЫДАН", "г. Ладожск")])

    def test_wrap_needs_place_and_free_band(self):
        rows = FILLER[:2] + [[(10, "кем выдан Заречный отдел")],
                             [(12, "Адрес регистрации")]] + FILLER[2:]
        _, spans = found(rows)
        self.assertEqual(spans, [("ПАСПОРТ_КЕМ_ВЫДАН", "Заречный отдел")])

    def test_issuer_value_stops_before_date(self):
        rows = FILLER[:2] + [[(10, "Кем выдан"), (150, "Заречный отдел г. Ладожск, 01.02.2010")]] + FILLER[2:]
        _, spans = found(rows)
        self.assertEqual(spans, [("ПАСПОРТ_КЕМ_ВЫДАН", "Заречный отдел г. Ладожск")])

    def test_bare_issued_needs_passport(self):
        rows = FILLER[:2] + [[(10, "Диплом выдан"), (150, "Отделом кадров завода")],
                             [(10, "Кем выдан"), (150, "12.03.2010")],
                             [(10, "Паспорт, выданный отделом кадров, не принимается")]] + FILLER[2:]
        _, spans = found(rows)
        self.assertEqual(spans, [])
        rows = FILLER[:2] + [[(10, "паспорт серия 12 34"), (200, "№ 567890")],
                             [(10, "выдан"), (150, "Заречным отделом")]] + FILLER[2:]
        _, spans = found(rows)
        self.assertIn(("ПАСПОРТ_КЕМ_ВЫДАН", "Заречным отделом"), spans)

    def test_packed_table_cell(self):
        rows = FILLER[:2] + [[(10, "1"), (60, "Иванов Иван"), (200, "12 34 567890"),
                              (270, "Заречный отдел, 01.02.2010")],
                             [(10, "2"), (60, "Петров Пётр"), (200, "23 45 678901")]] + FILLER[2:]
        _, spans = found(rows)
        self.assertEqual(spans, [("ПАСПОРТ_СЕРИЯ", "12 34"), ("ПАСПОРТ_НОМЕР", "567890"),
                                 ("ПАСПОРТ_КЕМ_ВЫДАН", "Заречный отдел")])

    def test_side_caption_with_semantic_label(self):
        rows = FILLER[:2] + [[(10, "Дата (число, месяц, год) рождения"), (300, "01.02.1990")],
                             [(10, "Место работы"), (300, "Школа «Северная звезда»")],
                             [(10, "Место работы или учёбы"), (300, "не работает")],
                             [(10, "Дата заполнения"), (300, "02.03.2020")]] + FILLER[2:]
        _, spans = found(rows)
        self.assertEqual(spans, [("ДАТА_РОЖДЕНИЯ", "01.02.1990"), ("ОРГАНИЗАЦИЯ", "Школа «Северная звезда»")])

    def test_mixed_page_keeps_side_cells(self):
        rows = [[(10, "Фамилия"), (200, "Иванов")], [(10, "Имя"), (200, "Иван")],
                [(10, "Отчество"), (200, "Иванович")],
                [(10, "Паспорт: серия 12 34"), (200, "номер 567890")],
                [(10, "кем выдан Заречный отдел")]]
        base = page_with_rows(rows)
        with patch.dict(os.environ, PII_TABLE_HEADER="1"):
            os.environ.pop("PII_TABLE_FORM", None)
            bind(base)
        page, spans = found(rows)
        self.assertTrue(base.text.cells)
        self.assertEqual(page.text.cells, base.text.cells)
        self.assertIn(("ПАСПОРТ_НОМЕР", "567890"), spans)
        self.assertIn(("ПАСПОРТ_КЕМ_ВЫДАН", "Заречный отдел"), spans)

    def test_second_table_and_employer_column(self):
        head = [(10, "№ п/п"), (90, "Число месяц и год рождения"), (350, "Место работы")]
        rows = [[(220, "Анкета")], [(180, "Список участников")], head,
                [(10, "1"), (90, "01.02.1990"), (350, "СШ «Заря»")],
                [(10, "2"), (90, "02.03.1991"), (350, "СШ «Заря»")],
                [(180, "Список представителей")], head,
                [(10, "1"), (90, "03.04.1970"), (350, "СШ «Заря»")],
                [(10, "2"), (90, "04.05.1971"), (350, "СШ «Заря»")]]
        counts = {}
        for flag in ("PII_TABLE_HEADER", "PII_TABLE_FORM"):
            page = page_with_rows(rows)
            with patch.dict(os.environ, {flag: "1"}):
                bind(page)
            counts[flag] = sum(k == "ДАТА_РОЖДЕНИЯ" for k, _ in page.text.cells)
        self.assertEqual(counts, {"PII_TABLE_HEADER": 2, "PII_TABLE_FORM": 4})
        self.assertEqual([v for k, v in found(rows)[1] if k == "ОРГАНИЗАЦИЯ"], ["СШ «Заря»"]*4)

    def test_deep_header(self):
        rows = [[(220, "Анкета")], [(180, "Список участников")],
                [(10, "№"), (100, "Дата"), (300, "Паспортные данные")],
                [(100, "рождения"), (300, "(кем выдан,")],
                [(100, "(число,"), (300, "когда)")],
                [(100, "месяц,")], [(100, "год)")],
                [(10, "1"), (100, "01.02.1990"), (300, "12 34 567890")]]
        kinds = {}
        for flag in ("PII_TABLE_HEADER", "PII_TABLE_FORM"):
            page = page_with_rows(rows, step=14)
            with patch.dict(os.environ, {flag: "1"}):
                bind(page)
            kinds[flag] = {k for k, _ in getattr(page.text, "cells", [])}
        self.assertNotIn("ДАТА_РОЖДЕНИЯ", kinds["PII_TABLE_HEADER"])
        self.assertLessEqual({"ДАТА_РОЖДЕНИЯ", "ПАСПОРТ_НОМЕР", "ПАСПОРТ_СЕРИЯ"}, kinds["PII_TABLE_FORM"])

    def test_finalize_adds_only_on_free_place(self):
        value = "Кем выдан Заречный отдел г. Ладожск"
        issuer = Span(10, len(value), "ПАСПОРТ_КЕМ_ВЫДАН", .99, "label:form")
        text = PageText(value)
        text.form_candidates = [issuer]
        city = Span(28, len(value), "ГОРОД", .9, "model:test")
        self.assertEqual(pipeline._finalize(text, [city]), [issuer])
        # Готовая находка другого рода остаётся на месте, поле анкеты её не вытесняет.
        position = Span(10, 24, "ДОЛЖНОСТЬ", .9, "model:test")
        self.assertEqual(pipeline._finalize(text, [position]), [position])
        self.assertEqual(pipeline._finalize(value, [position]), [position])

    def test_ready_organization_is_kept(self):
        rows = FILLER[:2] + [[(10, "Место работы"), (300, "Школа «Северная звезда»")]] + FILLER[2:]
        page, spans = found(rows)
        start = page.text.index("Школа")
        ready = Span(start, start+5, "ОРГАНИЗАЦИЯ", .9, "model:test")
        self.assertEqual(pipeline._finalize(page.text, [ready]), [ready])
        self.assertEqual([s.type for s in pipeline._finalize(page.text, [])], ["ОРГАНИЗАЦИЯ"])


if __name__ == "__main__":
    unittest.main()

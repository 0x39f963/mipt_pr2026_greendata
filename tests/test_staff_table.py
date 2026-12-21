"""Тесты столбца должности в таблице с многострочной шапкой под PII_PAGE_FIX."""

import os
import unittest
from unittest.mock import patch

from pii import pipeline
from pii.contracts import Glyph, Page, Span
from pii.pages import forms
from pii.pages.tables import bind

FILLER = [[(10, "Сведения о потребности в работниках")], [(10, "Заполняется работодателем")]]
# Шапка в три строки: слова одной подписи стоят в разных строках, как в узких графах бланка.
HEADER = [
    [(10, "№"), (60, "Наименование"), (230, "Количество"), (330, "Размер заработной")],
    [(10, "п/п"), (60, "профессии"), (230, "(чел.)"), (330, "платы")],
    [(60, "(должности)"), (330, "(тыс. руб.)")],
]
RECORDS = [
    [(10, "1."), (60, "инженер"), (230, "2"), (330, "45,5")],
    # OCR склеил название с числом из графы количества: между ними только пробелы.
    [(10, "2."), (60, "главный бухгалтер" + " "*17 + "1"), (330, "60")],
]
TAIL = [[(10, "Подпись руководителя")], [(10, "Отметка о приёме")]]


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
    with patch.dict(os.environ, {"PII_PAGE_FIX": "1", **flags}):
        bind(page)
    return page, [(s.type, page.text[s.start:s.end]) for s in getattr(page.text, "form_candidates", [])]


class TestStaffTable(unittest.TestCase):
    def test_job_column_under_deep_header(self):
        _, spans = found(FILLER + HEADER + RECORDS + TAIL)
        # Число из соседней графы, приклеенное к названию, в находку не входит. Зарплата без валюты не добавляется.
        self.assertEqual(spans, [("ДОЛЖНОСТЬ", "инженер"), ("ДОЛЖНОСТЬ", "главный бухгалтер")])

    def test_flag_off_keeps_page(self):
        for env in ({}, {"PII_PAGE_FIX": "0"}):
            page = page_with_rows(FILLER + HEADER + RECORDS + TAIL)
            with patch.dict(os.environ, env):
                if not env:
                    os.environ.pop("PII_PAGE_FIX", None)
                bind(page)
            self.assertFalse(getattr(page.text, "form_candidates", None))

    def test_side_caption_form_is_not_a_table(self):
        rows = FILLER + [[(10, "Должность"), (230, "инженер 2 категории")],
                         [(10, "Оклад"), (230, "45 000 руб.")],
                         [(10, "Индекс"), (230, "101000")],
                         [(10, "Страна"), (230, "Россия")]] + TAIL
        _, spans = found(rows)
        self.assertEqual(spans, [])

    def test_column_with_captions_of_other_fields_is_skipped(self):
        rows = FILLER + [[(10, "№"), (60, "Должность"), (330, "Примечание")],
                         [(10, "1."), (60, "Оклад"), (330, "да")],
                         [(10, "2."), (60, "Телефон"), (330, "нет")]] + TAIL
        _, spans = found(rows)
        self.assertEqual(spans, [])

    def test_values_with_digits_or_marks_are_skipped(self):
        records = [[(10, "1."), (60, "–"), (230, "2"), (330, "45,5")],
                   [(10, "2."), (60, "код 1234"), (230, "1"), (330, "60")]]
        _, spans = found(FILLER + HEADER + records + TAIL)
        self.assertEqual(spans, [])

    def test_heading_words(self):
        self.assertEqual(forms.staff_heading("Наименование профессии (специальности, должности)"), "ДОЛЖНОСТЬ")
        self.assertEqual(forms.staff_heading("Размер заработ ной платы (тыс. руб.)"), "ЗАРПЛАТА")
        self.assertNotIn(forms.staff_heading("Количество (чел.)"), ("ДОЛЖНОСТЬ", "ЗАРПЛАТА"))

    def test_finalize_adds_only_on_free_place(self):
        page, spans = found(FILLER + HEADER + RECORDS + TAIL)
        text = page.text
        a = text.index("инженер")
        ready = Span(a, a+len("инженер"), "ФАМИЛИЯ", .9, "rubert")
        result = pipeline._finalize(text, [ready])
        self.assertIn(ready, result)
        self.assertEqual([text[s.start:s.end] for s in result if s.type == "ДОЛЖНОСТЬ"], ["главный бухгалтер"])


if __name__ == "__main__":
    unittest.main()

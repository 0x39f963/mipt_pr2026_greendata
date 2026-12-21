import os
import unittest
from unittest.mock import patch

from pii.contracts import Glyph, Page
from pii.pages.tables import bind
from pii.rules.cells import column_types
from pii.rules.columns import IGNORE


def page_with_rows(rows):
    text = ""
    glyphs = []
    for n, row in enumerate(rows):
        y = 20*n
        for x, label in row:
            text += label + "\n"
            glyphs.extend(Glyph((x+5*i, y, x+5*i+5, y+10), len(text))
                          for i in range(len(label)))
            glyphs.append(None)
    return Page(0, 600, 800, text, glyphs)


class TestTableHeader(unittest.TestCase):
    def test_form_labels(self):
        labels = ["№ п/п", "Число, месяц и год рождения", "Паспорт серия", "№", "Выдан", "ИНН"]
        cols = [[] for _ in labels]
        self.assertEqual(column_types(labels, cols, form=True),
                         [IGNORE, "ДАТА_РОЖДЕНИЯ", "ПАСПОРТ_СЕРИЯ", "ПАСПОРТ_НОМЕР",
                          "ПАСПОРТ_КЕМ_ВЫДАН", "ИНН"])
        self.assertIsNone(column_types(labels, cols)[4])

    def test_skip_title(self):
        rows = [[(220, "Анкета")], [(180, "Список участников")],
                [(10, "№ п/п"), (90, "Число месяц и год рождения"), (350, "Паспорт серия")],
                [(10, "1"), (90, "01.02.1990"), (350, "1234")],
                [(10, "2"), (90, "02.03.1991"), (350, "2345")]]
        for flag in ("0", "1"):
            page = page_with_rows(rows)
            with patch.dict(os.environ, PII_TABLE_HEADER=flag):
                bind(page)
            kinds = [k for k, _ in getattr(page.text, "cells", [])]
            for kind in ("ДАТА_РОЖДЕНИЯ", "ПАСПОРТ_СЕРИЯ"):
                self.assertEqual(kinds.count(kind), 2 if flag == "1" else 0)

    @patch.dict(os.environ, PII_TABLE_HEADER="1")
    def test_split_heading_and_empty_service_column(self):
        page = page_with_rows([[(150, "Сводная ведомость")],
                               [(10, "№"), (100, "Дата"), (350, "Паспорт")],
                               [(10, "п/п"), (100, "рождения"), (350, "серия")],
                               [(10, "1"), (100, "01.02.1990"), (350, "1234")],
                               [(100, "02.03.1991"), (350, "2345")]])
        bind(page)
        cells = getattr(page.text, "cells", [])
        for kind in ("ДАТА_РОЖДЕНИЯ", "ПАСПОРТ_СЕРИЯ"):
            self.assertEqual(sum(k == kind for k, _ in cells), 2)

    @patch.dict(os.environ, PII_TABLE_HEADER="1")
    def test_single_caption_in_title_is_insufficient(self):
        page = page_with_rows([[(10, "Сводная ведомость")], [(100, "Дата рождения")],
                               [(10, "1"), (100, "01.02.1990")],
                               [(10, "2"), (100, "02.03.1991")]])
        bind(page)
        self.assertFalse(any(k == "ДАТА_РОЖДЕНИЯ" for k, _ in getattr(page.text, "cells", [])))

    @patch.dict(os.environ, PII_TABLE_HEADER="1")
    def test_combined_passport_cell_uses_separate_ranges(self):
        page = page_with_rows([[(190, "Перечень")],
                               [(10, "№ п/п"), (120, "Паспорт серия"), (300, "Выдан")],
                               [(10, "1"), (120, "12 34 567890"), (300, "—")]])
        bind(page)
        cells = getattr(page.text, "cells", [])
        start = page.text.index("12 34")
        self.assertIn(("ПАСПОРТ_СЕРИЯ", [(start, start+5)]), cells)
        self.assertIn(("ПАСПОРТ_НОМЕР", [(start+6, start+12)]), cells)

    @patch.dict(os.environ, PII_TABLE_HEADER="1")
    def test_side_caption_is_local(self):
        page = page_with_rows([[(10, "Число, месяц и год рождения"), (200, "01.02.1990")],
                               [(10, "Примечание"), (200, "02.03.1991")]])
        bind(page)
        self.assertEqual(sum(k == "ДАТА_РОЖДЕНИЯ" for k, _ in page.text.cells), 1)

    @patch.dict(os.environ, PII_TABLE_HEADER="1")
    def test_form_pass_does_not_reclassify_organization(self):
        rows = [[(210, "Ведомость")], [(100, "Список записей")],
                [(10, "№ п/п"), (100, "Дата рождения"), (300, "Организация")],
                [(10, "1"), (100, "01.02.1990"), (300, "Текст")]]
        page = page_with_rows(rows)
        bind(page)
        kinds = [k for k, _ in getattr(page.text, "cells", [])]
        self.assertIn("ДАТА_РОЖДЕНИЯ", kinds)
        self.assertNotIn("ОРГАНИЗАЦИЯ", kinds)

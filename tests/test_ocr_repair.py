import os
import unittest
from unittest.mock import patch

from pii import pipeline
from pii.contracts import Glyph, Page, Span
from pii.pages import repair
from pii.pages.tables import bind


FILLER = [[(10, "Карточка клиента")], [(10, "Заполняется оператором")]]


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
    return Page(0, 900, 800, text, glyphs)


def found(rows, flag="1", step=20):
    page = page_with_rows(FILLER + rows, step)
    with patch.dict(os.environ, PII_OCR_REPAIR=flag):
        os.environ.pop("PII_TABLE_FORM", None)
        bind(page)
    return [(s.type, page.text[s.start:s.end]) for s in getattr(page.text, "form_candidates", [])]


class TestOcrRepair(unittest.TestCase):
    def test_flag_off(self):
        rows = [[(10, "MAC-адрес = А4:5Е:60:С1:0В:9F")], [(10, "Эл. почта: ivan.petrov@mail ru")]]
        self.assertEqual(found(rows, "0"), [])

    def test_mac_with_cyrillic_twins_and_dots(self):
        rows = [[(10, "MAC-адрес = А4:5Е:60:С1:0В:9F")], [(10, "МАС-адрес = a4:5e.60:c1:0b:9f")],
                [(10, "MAC = а45е.60с1.0b9f")], [(10, "МАС-адрес: А45Е60С10В9F")]]
        self.assertEqual(found(rows), [("MAC", "А4:5Е:60:С1:0В:9F"), ("MAC", "a4:5e.60:c1:0b:9f"),
                                       ("MAC", "а45е.60с1.0b9f"), ("MAC", "А45Е60С10В9F")])

    def test_mac_needs_no_repair_or_is_not_mac(self):
        rows = [[(10, "MAC-адрес = a4:5e:60:c1:0b:9f")], [(10, "Версия 12.30.45.10.20.30")],
                [(10, "Счётчик 1234.5678.9012")], [(10, "Код: А45Е60С10В9F")]]
        self.assertEqual(found(rows), [])

    def test_mac_in_typed_cell_and_wrapped(self):
        page = page_with_rows([[(10, "А45Е60С10В9F")], [(10, "123456789012")],
                               [(300, "a4:5e:60:c1:0b:")], [(300, "9f")]], step=14)
        text = page.text
        cells = [("MAC", [(0, 12)]), ("MAC", [(13, 25)])]
        rows = [[type("L", (), dict(start=26, end=41, x=300, right=375, y=33, value=text[26:41], bounds=(26, 41)))()],
                [type("L", (), dict(start=42, end=44, x=300, right=310, y=47, value=text[42:44], bounds=(42, 44)))()]]
        spans = [(s.type, text[s.start:s.end]) for s in repair.mac_cells(text, cells, rows, 10)]
        self.assertEqual(spans, [("MAC", "А45Е60С10В9F"), ("MAC", "a4:5e:60:c1:0b:"), ("MAC", "9f")])

    def test_email_lost_dot_and_twins(self):
        rows = [[(10, "Эл. почта: ivan.petrov@mail ru")], [(10, "Эл. почта: ivan.petrov@mailru")],
                [(10, "Эл. почта: ivan.реtrov@mail.ги")], [(10, "Эл. почта: ivan.petrov@mail,com")]]
        self.assertEqual(found(rows), [("EMAIL", "ivan.petrov@mail ru"), ("EMAIL", "ivan.petrov@mailru"),
                                       ("EMAIL", "ivan.реtrov@mail.ги"), ("EMAIL", "ivan.petrov@mail,com")])

    def test_email_distorted_at(self):
        rows = [[(10, "Эл. почта: i.petrov[atJmail.example")], [(10, "Эл. почта: i.petrov(coбaкa)mail.example")],
                [(10, "Эл, noчтa: ivan.petrovgmail.com")], [(10, "Эл. почта:"), (200, "ivan.petrovgmail.com")]]
        self.assertEqual(found(rows), [("EMAIL", "i.petrov[atJmail.example"), ("EMAIL", "i.petrov(coбaкa)mail.example"),
                                       ("EMAIL", "ivan.petrovgmail.com"), ("EMAIL", "ivan.petrovgmail.com")])

    def test_email_negative(self):
        rows = [[(10, "Эл. почта: ivan.petrov@mail.ru")], [(10, "Пишите на box@host со всеми вопросами")],
                [(10, "Сайт: example.com")], [(10, "Канал @novosti_ru")], [(10, "Эл. почта: не указана")]]
        self.assertEqual(found(rows), [])

    def test_email_wrapped_to_second_line(self):
        rows = [[(10, "Эл. почта: ivan.petrov@long-host")], [(10, "name-12345.example")],
                [(10, "Телефон: 8 900 000-00-00")],
                [(400, "ivan@host.co")], [(400, "m")]]
        self.assertEqual(found(rows, step=14), [("EMAIL", "ivan.petrov@long-host"), ("EMAIL", "name-12345.example"),
                                                ("EMAIL", "m")])
        rows = [[(10, "ivan.petrov@mail.example")], [(10, "Иванов")], [(400, "ivan@host")], [(400, "Примечание")]]
        self.assertEqual(found(rows, step=14), [])
        # Строка ниже через пустой ряд к адресу не относится.
        self.assertEqual(found([[(10, "ivan.petrov@long-host")], [(10, "name-12345.example")]]), [])

    def test_url_scheme_and_dot(self):
        rows = [[(10, "Адрес сайта = http:/host.example/path")], [(10, "Адрес сайта = htps://www.host example/a?id=5")],
                [(10, "Адрес сайта = hup:/shop-12345 com")], [(10, "Адрес сайта = htps/host.example")]]
        self.assertEqual(found(rows), [("URL", "http:/host.example/path"), ("URL", "htps://www.host example/a?id=5"),
                                       ("URL", "hup:/shop-12345 com"), ("URL", "htps/host.example")])

    def test_url_negative(self):
        rows = [[(10, "Адрес сайта = https://www.host.example/a?id=5")], [(10, "Раздел help/docs.example.com")],
                [(10, "Протокол http: порт 80")], [(10, "http://адрес сайта")]]
        self.assertEqual(found(rows), [])

    def test_index_pairs_in_one_row(self):
        rows = [[(10, "Индекс:"), (80, "123456"), (300, "Индекс:"), (380, "654321")],
                [(10, "Номер заказа:"), (120, "123456"), (300, "Индекс:"), (380, "923456")],
                [(10, "Индекс:"), (80, "Страна:")]]
        self.assertEqual(found(rows), [("ИНДЕКС", "123456"), ("ИНДЕКС", "654321")])

    def test_ready_span_is_kept(self):
        page = page_with_rows(FILLER + [[(10, "Эл. почта: ivan.petrov@mail ru")]])
        with patch.dict(os.environ, PII_OCR_REPAIR="1"):
            bind(page)
        start = page.text.index("ivan")
        login = Span(start, start+11, "ЛОГИН", .9, "model:test")
        self.assertEqual(pipeline._finalize(page.text, [login]), [login])
        self.assertEqual([(s.type, s.source) for s in pipeline._finalize(page.text, [])], [("EMAIL", "format:repair")])


if __name__ == "__main__":
    unittest.main()

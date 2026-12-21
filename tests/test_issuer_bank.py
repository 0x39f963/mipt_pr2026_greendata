"""Орган выдачи и банк целиком: синтетические строки без настоящих данных."""
import os
import unittest
from unittest.mock import patch

from pii import pipeline
from pii.contracts import Span
from pii.pages.tables import PageText
from pii.pipeline import resolve
from pii.rules import RuleDetector
from pii.rules.identity import issuing_authorities
from pii.rules.organizations import full_banks


def found(text, kind=None, extra=()):
    spans = pipeline._finalize(text, RuleDetector().detect(text) + list(extra))
    return [(s.type, text[s.start:s.end]) for s in spans if kind in (None, s.type)]


class FullBankTests(unittest.TestCase):
    def test_form_and_suffix(self):
        for text, name in [
            ("Оплата через ПАО «Северный Луч» БАНК по счёту", "ПАО «Северный Луч» БАНК"),
            ("Счёт открыт в Банк Факел (ПАО), БИК указан ниже", "Банк Факел (ПАО)"),
            ("Счёт открыт в Банк ДОМ.СВТ (АО).", "Банк ДОМ.СВТ (АО)"),
            ("Кредитор АО «КБ «Заречье»» выдал справку", "АО «КБ «Заречье»»"),
        ]:
            with self.subTest(name=name):
                self.assertIn(name, [text[a:b] for a, b in full_banks(text)])
                self.assertIn(("БАНК", name), found(text, "БАНК"))
                # Форма в кавычках больше не уходит отдельной организацией.
                self.assertEqual(found(text, "ОРГАНИЗАЦИЯ"), [])

    def test_no_glue(self):
        # Строчное «банк» после названия фирмы начинает новое значение.
        for text in ("Поставщик ООО «Ромашка», банк получателя указан в счёте",
                     "Договор с ООО «Ромашка» банк не подписал",
                     "Банк Факел предоставил выписку"):
            with self.subTest(text=text):
                self.assertEqual(full_banks(text), [])


    def test_neighbour_field_kept(self):
        # «БАНК» как заголовок следующего поля или соседней колонки не приклеивается.
        for text, expected in [
            ("Работодатель: ООО «Лира»\nБАНК: ПАО «Ветер»", [("ОРГАНИЗАЦИЯ", "ООО «Лира»"), ("БАНК", "ПАО «Ветер»")]),
            ("ООО «Лира» БАНК ПОЛУЧАТЕЛЯ: ПАО «Ветер»", [("ОРГАНИЗАЦИЯ", "ООО «Лира»"), ("БАНК", "ПАО «Ветер»")]),
            ("Работодатель: ПАО «Лира» БАНК", [("ОРГАНИЗАЦИЯ", "ПАО «Лира»")]),
        ]:
            with self.subTest(text=text):
                self.assertEqual(found(text), expected)
        text = "ООО «Лира»\tБАНК\tПАО «Ветер»"
        self.assertEqual(full_banks(text), [])
        self.assertIn(("ОРГАНИЗАЦИЯ", "ООО «Лира»"), found(text))

    def test_bank_word_wins_over_org_field(self):
        # «Банк … (ПАО)» остаётся банком и после подписи организации.
        text = "Обслуживающая организация: Банк Факел (АО)"
        self.assertEqual(full_banks(text), [(text.index("Банк"), len(text))])

    def test_old_form(self):
        text = "Договор с ОАО «Лира» БАНК"
        self.assertEqual(found(text, "БАНК"), [("БАНК", "ОАО «Лира» БАНК")])


class IssuerTests(unittest.TestCase):
    def spans(self, text):
        return [(text[a:b], r) for a, b, r in issuing_authorities(text)]

    def test_whole_authority(self):
        for text, value in [
            ("Паспорт 4510 123456. Документ оформил ГУ МВД России по Заречной области; код 500-001",
             "ГУ МВД России по Заречной области"),
            ("Кем выдн паспорт: ОУФМС России по гор. Ладожску по району Озёрный",
             "ОУФМС России по гор. Ладожску по району Озёрный"),
            ("паспорт: Отделом УФМС России по Заречная обл. в городе с. Ключи (Зар.) и адрес регистрации",
             "Отделом УФМС России по Заречная обл. в городе с. Ключи (Зар.)"),
            ("В паспорте написано: УФМС России по Заречная обл. Новый адрес", "УФМС России по Заречная обл."),
            ("Паспорт получил в ГУ МВД России по Заречный край в 2018 году", "ГУ МВД России по Заречный край"),
            ("паспорт 4510 123456, выдал ТП №23 отдела УФМС России по Заречной области",
             "ТП №23 отдела УФМС России по Заречной области"),
            ("Паспорт: ГУ МВД России по г. Ладожску и Заречной области; код 780-001",
             "ГУ МВД России по г. Ладожску и Заречной области"),
        ]:
            with self.subTest(value=value):
                self.assertIn(value, [v for v, _ in self.spans(text)])

    def test_nested_geo_removed(self):
        text = "Паспорт 4510 123456. Документ оформил ГУ МВД России по Заречной области; код 500-001"
        kinds = [k for k, v in found(text) if "России" in v or "Заречной" in v]
        self.assertEqual(kinds, ["ПАСПОРТ_КЕМ_ВЫДАН"])

    def test_agency_not_issuer(self):
        # Ведомство как работодатель, участник новости или без признаков документа.
        for text in ("Вакансия: сотрудник ГУ МВД России по Заречной области, паспорт обязателен",
                     "Пресс-служба ГУ МВД России по Заречной области сообщила о задержании",
                     "Начальник УМВД России по Ладожску провёл приём граждан",
                     "Отчёт УМВД России по Ладожску за квартал опубликован"):
            with self.subTest(text=text):
                self.assertEqual(self.spans(text), [])

    def test_critic_roles(self):
        # Выдача премии, другой документ, номер заказа, английский issue, требование паспорта в вакансии.
        for text in ("Выдана премия сотруднику ГУ МВД России по Москве.",
                     "Водительское удостоверение оформило ГУ МВД России по Москве",
                     "Паспорт сдан, водительское удостоверение оформило ГУ МВД России по Москве",
                     "Заказ 123-456. Работодатель: ГУ МВД России по Москве",
                     "Open issue #42. Employer: ГУ МВД России по Москве",
                     "Passport required. Employer: ГУ МВД России по Москве"):
            with self.subTest(text=text):
                self.assertEqual(self.spans(text), [])
                org = Span(text.index("ГУ"), len(text.rstrip(".")), "ОРГАНИЗАЦИЯ", .99, "model:test")
                self.assertNotIn("ПАСПОРТ_КЕМ_ВЫДАН", [k for k, _ in found(text, extra=[org])])

    def test_critic_bounds(self):
        for text, value in [
            ("Паспорт: ГУ МВД РОССИИ ПО Г. ЛУЧ ДАТА ВЫДАЧИ 10.10.2020", "ГУ МВД РОССИИ ПО Г. ЛУЧ"),
            ("Passport: ГУ МВД России по Москве unit_code=123-456 city=Test status=open", "ГУ МВД России по Москве"),
            ("Паспорт: ГУ МВД России по Московской\nобласти", "ГУ МВД России по Московской\nобласти"),
            ("Паспорт: ГУ МВД России по Москве ;", "ГУ МВД России по Москве"),
            ("12 34 567890\nГУ МВД России по Москве и области", "ГУ МВД России по Москве и области"),
        ]:
            with self.subTest(value=value):
                self.assertEqual([v for v, _ in self.spans(text)], [value])
                self.assertIn(("ПАСПОРТ_КЕМ_ВЫДАН", value), found(text))

    def test_form_value_wins_over_rule_part(self):
        # Поле анкеты из геометрии бланка шире правила: обрывок правила уступает ему.
        text = PageText("12 34 567890\nГУ МВД России по Москве и прилегающей области")
        start = text.index("ГУ")
        form = Span(start, len(text), "ПАСПОРТ_КЕМ_ВЫДАН", .99, "label:form")
        text.form_candidates = [form]
        rule = RuleDetector().detect(text)
        self.assertTrue(any(s.type == form.type and s.start == start and s.end < form.end for s in rule))
        self.assertEqual([s for s in pipeline._finalize(text, rule) if s.type == form.type], [form])

    def test_form_page_keeps_whole_value(self):
        from tests.test_table_form import page_with_rows
        from pii.pages.tables import bind
        value = "ГУ МВД России по Москве и прилегающей области"
        page = page_with_rows([[(220, "Анкета")], [(10, "Паспорт"), (300, "12 34 567890")],
                               [(10, "Кем выдан"), (300, value)]])
        with patch.dict(os.environ, {"PII_TABLE_FORM": "1"}):
            bind(page)
        text = page.text
        self.assertIn(("ПАСПОРТ_КЕМ_ВЫДАН", value), found(text))

    def test_label_keeps_rank(self):
        text = "Кем выдан: УФМС России по Заречной области"
        self.assertEqual(self.spans(text), [("УФМС России по Заречной области", 3)])


if __name__ == "__main__":
    unittest.main()

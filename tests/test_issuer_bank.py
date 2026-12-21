"""Орган выдачи и банк целиком: синтетические строки без настоящих данных."""
import unittest

from pii.pipeline import resolve
from pii.rules import RuleDetector
from pii.rules.identity import issuing_authorities
from pii.rules.organizations import full_banks


def found(text, kind=None):
    return [(s.type, text[s.start:s.end]) for s in resolve(RuleDetector().detect(text)) if kind in (None, s.type)]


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

    def test_label_keeps_rank(self):
        text = "Кем выдан: УФМС России по Заречной области"
        self.assertEqual(self.spans(text), [("УФМС России по Заречной области", 3)])


if __name__ == "__main__":
    unittest.main()

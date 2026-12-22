"""Серия и номер ВУ и паспорта по отдельной подписи. Все строки синтетические."""

import unittest

from pii import pipeline
from pii.contracts import Span
from pii.pages.tables import PageText
from pii.rules import RuleDetector
from pii.rules.doc_series import find

DOCS = {"ВУ_СЕРИЯ", "ВУ_НОМЕР", "ПАСПОРТ_СЕРИЯ", "ПАСПОРТ_НОМЕР"}


def docs(text):
    return [(text[s.start:s.end], s.type) for s in RuleDetector().detect(text) if s.type in DOCS]


class DocumentSeriesTest(unittest.TestCase):
    def test_table_header(self):
        self.assertEqual(docs("| ФИО | Серия паспорта | Номер паспорта |\n|---|---|---|\n| Иванов И. И. | 4510 | 123456 |"),
                         [("4510", "ПАСПОРТ_СЕРИЯ"), ("123456", "ПАСПОРТ_НОМЕР")])
        self.assertEqual(docs("| Row | Position | Lic. ser. | Lic. no. |\n|---|---|---|---|\n| 1 | официант | 45 10 | 123456 |"),
                         [("45 10", "ВУ_СЕРИЯ"), ("123456", "ВУ_НОМЕР")])
        # Вид документа в соседней шапке: «№ ВУ» рядом с «Сер. ВУ».
        self.assertEqual(docs("Wallet | Сер. ВУ | № ВУ | Почт. инд.\nBlue | 45 10 | 123456 | 101000"),
                         [("45 10", "ВУ_СЕРИЯ"), ("123456", "ВУ_НОМЕР")])

    def test_row_caption(self):
        text = ("| Заявитель 1 | Серия паспорта | 4510 | Основной бланк |\n"
                "| Заявитель 1 | Номер паспорта | 123456 | Основной бланк |")
        self.assertEqual(docs(text), [("4510", "ПАСПОРТ_СЕРИЯ"), ("123456", "ПАСПОРТ_НОМЕР")])
        self.assertEqual(docs("| Серия паспорта | 45 10 | 4511 |\n| Номер паспорта | 123456 | 654321 |"),
                         [("45 10", "ПАСПОРТ_СЕРИЯ"), ("4511", "ПАСПОРТ_СЕРИЯ"),
                          ("123456", "ПАСПОРТ_НОМЕР"), ("654321", "ПАСПОРТ_НОМЕР")])

    def test_json_and_log_keys(self):
        text = '{\n  "driving_licence": {\n    "series": "45 10",\n    "number": "123456"\n  }\n}'
        self.assertEqual(docs(text), [("45 10", "ВУ_СЕРИЯ"), ("123456", "ВУ_НОМЕР")])
        text = '{"document_kind": "driving_permit",\n "permit_series": "45 10",\n "permit_number": "123456"}'
        self.assertEqual(docs(text), [("45 10", "ВУ_СЕРИЯ"), ("123456", "ВУ_НОМЕР")])
        text = "INFO term.doc check_dl_slot_1  sheet=РЛ-123/45  series=45 10  number=123456  validity=OK"
        self.assertEqual(docs(text), [("45 10", "ВУ_СЕРИЯ"), ("123456", "ВУ_НОМЕР")])
        self.assertEqual(docs("prev_dl_series: 45 10\nprev_dl_number: 123456"),
                         [("45 10", "ВУ_СЕРИЯ"), ("123456", "ВУ_НОМЕР")])

    def test_abbreviations(self):
        self.assertEqual(docs("- В/У сер. 1: 45 10   |   ВУ нмр. 1: 123456\n- DL s. 2: 45 11      |   DL n. 2: 654321"),
                         [("45 10", "ВУ_СЕРИЯ"), ("123456", "ВУ_НОМЕР"), ("45 11", "ВУ_СЕРИЯ"), ("654321", "ВУ_НОМЕР")])
        self.assertEqual(docs("Pasp. ser.: 45 10    Pasp. no.: 123456"),
                         [("45 10", "ПАСПОРТ_СЕРИЯ"), ("123456", "ПАСПОРТ_НОМЕР")])
        self.assertEqual(docs("- пасп. сер. 4510 | паспортн. ном. 123456\n- п. сер. 4511 | п. ном. 654321"),
                         [("4510", "ПАСПОРТ_СЕРИЯ"), ("123456", "ПАСПОРТ_НОМЕР"),
                          ("4511", "ПАСПОРТ_СЕРИЯ"), ("654321", "ПАСПОРТ_НОМЕР")])

    def test_licence_words(self):
        # «Удостоверение» без «личности» — это ВУ. Серию прежнее правило уже отдало
        # паспорту по голой «серии»; её новое правило не перетипизирует, номер добавляет.
        self.assertEqual(docs("актуальное удостоверение серии 45 10 и номер 123456, выданное"),
                         [("45 10", "ПАСПОРТ_СЕРИЯ"), ("123456", "ВУ_НОМЕР")])
        self.assertEqual(docs("Driving licence series 45 10, number 123456."),
                         [("45 10", "ВУ_СЕРИЯ"), ("123456", "ВУ_НОМЕР")])
        # Здесь прежние правила уже дают паспорт (голая «серия»): итог не меняется,
        # хотя само новое правило определяет ВУ.
        text = "документ на право управления транспортным средством: серия 45 10, номер 123456."
        self.assertEqual(docs(text), [("45 10", "ПАСПОРТ_СЕРИЯ"), ("123456", "ПАСПОРТ_НОМЕР")])
        self.assertEqual([k for _, _, k, _ in find(text)], ["ВУ_СЕРИЯ", "ВУ_НОМЕР"])
        self.assertEqual(docs("внести в графу «Серия ВУ» значение 45 10, в графу «Номер ВУ» — 123456."),
                         [("45 10", "ВУ_СЕРИЯ"), ("123456", "ВУ_НОМЕР")])

    def test_value_on_next_line(self):
        text = ("Серия удостоверения на право управления транспортным средством:\n45 10\n\n"
                "Номер удостоверения на право управления транспортным средством:\n123456")
        self.assertEqual(docs(text), [("45 10", "ВУ_СЕРИЯ"), ("123456", "ВУ_НОМЕР")])
        # Вид документа выше по тексту и у соседних подписей того же блока.
        text = ("Сведения из документа, удостоверяющего личность.\n"
                + "".join(f"Представитель {k} — серия документа:\n45{k}0\nПредставитель {k} — номер документа:\n12345{k}\n"
                          for k in range(1, 5)))
        self.assertEqual([t for _, t in docs(text)], ["ПАСПОРТ_СЕРИЯ", "ПАСПОРТ_НОМЕР"] * 4)

    def test_division_code_means_passport(self):
        self.assertEqual(docs("Удостоверение: сер. 4510 № 123456, код подр.: 770-001."),
                         [("4510", "ПАСПОРТ_СЕРИЯ"), ("123456", "ПАСПОРТ_НОМЕР")])

    def test_foreign_roles_are_skipped(self):
        for text in ("Номер обращения: 123456", "Паспорт выдан.\nНомер заказа: 123456",
                     "Регистрация | Номер обращения | 123456 | ok",
                     "Водительское удостоверение сдано.\nПриказ № 123456",
                     "В нижнем поле бланка напечатано «Серия 4510 № 123456».",
                     "2026-01-01 INFO order series=45 10 number=123456 ok",
                     "Паспорт проверен.\nНомер сертификата: 123456",
                     "карточка договора на право публикации. Реквизиты: серия 4510, номер 123456",
                     "Табельный номер 123456",
                     "Please upload a photo of your drivers license with your pin number 123456",
                     "The license plate is SO 4510", "under account number 123456 for the driver licence",
                     "без номера дома, а в паспорте — полный адрес 123456"):
            with self.subTest(text=text):
                self.assertEqual(find(text), [])

    def test_foreign_roles_in_detector(self):
        # Итоговый RuleDetector, а не только find(): прежние правила здесь тоже ничего не дают.
        for text in ("License plate number 123456", "Driver license account number 123456",
                     "Номер обращения: 123456", "Табельный номер 123456", "Work permit number 123456",
                     "Служебное удостоверение номер 123456", "ВУ серия 4510\nПолис\nНомер: 123456",
                     "DL number: 123456 78"):
            with self.subTest(text=text):
                self.assertEqual([t for t in docs(text) if t[0] != "4510"], [])

    def test_never_overrides_existing_findings(self):
        # Прежние находки не снимаются и не меняют тип, новое правило только добавляет.
        self.assertEqual(docs("ВУ серия 4510\nПаспорт\nСерия\n4522\nНомер\n123456"),
                         [("4510", "ВУ_СЕРИЯ"), ("4522", "ПАСПОРТ_СЕРИЯ"), ("123456", "ПАСПОРТ_НОМЕР")])
        self.assertEqual(docs("DL series 4510\nПаспорт\nНомер\n123456"),
                         [("4510", "ВУ_СЕРИЯ"), ("123456", "ПАСПОРТ_НОМЕР")])
        self.assertEqual(docs("В нижнем поле бланка напечатано «Серия 4510 № 123456»."),
                         [("4510", "ПАСПОРТ_СЕРИЯ"), ("123456", "ПАСПОРТ_НОМЕР")])  # как в базе
        self.assertEqual(find("В нижнем поле бланка напечатано «Серия 4510 № 123456»."), [])

    def test_document_change_breaks_inheritance(self):
        self.assertEqual(docs("Passport series 4522\nDriving licence\nSeries: 4510\nNumber: 123456"),
                         [("4522", "ПАСПОРТ_СЕРИЯ"), ("4510", "ВУ_СЕРИЯ"), ("123456", "ВУ_НОМЕР")])
        self.assertEqual(docs('{"passport":{"series":"4510"},\n"driving_licence":{\n"number":"123456"}}'),
                         [("4510", "ПАСПОРТ_СЕРИЯ"), ("123456", "ВУ_НОМЕР")])
        # Вид документа из строк выше — только однозначный.
        self.assertEqual(find("Паспорт и водительское удостоверение\nСерия: 4510\nНомер: 123456"), [])

    def test_explicit_licence_beats_division_code(self):
        for text in ("ВУ номер\n123456\nКод подразделения: 770-001",
                     "Driver license number\n123456\nDepartment code: 770-001",
                     "Номер ВУ:\n123456\nПодразделение: отдел продаж"):
            with self.subTest(text=text):
                self.assertEqual(docs(text)[0], ("123456", "ВУ_НОМЕР"))
                self.assertEqual({k for _, _, k, _ in find(text)}, {"ВУ_НОМЕР"})

    def test_header_document_left_of_column(self):
        self.assertEqual(docs("Серия ВУ | Номер | Серия паспорта | Номер\n4510 | 123456 | 4522 | 654321"),
                         [("4510", "ВУ_СЕРИЯ"), ("123456", "ВУ_НОМЕР"), ("4522", "ПАСПОРТ_СЕРИЯ"), ("654321", "ПАСПОРТ_НОМЕР")])

    def test_value_boundaries(self):
        self.assertEqual(docs("DL number:123456"), [("123456", "ВУ_НОМЕР")])
        self.assertEqual(docs("DL number:  123456"), [("123456", "ВУ_НОМЕР")])
        self.assertEqual(docs("DL series: 45\u00a010"), [("45\u00a010", "ВУ_СЕРИЯ")])

    def test_letter_series_belongs_to_vehicle_document(self):
        self.assertEqual(find("Оригинал паспорта лежит в сейфе. Серия и номер: 77 КА № 123456."), [])
        self.assertEqual(find("по документу 77-ВУ № 123456"), [])

    def test_sign_needs_document_word_in_caption(self):
        self.assertEqual(find("Паспорт при себе.\n№ 123456"), [])
        self.assertEqual(find("Сер. ВУ | № ВУ\n45 10 | 123456"),
                         [(15, 20, "ВУ_СЕРИЯ", True), (23, 29, "ВУ_НОМЕР", True)])

    def test_full_pair_stays_with_old_rule(self):
        # Пара в одном значении остаётся правилу полной подписи: новое правило её не дробит.
        self.assertEqual(find("Серия и номер паспорта: 4510 123456"), [])
        self.assertEqual(docs("Паспорт серия 4510 номер 123456"),
                         [("4510", "ПАСПОРТ_СЕРИЯ"), ("123456", "ПАСПОРТ_НОМЕР")])


    def test_page_form_candidates_are_protected(self):
        # Поле анкеты страница добавит позже; новое правило не занимает его место.
        text = PageText("DL series 4510\nНомер\n123456")
        a = text.index("123456")
        text.form_candidates = [Span(a, a + 6, "ПАСПОРТ_НОМЕР", 0.99, "label:form")]
        found = RuleDetector().detect(text)
        self.assertEqual([(text[s.start:s.end], s.type) for s in found], [("4510", "ВУ_СЕРИЯ")])
        final = pipeline._finalize(text, found)
        self.assertIn(("123456", "ПАСПОРТ_НОМЕР"), [(text[s.start:s.end], s.type) for s in final])
        # Разреженный заголовок «П А С П О Р Т» рядом с «ВУ» делает вид неоднозначным.
        self.assertEqual(find("ВУ: нет\nП А С П О Р Т\nСерия    12 34    Номер    567890"), [])

    def test_explicit_licence_is_inherited(self):
        for text in ("ВУ серия 4510\nНомер: 123456\nКод подразделения: 770-001",
                     "DL\nNumber:\n123456\nDepartment code: 770-001"):
            with self.subTest(text=text):
                self.assertEqual([k for _, _, k, _ in find(text)][-1], "ВУ_НОМЕР")
                self.assertIn(("123456", "ВУ_НОМЕР"), docs(text))

    def test_foreign_heading_stops_inheritance(self):
        for text in ("Паспорт\nДоговор\nНомер: 123456", "Driver license\nСчёт\nНомер: 123456",
                     "Паспорт\nЗаявление\nНомер: 123456",
                     '{"passport":{"series":"4510"},\n"account":{\n"number":"123456"}}'):
            with self.subTest(text=text):
                self.assertNotIn("123456", [v for v, _ in docs(text)])
        # Полис в шапке левее столбца запрещает классификацию по строке данных.
        self.assertEqual(docs("Серия ВУ | Номер | Полис | Номер\n4510 | 123456 | авто | 654321"),
                         [("4510", "ВУ_СЕРИЯ"), ("123456", "ВУ_НОМЕР")])

    def test_narrow_document_words(self):
        for text in ("Hard drive number 123456", "Passphrase number: 123456", "Паспорт изделия: номер 123456",
                     "Fishing permit number 123456", "DL number: 123456  78"):
            with self.subTest(text=text):
                self.assertEqual(docs(text), [])
        # «Технический паспорт: номер …» прежние правила уже отдают паспорту; новое правило его не берёт.
        self.assertEqual(find("Технический паспорт: номер 123456"), [])


if __name__ == "__main__":
    unittest.main()

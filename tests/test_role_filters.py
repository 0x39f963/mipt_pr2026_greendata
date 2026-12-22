"""Синтетические примеры без весов и входных данных."""
import re
import unittest
from unittest.mock import Mock, patch

from experiments.upgrade import Upgraded
from pii.contracts import Span
from pii.pipeline import resolve
from pii.role_filters import filter_expiry, filter_roles
from pii.rules import RuleDetector
from pii.text_pipeline import TextPipeline


def field(text, value, kind, source="context"):
    a = text.index(value)
    return Span(a, a + len(value), kind, .95, source)


class RoleTest(unittest.TestCase):
    def check(self, kind, text, value, keep, source="context"):
        span = field(text, value, kind, source)
        self.assertEqual(filter_roles(text, [span]), [span] if keep else [])

    def expiry(self, text, value, keep, pan=None):
        spans = [field(text, pan, "КАРТА_PAN", "check")] if pan else []
        span = field(text, value, "КАРТА_СРОК")
        self.assertEqual(span in filter_expiry(text, spans + [span]), keep, text)

    def test_expiry_partial_dates(self):
        for text, value in [
            ("Срок 14/05/2029", "05/2029"), ("Срок 05/09/29", "05/09"), ("Срок 05.09.29", "05.09"),
            ("Срок 05 / 09 / 29", "05 / 09"), ("Срок 14 / 05/2029", "05/2029"),
            ("Карта, 05 мая", "05 мая"), ("Карта, 14 дек.", "14 дек."), ("Карта 05", "05"),
        ]:
            self.expiry(text, value, False)

    def test_expiry_captions(self):
        for text, value in [
            ("exp_date=05-29", "05-29"), ("card_expiry: 05-29", "05-29"), ("valid_thru=05/29", "05/29"),
            ("Срок действия | 05.29", "05.29"), ("Срок действия\n05.29", "05.29"), ("Карта 05.29", "05.29"),
            ("Срок действия карты: 05/29\nДата операции: 21.12.2026", "05/29"),
            ("Срок карты 05/29, дата операции 21.12.2026", "05/29"),
            ("Срок действия карты 05/29. 2 карты", "05/29"), ("VALID THRU 03/21 - 03/26", "03/21"),
            ("Договор на карту, срок действия карты 05/29", "05/29"),
        ]:
            self.expiry(text, value, True)

    def test_expiry_next_to_card_number(self):
        pan = "4000001234567899"
        for text in (f"{pan} / 05/29 / 123", f"{pan}/05/29/123", f"{pan} - 05/29", f"{pan}|05/29|123",
                     f"Оплата, transaction card {pan} 05/29"):
            self.expiry(text, "05/29", True, pan)
        text = f"{pan} 05/29 списание 06/26"
        self.expiry(text, "05/29", True, pan)
        first, second = field(text, "05/29", "КАРТА_СРОК"), field(text, "06/26", "КАРТА_СРОК")
        card = field(text, pan, "КАРТА_PAN")
        for order in ([card, first, second], [second, first, card]):
            self.assertNotIn(second, filter_expiry(text, order))
            self.assertIn(first, filter_expiry(text, order))
        self.assertEqual(filter_expiry(text, filter_expiry(text, [card, first, second])), [card, first])

    def test_expiry_other_roles(self):
        for text, value in [
            ("Гарантия до 05/29", "05/29"), ("Расчётный период 05/29", "05/29"), ("Сертификат: 05.2029", "05.2029"),
            ("Card purchase · **** 1234 05-23", "05-23"), ("Списание, card 05/29", "05/29"),
        ]:
            self.expiry(text, value, False)
        for text in ("Включительно 05/29", "Процент 05/29"):
            self.expiry(text, "05/29", True)

    def test_expiry_year_without_caption(self):
        pan = "4000001234567899"
        # «ММ-ДД» в строке операции без подписи срока и без CVV: год меньше 20 — месяц и день операции.
        for text, value in [
            ("Покупка 12-05 Market", "12-05"), ("Операция 03-14 Market", "03-14"), ("Card purchase 11-02 Shop", "11-02"),
        ]:
            self.expiry(text, value, False)
        # Остальные формы по одному году не снимаются: архивные «ММ/ГГ», «ММ.ГГ», год из четырёх цифр,
        # дата без слова операции, дата рядом с CVV, подпись срока, первая дата после номера.
        for text, value in [
            ("card ****1234 03-14", "03-14"), ("Карта 05.19", "05.19"), ("Продлено 02/2041", "02/2041"),
            ("Остаток на 05.2019", "05.2019"), ("**** 1234 12-15 Market", "12-15"), ("Карта ****1234 05-19 CVV 123", "05-19"),
            ("Покупка, срок действия: 05-19", "05-19"), ("Срок действия: 12/19", "12/19"), ("exp 05-29", "05-29"),
            ("Карта до 05.29", "05.29"), ("Срок действия карты: 05/2018", "05/2018"), ("Карта действовала до 11.18", "11.18"),
            ("card ****1234 03-27", "03-27"), ("Карта 05 2031", "05 2031"), ("Карта ****3333 11/19 (закрыта)", "11/19"),
        ]:
            self.expiry(text, value, True)
        for text, value in [(f"{pan} 05/19 123", "05/19"), (f"{pan} 05/29 CVV 123", "05/29"),
                            (f"Архив: {pan} | 11/17 | закрыта", "11/17"), (f"{pan} 08-14", "08-14"),
                            (f"Покупка {pan} 08-14", "08-14")]:
            self.expiry(text, value, True, pan)

    def series(self, text, values, keep, pans=(), series=True):
        spans = [field(text, pan, "КАРТА_PAN", "check") for pan in pans]
        dates, start = [], 0
        for value in values:
            a = text.index(value, start)
            dates.append(Span(a, a + len(value), "КАРТА_СРОК", .95, "context"))
            start = a + len(value)
        kept = filter_expiry(text, spans + dates, series=series)
        want = keep if isinstance(keep, list) else [keep] * len(dates)
        self.assertEqual([d in kept for d in dates], want, text)

    def test_expiry_operation_series(self):
        rows = ("Debit card ****1234 03-24 Market 1 200,00", "Debit card ****1234 04-25 Cafe 300,00",
                "Debit card ****1234 05-26 Fuel 2 000,00")
        self.series("\n".join(rows), ["03-24", "04-25", "05-26"], False)
        # Отключённый счётчик, две даты, разные формы: срок остаётся.
        self.series("\n".join(rows), ["03-24", "04-25", "05-26"], True, series=False)
        self.series("\n".join(rows[:2]), ["03-24", "04-25"], True)
        mixed = "card ****1234 03/24\ncard ****1234 04-25\ncard ****1234 05.26"
        self.series(mixed, ["03/24", "04-25", "05.26"], True)
        # Карта строкой выше и даты в одном столбце без карты.
        above = "\n".join(f"Debit card ****1234\n{d} POS purchase 100,00" for d in ("12-21", "12-22", "12-23"))
        self.series(above, ["12-21", "12-22", "12-23"], False)
        column = "\n".join(f" {d} Market Almaty   100,00   9 000,00" for d in ("02-23", "02-24", "02-26"))
        self.series(column, ["02-23", "02-24", "02-26"], False)

    def test_expiry_series_keeps_real_terms(self):
        # Подпись срока у одной из дат: серия не снимается.
        signed = "card ****1234 exp 03/27\ncard ****1234 04/28\ncard ****1234 05/29"
        self.series(signed, ["03/27", "04/28", "05/29"], True)
        # Несколько карт со своими сроками, в том числе архивная.
        cards = "Карта ****1111 05/27\nКарта ****2222 08/28\nКарта ****3333 11/19 (закрыта)"
        self.series(cards, ["05/27", "08/28", "11/19"], True)
        reissued = "**** 1111  10-25\n**** 2222  12-28\n**** 1111  06-32"
        self.series(reissued, ["10-25", "12-28", "06-32"], True)
        pans = ("4000001234567899", "5500005555555559", "4111111111111111")
        table = "\n".join(f"{p} | {d} | Иванов" for p, d in zip(pans, ("05/27", "08/28", "01/30")))
        self.series(table, ["05/27", "08/28", "01/30"], True, pans)
        # Шапка столбца срока над таблицей без номеров карт.
        header = "Держатель | Срок действия\nИванов | 05/27\nПетров | 08/28\nСидоров | 01/30"
        self.series(header, ["05/27", "08/28", "01/30"], True)

    def test_expiry_year_caption_layouts(self):
        # Подпись срока через «|», табуляцию, перенос строки с отступом, по-английски, с форматом.
        for text, value in [
            ("Срок действия | 05/19", "05/19"), ("Срок действия\t05/19", "05/19"), ("Срок действия\n  05/19", "05/19"),
            ("VALID THROUGH: 05/19", "05/19"), ("Карта\nGOOD THRU: 11/18", "11/18"), ("Expiry date - 03/17", "03/17"),
            ("Срок действия (ММ/ГГ): 11/19", "11/19"), ("Действует до 08.18", "08.18"),
            ("Карта ****\u00a01234 11/19", "11/19"), ("Карта ****  1234 11/19", "11/19"),
        ]:
            self.expiry(text, value, True)
        # Шапка столбца срока, в том числе с номером в шапке.
        self.series("Держатель | Срок действия\nА | 05/17\nБ | 08/18\nВ | 01/19", ["05/17", "08/18", "01/19"], True)
        self.series("Карта №1 | Срок действия\nА | 05-27\nБ | 08-28\nВ | 01-30", ["05-27", "08-28", "01-30"], True)
        # Компоненты из разных строк OCR не считаются формой «ММ/ГГ», год не проверяется.
        self.expiry("Карта 05\n/19", "05\n/19", True)

    def test_expiry_series_needs_operation(self):
        pan = "4111111111111111"
        text = "\n".join(f"{pan} 05/27 123" for _ in range(3))
        cards = [Span(m, m + 16, "КАРТА_PAN", .95, "check") for m in (0, 27, 54)]
        dates = [Span(m + 17, m + 22, "КАРТА_СРОК", .95, "context") for m in (0, 27, 54)]
        kept = filter_expiry(text, cards + dates)
        self.assertEqual([d in kept for d in dates], [True] * 3)
        self.series("Card list\nA | 05/2027\nB | 08/2028\nC | 01/2029", ["05/2027", "08/2028", "01/2029"], True)
        # Две операции и настоящий срок рядом с CVV в другом разделе.
        text = ("card ****1234 03-24 Market 30,00\ncard ****1234 04-25 Cafe 90,00\n\n"
                "Архив карт\ncard ****1234 05-26 CVV 123")
        dates = [field(text, v, "КАРТА_СРОК") for v in ("03-24", "04-25", "05-26")]
        self.assertIn(dates[2], filter_expiry(text, dates))
        # Даты одной формы без суммы, операции и слова «выписка» не снимаются.
        self.series("card ****1234 03-24\ncard ****1234 04-25\ncard ****1234 05-26", ["03-24", "04-25", "05-26"], True)
        # Выписка по двум картам вперемешку снимается: в каждой строке сумма.
        rows = [f"card ****{c} {d} Shop 10,00" for c, d in zip(("1111", "2222", "1111", "2222"), ("03-21", "03-22", "03-23", "03-24"))]
        self.series("\n".join(rows), ["03-21", "03-22", "03-23", "03-24"], False)

    def test_expiry_at_line_start(self):
        # Предыдущая строка кончается цифрой: срок в начале следующей строки не кусок даты.
        for text, value in [("Номер карты: 4000001234567899\n05/29", "05/29"), ("Клиент 12\n05/29", "05/29"),
                            ("Карта ****1234\n  08/27", "08/27")]:
            self.expiry(text, value, True)
        for text, value in [("Дата 14\n05/2029", "05/2029"), ("Срок 14/05/2029", "05/2029")]:
            self.expiry(text, value, text.startswith("Дата"))

    def test_expiry_signed_terms_round2(self):
        # Подписи из финансовых правил: обязательное поле, «истекает», неразрывные пробелы, OCR-отступ.
        for text, value in [
            ("Реквизиты карты\nСрок действия*: 05/19", "05/19"), ("Карта\nСрок действия истекает: 05/19", "05/19"),
            ("Карта\nДействует до\n\u00a005/19", "05/19"), ("VALID THROUGH:\u202f05/19", "05/19"),
            ("Карта\nGOOD\u00a0THRU: 11/18", "11/18"), ("Покупка\nСрок действия*: 05-19", "05-19"),
        ]:
            self.expiry(text, value, True)
        self.series("Держатель | Действует до\nА | 05/17\nБ | 08/18\nВ | 01/19", ["05/17", "08/18", "01/19"], True)
        # Подписанный столбец сроков с суммами и словом «Выписка» в документе.
        self.series("Выписка\nCard number | Good through\nА | 05-27\nБ | 06-28\nВ | 07-29", ["05-27", "06-28", "07-29"], True)
        self.series("Держатель | Действует до | Остаток\nА | 05-27 | 10,00\nБ | 06-28 | 20,00\nВ | 07-29 | 30,00",
                    ["05-27", "06-28", "07-29"], True)
        # Смешанная группа: две операции снимаются, срок в реквизитах с CVV на следующей строке остаётся.
        mixed = ("Выписка\ncard ****1234 03-24 Market 30,00\ncard ****1234 04-25 Cafe 90,00\n\n"
                 "Реквизиты карты\ncard ****1234 05-26\nCVV 123")
        self.series(mixed, ["03-24", "04-25", "05-26"], [False, False, True])
        # Часть даты с разделителем на прошлой строке по-прежнему снимает находку.
        self.expiry("Дата операции: 12.\n05.2026", "05.2026", False)

    def test_expiry_rule_candidates_survive(self):
        # Кандидаты правил под подписью или шапкой проходят всю цепочку фильтров.
        from pii.role_filters import filter_access
        detector = RuleDetector()
        for text in ("Реквизиты карты\nСрок действия*: 05/19", "Карта\nСрок действия истекает: 05/19",
                     "Карта\nДействует до\n\u00a005/19", "VALID THROUGH:\u202f05/19", "Карта\nGOOD\u00a0THRU: 11/18",
                     "Держатель | Действует до\nА | 05/17\nБ | 08/18\nВ | 01/19",
                     "Выписка\nCard number | Good through\nА | 05-27\nБ | 06-28\nВ | 07-29",
                     "Держатель | Действует до | Остаток\nА | 05-27 | 10,00\nБ | 06-28 | 20,00\nВ | 07-29 | 30,00",
                     "Срок действия | 05/19", "Срок действия\n  05/19", "VALID THROUGH: 05/19", "Карта\nGOOD THRU: 11/18",
                     "Карта\nПокупка | Срок действия: «05-19»", "Покупка | Срок действия\u2011 05-19",
                     "Покупка | Действует до\u2212 05-19", 'Purchase | VALID THROUGH: "05-19"',
                     'Покупка | GOOD\u00a0THRU:\u202f"05-19"', "Оплата отклонена. Срок у неё 05-19, покупка отменена.",
                     'GOOD THRU: "05-27" | 100,00\nGOOD THRU: "06-28" | 100,00\nGOOD THRU: "07-29" | 100,00',
                     "Держатель | Срок действия | Остаток на 01.12.2026\nА | 05-27 | 10,00\nБ | 06-28 | 20,00\nВ | 07-29 | 30,00",
                     "Держатель | Good through | Остаток на 01.12.2026\nА | 05-27 | 10,00\nБ | 06-28 | 20,00\nВ | 07-29 | 30,00",
                     "Держатель\tСрок действия\tОстаток на 01.12.2026\nА\t05-27\t10,00\nБ\t06-28\t20,00\nВ\t07-29\t30,00"):
            found = detector.detect(text)
            terms = [s for s in found if s.type == "КАРТА_СРОК"]
            # Таблицы и серии — три кандидата, остальные — один.
            self.assertEqual(len(terms), 3 if len(re.findall(r"\d\d[-/]\d\d(?![\d.])", text)) == 3 else 1, text)
            kept = filter_access(text, filter_expiry(text, filter_roles(text, found)))
            self.assertEqual([s in kept for s in terms], [True] * len(terms), text)

    def test_expiry_term_caption_is_fast(self):
        import time
        text = "Покупка Срок" + "\t" * 40 + "X 05-19"
        a = time.perf_counter()
        self.expiry(text, "05-19", False)
        self.assertLess(time.perf_counter() - a, 0.05)

    def test_expiry_after_merge(self):
        text = "Срок карты 02.29. Card purchase **** 1234 04/29"
        kind = "КАРТА_СРОК"
        base = Mock()
        base.detect_many.return_value = [[field(text, "02.29", kind, "format")]]
        fast = field(text, "04/29", kind, "fastino")
        engine = Upgraded(base, ("fastino",), fastino=(Mock(), lambda *_: True))
        with patch("experiments.foreign_pass.detect", return_value=([[fast]], 1)):
            self.assertEqual(engine.detect_many([text]), [base.detect_many.return_value[0]])

    def test_registration_is_not_vehicle_passport(self):
        value = "77 УН 123456"
        for caption in ("СТС ", "Свидетельство о регистрации: ", "sts_number="):
            for source in ("context", "check"):
                self.check("ПТС", caption + value, value, False, source)
        for caption in ("ПТС ", "СТС и ПТС: ", "СТС получено, паспорт ТС "):
            self.check("ПТС", caption + value, value, True, "check")

    def test_vin_hex(self):
        for value in ("0xABCDEF123456789", "0XABG123456789012", "A1B2C3DEF12345678"):
            text = "VIN: " + value
            self.assertNotIn("VIN", [s.type for s in RuleDetector().detect(text)])
            self.check("VIN", text, value, False, "model")
        text = "VIN: XTA 123456 12345678"
        self.assertIn("VIN", [s.type for s in RuleDetector().detect(text)])
        self.check("VIN", text, text[5:], True, "check")

    def test_context_vin_whole(self):
        vin = "XTA12345678901234"
        for value, text, keep in [
            (vin, "VIN: " + vin, True), (vin, vin + "5", False),
            (vin, "0x" + vin, False), (vin[:8], vin, False),
            ("XTI" + vin[3:], "XTI" + vin[3:], False),
        ]:
            span = field(text, value, "VIN")
            scored = [(span.start, span.end, span.type, span.confidence)]
            with patch("experiments.r18_context.scored", return_value=scored):
                self.assertEqual(TextPipeline._context(Mock(), text, []), [span] if keep else [])

    def test_context_documents(self):
        for kind, value, keep in [
            ("ОСАГО", "АБВ № 321-456-7890", True), ("ОСАГО", "XYZ1234567890", True),
            ("ОСАГО", "АБВ 123456789", False), ("ОСАГО", "1234567890", False),
            ("ПТС", "21 МК № 345678", True), ("ПТС", "164301234567890", True),
            ("ПТС", "2112345678", False), ("ПТС", "345678", False),
        ]:
            self.check(kind, kind + ": " + value, value, keep)
        self.check("ПТС", "ВУ: 21 МК 345678", "21 МК 345678", False, "check")

    def test_licence_wins_overlap(self):
        text = "21 МК 345678 22 МК 123456"
        first = field(text, "21 МК 345678", "ПТС")
        second = field(text, "22 МК 123456", "ПТС")
        for part in [field(text, "21 МК", "ВУ_СЕРИЯ"), field(text, "345678", "ВУ_НОМЕР")]:
            spans = [first, part, second]
            self.assertEqual(resolve(spans), [part, second])
            self.assertEqual(filter_roles(text, spans), [part, second])
            scored = [(part.start, part.end, part.type, part.confidence)]
            with patch("experiments.r18_context.scored", return_value=scored):
                self.assertEqual(TextPipeline._context(Mock(), text, [first, second]), [part, second])

    def test_labelled_pts_keeps_over_weak_licence(self):
        text = "ПТС: 21 МК 345678"
        for source in ("label", "check"):
            pts = field(text, "21 МК 345678", "ПТС", source)
            for value, kind in (("21 МК", "ВУ_СЕРИЯ"), ("345678", "ВУ_НОМЕР")):
                for weak in ("context", "model"):
                    part = field(text, value, kind, weak)
                    self.assertEqual(resolve([pts, part]), [pts])
                    scored = [(part.start, part.end, part.type, part.confidence)]
                    with patch("experiments.r18_context.scored", return_value=scored):
                        self.assertEqual(TextPipeline._context(Mock(), text, [pts]), [pts])
                strong = field(text, value, kind, "check")
                self.assertEqual(resolve([pts, strong]), [strong])

    def test_permissions(self):
        for caption, value in [("chmod", "755"), ("права:", "0755"), ("permissions=", "0644")]:
            text = caption + " " + value
            self.check("ВУ_СЕРИЯ", text, value, False)
            self.assertNotIn("ВУ_СЕРИЯ", [s.type for s in RuleDetector().detect(text)])
        for text in ("Водительские права 0755", "Права 0755 678901", "Серия ВУ 0755"):
            self.check("ВУ_СЕРИЯ", text, "0755", True)
        self.check("ВУ_СЕРИЯ", "Права 0987", "0987", True)

    def test_parcel_pin(self):
        for text in ("Код получения: 2754", "Посылка, PIN 2754", "Пин 2754 для постамата"):
            self.check("КАРТА_PIN", text, "2754", False)
        for text in ("Посылка, PIN карты 2754", "Постамат. PIN 2754", "ПИН-код 2754"):
            self.check("КАРТА_PIN", text, "2754", True)

    def test_request_number(self):
        for label in ("Номер обращения", "Заявка №", "Тикет #", "ticket_id="):
            self.check("ПАСПОРТ_НОМЕР", label + " 345678", "345678", False)
        self.check("ПАСПОРТ_НОМЕР", "В заявке номер паспорта 345678", "345678", True)

    def test_industry_is_organisation_sphere(self):
        for text, value in [
            ("Сотрудник отдела информационных технологий", "информационных технологий"),
            ("Служба логистики ответит завтра", "логистики"),
            ("Департамент «Розничная торговля» переехал", "Розничная торговля"),
            ("Вакансия: строительство дорог", "строительство дорог"),
            ("Наименование товара: медицинское оборудование", "медицинское оборудование"),
            ("Тариф для сегмента AB-12", "AB-12"),
        ]:
            self.check("ОТРАСЛЬ", text, value, False)
        for text, value in [
            ("Отрасль: информационные технологии", "информационные технологии"),
            ("Компания работает в сфере строительства", "строительства"),
            ("Направление деятельности: логистика", "логистика"),
        ]:
            self.check("ОТРАСЛЬ", text, value, True)

    def test_salary_is_pay_for_work(self):
        for text, value in [
            ("Компенсация проезда 3 500 руб. в месяц", "3 500 руб. в месяц"),
            ("Оплата парковки: 12 000 руб.", "12 000 руб."),
            ("Штраф за опоздание 5 000 руб.", "5 000 руб."),
            ("Обучение сотрудника стоило 40 000 руб.", "40 000 руб."),
            ("Сумма к оплате 7 800 руб.", "7 800 руб."),
            ("Код 123456", "123456"),
        ]:
            self.check("ЗАРПЛАТА", text, value, False)
        for text, value in [
            ("Оклад 85 000 руб. и компенсация питания", "85 000 руб."),
            ("Компенсация проезда отдельно, оклад 90 000 руб.", "90 000 руб."),
            ("Сумма 120 000 руб. в месяц", "120 000 руб. в месяц"),
            ("Иванов получает на руки 95 000 каждый месяц", "95 000"),
            ("Штраф прошлой строкой\nПетров 70 000", "70 000"),
        ]:
            self.check("ЗАРПЛАТА", text, value, True)

    def test_industry_review_cases(self):
        for text, value in [
            ("Отрасль | Отдел\nЛогистика | Сбыт", "Логистика"),
            ("Отдельно логистика указана как отрасль", "логистика"),
            ("Отрасль. Наименование: Связь", "Связь"),
            ("Industry: Web-3", "Web-3"),
            ("Отрасль: AB-12", "AB-12"),
        ]:
            self.check("ОТРАСЛЬ", text, value, True)
            self.check("ОТРАСЛЬ", text, value, True, source="label")
        for text, value in [("Отдел: логистики", "логистики"), ("Отдeл продаж", "продаж"), ("Sector: AB-12", "AB-12")]:
            self.check("ОТРАСЛЬ", text, value, False)

    def test_salary_review_cases(self):
        for text, value in [
            ("На этой работе получаю на руки 150000 каждый месяц", "150000"),
            ("Зарплата, руб.\n150000", "150000"),
            ("Оклaд 150000", "150000"),
            ("Annual pay: 120000 USD", "120000 USD"),
            ("Обучение завершено. Теперь получаю 95 000 руб. в месяц", "95 000 руб. в месяц"),
            ("Компенсация проезда | Wages: $4500/month", "$4500/month"),
            ("Сумма 95 000 руб. — оклад", "95 000 руб."),
            ("Штраф отменили; на руки 70 000 руб.", "70 000 руб."),
            ("Зарплата на время обучения 50 000 руб. в мес.", "50 000 руб. в мес."),
            ("Петров 150000", "150000"),
        ]:
            for source in ("context", "label", "check:salary-k"):
                self.check("ЗАРПЛАТА", text, value, True, source=source)
        for text, value in [
            ("Оплата доставки 500 руб.", "500 руб."),
            ("Оклад 80 000, компенсация проезда 3000 руб.", "3000 руб."),
            ("Получаю компенсацию парковки 2 000 руб.", "2 000 руб."),
            ("Компенсaция проезда 3 500 руб.", "3 500 руб."),
        ]:
            self.check("ЗАРПЛАТА", text, value, False)

    def test_salary_real_sources_kept(self):
        from experiments import salary_rule_k
        text = "Компенсация проезда | Wages: $4500/month"
        found = [s for s in RuleDetector().detect(text) if s.type == "ЗАРПЛАТА"]
        self.assertTrue(found)
        self.assertEqual(filter_roles(text, found), found)
        text = "Обучение завершено. Теперь получаю 95 000 руб. в месяц"
        found = salary_rule_k.propose(text)
        self.assertTrue(found)
        self.assertEqual(filter_roles(text, found), found)

    def test_second_review_cases(self):
        industry = [
            ("Должность\tОтрасль\nНачальник отдела\tЛогистика", "Логистика"),
            ("Должность  Отрасль\nНачальник отдела  Логистика", "Логистика"),
            ("Industry:\nWeb-3", "Web-3"),
            ("Отрасль компании: Web-3", "Web-3"),
            ("Индустрия: Web-3", "Web-3"),
            ("Сфера деятельности: Web-3", "Web-3"),
            ('{"industry": "Web-3"}', "Web-3"),
            ("Sector: Web-3", "Web-3"),
        ]
        salary = [
            ("Должность\tОклад\nКурьер доставки\t90 000 руб. в месяц", "90 000 руб. в месяц"),
            ("Должность  Оклад\nКурьер доставки  90 000 руб. в месяц", "90 000 руб. в месяц"),
            ("Зарабатываю в службе доставки 95 000 руб. в месяц", "95 000 руб. в месяц"),
            ("Ставка на время обучения 50 000 руб. в месяц", "50 000 руб. в месяц"),
            ("Зарплата за 2 недели обучения 55 000 руб.", "55 000 руб."),
            ("После обучения Sаlary: 95 000 руб. в месяц", "95 000 руб. в месяц"),
            ("Сумма к оплате уже внесена, мне платят 95 000 руб. в месяц", "95 000 руб. в месяц"),
            ("Штраф отменён, мне платят 95 000 руб. в месяц", "95 000 руб. в месяц"),
            ("Работаю после обучения, получаю 60 000 руб.", "60 000 руб."),
            ("Курьер службы доставки, на\u00a0руки 70 000 руб.", "70 000 руб."),
        ]
        # Сохраняет сама проверка формы, без поблажки источнику с подписью.
        for kind, cases in (("ОТРАСЛЬ", industry), ("ЗАРПЛАТА", salary)):
            for text, value in cases:
                for source in ("context", "label", "check:salary-k"):
                    self.check(kind, text, value, True, source=source)
        for text, value in [
            ("Оплата обучения 40 000 руб.", "40 000 руб."),
            ("Компенсация проезда 3 500 руб. в месяц", "3 500 руб. в месяц"),
            ("Стоимость доставки 500 руб.", "500 руб."),
            ("Прокат авто обошёлся в 9 000 руб.", "9 000 руб."),
            ("Сумма к оплате: 7 800 руб.", "7 800 руб."),
            ("Штраф 5 000 руб.", "5 000 руб."),
        ]:
            self.check("ЗАРПЛАТА", text, value, False)
            self.check("ЗАРПЛАТА", text, value, False, source="check:salary-k")
        self.check("ОТРАСЛЬ", "Sector: AB-12", "AB-12", False, source="label")
        self.check("ОТРАСЛЬ", "Начальник отдела Логистика", "Логистика", False)

    def test_labelled_findings_kept(self):
        """Штатные детекторы с подписью поля: находка есть до фильтра и остаётся после."""
        from experiments import salary_rule_k
        for text, kind in [
            ("Должность\tОклад\nКурьер доставки\t90 000 руб. в месяц", "ЗАРПЛАТА"),
            ("Должность  Оклад\nКурьер доставки  90 000 руб. в месяц", "ЗАРПЛАТА"),
            ("Должность\tОтрасль\nНачальник отдела\tЛогистика", "ОТРАСЛЬ"),
            ("Industry:\nWeb-3", "ОТРАСЛЬ"),
            ("Отрасль компании: Web-3", "ОТРАСЛЬ"),
            ("Индустрия: Web-3", "ОТРАСЛЬ"),
            ("Сфера деятельности: Web-3", "ОТРАСЛЬ"),
            ('{"industry": "Web-3"}', "ОТРАСЛЬ"),
        ]:
            found = [s for s in RuleDetector().detect(text) if s.type == kind]
            self.assertTrue(found, text)
            self.assertEqual(filter_roles(text, found), found, text)
        for text in [
            "Должность\tОклад\nКурьер доставки\t90 000 руб. в месяц",
            "Зарабатываю в службе доставки 95 000 руб. в месяц",
            "Ставка на время обучения 50 000 руб. в месяц",
            "Зарплата за 2 недели обучения 55 000 руб.",
            "После обучения Sаlary: 95 000 руб. в месяц",
            "Сумма к оплате уже внесена, мне платят 95 000 руб. в месяц",
            "Штраф отменён, мне платят 95 000 руб. в месяц",
        ]:
            found = salary_rule_k.propose(text)
            self.assertTrue(found, text)
            self.assertEqual(filter_roles(text, found), found, text)
        text = "Sector: AB-12"
        found = [s for s in RuleDetector().detect(text) if s.type == "ОТРАСЛЬ"]
        self.assertTrue(found)
        self.assertEqual(filter_roles(text, found), [])

    def test_third_review_cases(self):
        """Вычет или исключение чужой выплаты из суммы оставляет зарплату; WEB-3 — не код сектора."""
        from experiments import salary_rule_k
        value = "95 000 руб. в месяц"
        for text in [
            "Получаю за вычетом штрафа 95 000 руб. в месяц",
            "Заработок без компенсации проезда 95 000 руб. в месяц",
            "Расчётный лист\nПосле вычета штрафов мой заработок — 95 000 руб. в месяц",
            "Получаю после вычета штрaфа 95 000 руб. в месяц",
            "Получаю после штрафа 95 000 руб. в месяц (net)",
        ]:
            found = salary_rule_k.propose(text)
            self.assertEqual([text[s.start:s.end] for s in found], [value], text)
            self.assertEqual(filter_roles(text, found), found, text)
            self.check("ЗАРПЛАТА", text, value, True)
        self.check("ЗАРПЛАТА", "Получаю компенсацию проезда 3 500 руб. в месяц", "3 500 руб. в месяц", False)
        text = "Company profile\nSector: WEB-3"
        found = [s for s in RuleDetector().detect(text) if s.type == "ОТРАСЛЬ"]
        self.assertEqual([text[s.start:s.end] for s in found], ["WEB-3"])
        self.assertEqual(filter_roles(text, found), found)
        self.check("ОТРАСЛЬ", text, "WEB-3", True)
        self.check("ОТРАСЛЬ", "Sector: AB-12", "AB-12", False, source="label")

    def test_operation_reference(self):
        value = "ХХХ1234567890"
        for label in ("Референс", "Операция", "Код операции"):
            text = label + ": " + value
            self.check("ОСАГО", text, value, False, "format")
            self.assertNotIn("ОСАГО", [s.type for s in RuleDetector().detect(text)])
        self.check("ОСАГО", "Операция по полису ОСАГО " + value, value, True)

    def test_env_assignments(self):
        text = 'export TEST_DB_PASSWORD="sample word"\nDSN_TEST_USER=demo_9;APP_PASS=Test_57;APP_LOGIN = local.dev'
        expected = [("ПАРОЛЬ", "sample word"), ("ЛОГИН", "demo_9"),
                    ("ПАРОЛЬ", "Test_57"), ("ЛОГИН", "local.dev")]
        self.assertEqual([(s.type, s.start, s.end) for s in RuleDetector().detect(text)],
                         [(k, text.index(v), text.index(v) + len(v)) for k, v in expected])

    def test_env_missing_value_or_assignment(self):
        text = "APP_PASS=\nFOO=other\nAPP_USER user_7\nAPP_LOGIN_ENABLED=true\nAPP_PASSWORD=${SECRET}\nAPP_USER=null"
        self.assertFalse({"ЛОГИН", "ПАРОЛЬ"} & {s.type for s in RuleDetector().detect(text)})

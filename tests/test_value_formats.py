"""Только синтетика: новые записи значений и роль рядом со значением."""

import unittest

from pii.contracts import Span
from pii.rules import RuleDetector
from pii.rules.finance import snils
from pii.rules.formats import table_header


def found(text, kind):
    return [text[s.start:s.end] for s in RuleDetector().detect(text) if s.type == kind]


# Номера с верной контрольной суммой, придуманы для тестов.
SNILS = "11223344595"
INN10 = "7707083893"
INN12 = "500100732259"


class CoordinateTests(unittest.TestCase):
    def test_degrees_with_russian_hemispheres(self):
        value = "55°45′20″ с. ш. 37°37′06″ в. д."
        for text in (f'точка = "{value}"', f"Координаты:\n{value}\n", f"location: {value}"):
            with self.subTest(text=text):
                self.assertEqual(found(text, "ГЕОЛОКАЦИЯ"), [value])
        self.assertEqual(found("55,7558° с. ш., 37,6173° в. д.", "ГЕОЛОКАЦИЯ"), ["55,7558° с. ш., 37,6173° в. д."])
        self.assertEqual(found("at 55.7558° N, 37.6173° E", "ГЕОЛОКАЦИЯ"), ["55.7558° N, 37.6173° E"])

    def test_degrees_out_of_range(self):
        self.assertEqual(found("95°45′20″ с. ш. 37°37′06″ в. д.", "ГЕОЛОКАЦИЯ"), [])
        self.assertEqual(found("55°75′20″ с. ш. 37°37′06″ в. д.", "ГЕОЛОКАЦИЯ"), [])

    def test_lat_lon_pair(self):
        self.assertEqual(found("координаты_поста = lat=64.166928&lon=81.176953\n", "ГЕОЛОКАЦИЯ"),
                         ["lat=64.166928&lon=81.176953"])
        self.assertEqual(found("lat=95.1&lon=81.1", "ГЕОЛОКАЦИЯ"), [])

    def test_long_decimal_pair_needs_cue(self):
        pair = "37.620070123456,55.753630123456"
        self.assertEqual(found(f'"coordinates": [{pair}]', "ГЕОЛОКАЦИЯ"), [pair])
        self.assertEqual(found(f'coordinates: [\n    55.753630,\n    37.620070]', "ГЕОЛОКАЦИЯ"),
                         ["55.753630,\n    37.620070"])
        # Без слова о координатах пара чисел остаётся числами.
        self.assertEqual(found(f'"weights": [{pair}]', "ГЕОЛОКАЦИЯ"), [])


class PensionTests(unittest.TestCase):
    def test_plain_eleven_digits_with_cue(self):
        for text in (f"Страховой номер: {SNILS}", f"СНИЛС участника для сверки с реестром — {SNILS}.",
                     f'"pension_reg": "{SNILS}"', f"| Страховой номер лицевого счёта | {SNILS} | Р-02 |",
                     f"Insurance number (SNILS): {SNILS}", f"СНИЛС:\n{SNILS}"):
            with self.subTest(text=text):
                self.assertEqual(found(text, "СНИЛС"), [SNILS])
                self.assertEqual(found(text, "ТЕЛЕФОН"), [])

    def test_spaced_dashes(self):
        value = "112 - 233 - 445 95"
        self.assertEqual(found(f"СНИЛС {value}", "СНИЛС"), [value])

    def test_needs_checksum_and_cue(self):
        self.assertEqual(found("Страховой номер: 11223344596", "СНИЛС"), [])
        self.assertEqual(found(f"Номер заявки {SNILS}", "СНИЛС"), [])
        # Подпись другого поля между словом и значением.
        self.assertEqual(found(f"СНИЛС не указан, телефон {SNILS}", "СНИЛС"), [])


class BirthDateTests(unittest.TestCase):
    def test_quoted_day_and_year_word(self):
        for text, value in ((f"родился «25» июля 1977 года, в школе", "«25» июля 1977 года"),
                            ("дата рождения ребёнка — «18» сентября 2006 года — важна", "«18» сентября 2006 года"),
                            ("Дата рождения:\n«28» августа 1952 года\n", "«28» августа 1952 года"),
                            ("дата_рождения;«16» ноября 1957 года;копия паспорта", "«16» ноября 1957 года"),
                            ("чья дата рождения в картотеке указана как 7 мая 1995 г., числится", "7 мая 1995 г.")):
            with self.subTest(text=text):
                self.assertEqual(found(text, "ДАТА_РОЖДЕНИЯ"), [value])

    def test_table_column(self):
        text = ("Участник | Номер обращения | Дата рождения | Серия паспорта\n"
                "Первый | 12 | «10» сентября 1959 года | 51 00\n")
        self.assertEqual(found(text, "ДАТА_РОЖДЕНИЯ"), ["«10» сентября 1959 года"])

    def test_other_role_is_kept_out(self):
        for text in ("Договор заключён «10» сентября 2019 года",
                     "Где ты родился? — В Анапе. А паспорт когда получил? — 10 января 2016",
                     "Родился в Махачкале — это мой город. Дата: 7 мая 2001",
                     "Ваша фамилия и когда вы родились?\n— Иванова. А число — 6 ноября 1961 г. — ой, не то",
                     "Дата постановки на учёт (к дате рождения отношения не имеет): 1 сентября 1986 года",
                     "Рождественская. А число — 18 февраля 1991 года"):
            with self.subTest(text=text):
                self.assertEqual(found(text, "ДАТА_РОЖДЕНИЯ"), [])


class VinTests(unittest.TestCase):
    def test_form_with_vehicle_role(self):
        for text, value in (("VIN:\nWVW7D5ME943F1WHL8\n", "WVW7D5ME943F1WHL8"),
                            ("На маршрут вышла машина с идентификатором YV1D85LM8CD0N1WT2. Лампа", "YV1D85LM8CD0N1WT2"),
                            ("Vehicle identification number (primary unit):\nSALCJMAH2DH084L5Y\n", "SALCJMAH2DH084L5Y"),
                            ('{"vehicle_vin": "LVSWPSVW7JD8E17JJ"}', "LVSWPSVW7JD8E17JJ")):
            with self.subTest(text=text):
                self.assertEqual(found(text, "VIN"), [value])

    def test_table_and_csv_header(self):
        md = "| Позиция | Тип кузова | VIN |\n|---|---|---|\n| 1 | фургон | SALRSYFK9EMF6RL5T |\n| 2 | пикап | WVW3RHPY0BL24SV4M |\n"
        self.assertEqual(found(md, "VIN"), ["SALRSYFK9EMF6RL5T", "WVW3RHPY0BL24SV4M"])
        csv = 'bay,plate,vin,result\nA,"Е 124 АТ 68","YV1RHRBY926CHMFLF",pass\n'
        self.assertEqual(found(csv, "VIN"), ["YV1RHRBY926CHMFLF"])
        self.assertEqual(table_header(csv, csv.index("YV1"), csv.index("YV1") + 17), ("vin", "A"))

    def test_part_numbers_and_hex_are_not_vin(self):
        for text in ("| Под борт | Поставщик | Идентификатор позиции |\n| У278ВС 50 | ООО «Р» | M2R74C918L503F62P |\n",
                     '{"plate":"А177ТА-76","part_article":"T7W4X9N2K6M3R8P15"}',
                     "Артикул запчасти для машины:\nF2G6K9M3P7R5T8W41\n",
                     "Сверьте отпечатанный на наклейке коробки C7P49A815M260G38X",
                     "device_hex_id = 025875AAA6C8F9ECF  # машина",
                     "машина, токен ABCDEFGHJKLMNPRST",
                     "Номер заказа автомобиля: WVW7D5ME943F1WHL8"):
            with self.subTest(text=text):
                self.assertEqual(found(text, "VIN"), [])


class TaxTests(unittest.TestCase):
    def test_caption_variants(self):
        for text in (f"ИНН перевозчика {INN10}.", f"ИНН юридического лица — владельца счёта:\n{INN10}\n",
                     f"- ИНН ст. А: {INN10}", f"и.н.н. (ю.л.): {INN10}", f"Сторона 1: ИНН ю/л {INN10}",
                     f"Seller details: TIN {INN10}; OGRN", f"под налоговым номером юридического лица {INN10}.",
                     f"operates under corporate tax identifier {INN10} and", f"| юрлицо | налоговый номер |\n| ООО «Р» | {INN10} |"):
            with self.subTest(text=text):
                self.assertEqual(found(text, "ИНН_ЮЛ"), [INN10])
        self.assertEqual(found(f'"responsible_tax_id": "{INN12}"', "ИНН_ФЛ"), [INN12])

    def test_needs_checksum_and_own_caption(self):
        self.assertEqual(found("ИНН перевозчика 7707083894.", "ИНН_ЮЛ"), [])
        self.assertEqual(found(f"Зарегистрирован под номером {INN10}.", "ИНН_ЮЛ"), [])
        self.assertEqual(found(f"ИНН указан выше, КПП {INN10}", "ИНН_ЮЛ"), [])
        self.assertEqual(found(f"Номер телефона {INN10}", "ИНН_ЮЛ"), [])


class CriticCasesTests(unittest.TestCase):
    """Примеры критика: прежняя находка не перетипизируется, роль сильнее формы."""

    PHONE = "79001234569"  # форма телефона и верная сумма СНИЛС

    def test_phone_with_snils_checksum_stays_phone(self):
        self.assertTrue(snils([int(c) for c in self.PHONE]))
        for text in (f"Телефон пенсионера: {self.PHONE}", f"СНИЛС не указан, звоните {self.PHONE}",
                     f"Pension hotline: {self.PHONE}", f"Insurance number: N/A, mobile: {self.PHONE}",
                     f"СНИЛС: —\nТeл. {self.PHONE}", f"Страховой номер: {self.PHONE}"):
            with self.subTest(text=text):
                self.assertEqual(found(text, "СНИЛС"), [])
                self.assertEqual(found(text, "ТЕЛЕФОН"), [self.PHONE])

    def test_column_role_is_final(self):
        text = f"| Телефон | СНИЛС |\n| {self.PHONE} | {SNILS} |\n"
        self.assertEqual(found(text, "ТЕЛЕФОН"), [self.PHONE])
        self.assertEqual(found(text, "СНИЛС"), [SNILS])
        text = f"СНИЛС;Телефон\n{SNILS};{SNILS}\n"
        a = text.index(SNILS, text.index("\n"))
        b = text.rindex(SNILS)
        self.assertEqual(table_header(text, a, a + 11), ("СНИЛС", ""))
        self.assertEqual(table_header(text, b, b + 11), ("Телефон", SNILS))
        spans = [(s.start, s.type) for s in RuleDetector().detect(text) if s.type == "СНИЛС"]
        self.assertEqual(spans, [(a, "СНИЛС")])
        # Без новой записи прежняя находка второго столбца не меняет тип.
        text = f"| Телефон | Примечание |\n| {self.PHONE} | СНИЛС ниже |\n"
        self.assertEqual(found(text, "СНИЛС"), [])

    def test_birth_date_does_not_take_next_line(self):
        text = "Дата рождения: 7 мая 1995\nг. Томск"
        self.assertEqual(found(text, "ДАТА_РОЖДЕНИЯ"), ["7 мая 1995"])
        self.assertEqual(found("Дата рождения: 7 мая 1995 г.\nг. Томск", "ДАТА_РОЖДЕНИЯ"), ["7 мая 1995 г."])

    def test_regex_edges(self):
        self.assertEqual(found("lat=55.75&lon=37.61foo", "ГЕОЛОКАЦИЯ"), [])
        self.assertEqual(found("point: 45.123,90.567px", "ГЕОЛОКАЦИЯ"), [])
        self.assertEqual(found("center: 45.123,90.567px", "ГЕОЛОКАЦИЯ"), [])
        self.assertEqual(found("lat=95.10&lon=81.10", "ГЕОЛОКАЦИЯ"), [])
        for text in ("Birth certificate expires on 7 May 2020", "Родильный дом открыт 7 мая 2000 года",
                     "DOB unknown. appointment: 7 May 2020"):
            with self.subTest(text=text):
                self.assertEqual(found(text, "ДАТА_РОЖДЕНИЯ"), [])
        self.assertEqual(found("VIN code: WVW7D5ME943F1WHL8", "VIN"), ["WVW7D5ME943F1WHL8"])
        self.assertEqual(found("VIN-код: WVW7D5ME943F1WHL8", "VIN"), ["WVW7D5ME943F1WHL8"])
        self.assertEqual(found("Машинное обучение, модель WVW7D5ME943F1WHL8", "VIN"), [])
        for text in (f"ИНН не указан, номер заказа {INN10}", f"TIN: N/A, order number: {INN10}",
                     f"ИНН контрагента см. договор {INN10}"):
            with self.subTest(text=text):
                self.assertEqual(found(text, "ИНН_ЮЛ"), [])

    def test_new_record_never_retypes_old_finding(self):
        from pii.rules import formats
        texts = [f"Телефон пенсионера: {self.PHONE}", f"| Телефон | СНИЛС |\n| {self.PHONE} | {SNILS} |",
                 f"ИНН ст. А: {INN10}", "Дата рождения: 7 мая 1995 г.", "VIN:\nWVW7D5ME943F1WHL8",
                 f"СНИЛС;Телефон\n{self.PHONE};{self.PHONE}"]
        real = formats.candidates
        for text in texts:
            with self.subTest(text=text):
                formats.candidates = lambda out: None
                try:
                    old = RuleDetector().detect(text)
                finally:
                    formats.candidates = real
                new = RuleDetector().detect(text)
                for o in old:
                    # Каждая прежняя находка остаётся с тем же типом, не короче.
                    self.assertTrue(any(n.type == o.type and n.start <= o.start and o.end <= n.end for n in new), o)



class FinalCriticTests(unittest.TestCase):
    """Примеры финального критика: новая запись только на свободное место и только по роли."""

    def test_latin_tel_keeps_number_free_for_phone(self):
        # Правило не занимает интервал, поэтому телефон от классификатора контекста не вытесняется.
        for text in ("SNILS on file, tel: 12025550198", "СНИЛС клиента, tel: 12025550198",
                     "SNILS on file, telephone: 12025550198"):
            with self.subTest(text=text):
                self.assertTrue(snils([int(c) for c in "12025550198"]))
                self.assertEqual(found(text, "СНИЛС"), [])

    def test_neighbour_column_without_outer_bars(self):
        for text in ("Дата выдачи | Дата рождения\n«10» сентября 1959 года | —\n",
                     'Дата выдачи,Дата рождения\n«10» сентября 1959 года,"нет, не заполнено"\n'):
            with self.subTest(text=text):
                self.assertEqual(found(text, "ДАТА_РОЖДЕНИЯ"), [])
        text = "Дата рождения | Дата выдачи\n«10» сентября 1959 года | —\n"
        self.assertEqual(found(text, "ДАТА_РОЖДЕНИЯ"), ["«10» сентября 1959 года"])

    def test_birth_date_does_not_cross_wide_gap(self):
        self.assertEqual(found("Дата рождения: 7 мая 1995            г. Томск", "ДАТА_РОЖДЕНИЯ"), ["7 мая 1995"])
        self.assertEqual(found("Дата рождения: 7 мая 1995\tг. Томск", "ДАТА_РОЖДЕНИЯ"), ["7 мая 1995"])

    def test_other_roles(self):
        for text in ("Birthday party scheduled for 7 May 2020", "Birthplace: London. appointment: 7 May 2020"):
            with self.subTest(text=text):
                self.assertEqual(found(text, "ДАТА_РОЖДЕНИЯ"), [])
        self.assertEqual(found("VIN: N/A, batch: WVW7D5ME943F1WHL8", "VIN"), [])
        self.assertEqual(found(f"TIN of seller, счёт-фактура {INN10}", "ИНН_ЮЛ"), [])
        self.assertEqual(found("center: 45.1230000012,90.5670000012 px", "ГЕОЛОКАЦИЯ"), [])
        self.assertEqual(found("canvas.center = [\n45.1230000012,90.5670000012]", "ГЕОЛОКАЦИЯ"), [])

    def test_same_interval_keeps_old_source(self):
        for text, kind in ((f"ИНН: {INN10}", "ИНН_ЮЛ"), (f"СНИЛС: {SNILS}", "СНИЛС"), ("VIN: WVW7D5ME943F1WHL8", "VIN")):
            with self.subTest(text=text):
                from pii.rules import formats
                real = formats.candidates
                formats.candidates = lambda out: None
                try:
                    old = [(s.start, s.end, s.type, s.source, s.confidence) for s in RuleDetector().detect(text)]
                finally:
                    formats.candidates = real
                new = [(s.start, s.end, s.type, s.source, s.confidence) for s in RuleDetector().detect(text)]
                if old:
                    self.assertEqual(new, old)


if __name__ == "__main__":
    unittest.main()

"""Синтетические мини-диалоги. Сравниваем только интервалы и типы."""
import unittest

from experiments.dialogue import propose


class Dialogue(unittest.TestCase):
    def test_fields(self):
        for field, value, kind in [
            ("ПИН-код", "0001", "КАРТА_PIN"),
            ("CVV", "123", "КАРТА_CVV"),
            ("срок действия карты", "11/29", "КАРТА_СРОК"),
            ("код подразделения", "001-001", "ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ"),
            ("номер паспорта", "100012", "ПАСПОРТ_НОМЕР"),
            ("серию паспорта", "11 22", "ПАСПОРТ_СЕРИЯ"),
            ("почтовый индекс", "123456", "ИНДЕКС"),
            ("дату рождения", "29.02.2000", "ДАТА_РОЖДЕНИЯ"),
            ("зарплату", "100 000 руб./мес.", "ЗАРПЛАТА"),
            ("логин", "test_7", "ЛОГИН"),
            ("пароль", "Demo#12x", "ПАРОЛЬ"),
            ("токен", "d7" * 20, "ТОКЕН"),
            ("БИК", "041234567", "БИК"),
            ("SWIFT", "TESTDE00", "SWIFT"),
            ("ОГРН", "1" + "0"*11 + "0", "ОГРН"),
            ("ИНН", "1" + "0"*8 + "2", "ИНН_ЮЛ"),
            ("ИНН", "1" + "0"*9 + "74", "ИНН_ФЛ"),
            ("СНИЛС", "1" + "0"*8 + "09", "СНИЛС"),
        ]:
            with self.subTest(kind=kind):
                prefix = f"☃ {value}\r\nОператор: Назовите, пожалуйста, {field}.\r\nКлиент: "
                text = prefix + value + "\nОператор: Спасибо."
                self.assertEqual(propose(text, []), [(len(prefix), len(prefix)+len(value), kind)])

    def test_pause_and_inline(self):
        for prefix in ["ПИН-код\n", "  Оператор: ПИН?\n  Клиент: ", "Какой у вас ПИН? — ",
                       "Оператор: Назовите ПИН. Клиент: Секунду. Клиент: ",
                       "Оператор: ПИН?\nКлиент: Секунду, сейчас найду.\nКлиент: Вот, "]:
            self.assertEqual(propose(prefix + "4321.", []), [(len(prefix), len(prefix)+4, "КАРТА_PIN")])

    def test_pair(self):
        for field, value, kind in [("Паспорт", "11 22", "ПАСПОРТ"),
                                   ("Права", "11 АА", "ВУ")]:
            a = len(field) + 1
            text = field + "\n" + value + " 123456"
            self.assertEqual(propose(text, []), [(a, a+5, kind+"_СЕРИЯ"), (a+6, a+12, kind+"_НОМЕР")])

    def test_reject(self):
        for i, text in enumerate([
            "Код из SMS?\n001001", "PIN из СМС?\n1234", "PIN?\nНет.\n1234",
            "PIN?\nСекунду.\nСейчас.\n1234", "PIN?\nНомер заказа: 1234",
            "ПИН и CVV?\n1234", "ПИН?\nСМС: 1234", "Пароль?\nнет",
            "ПИН?\n1234?", "ПИН?\nНе скажу\n1234", "ПИН?\n\n1234",
            "Дата рождения?\n31.02.1999", "Оператор: ПИН? Оператор: 1234",
            "Не называйте ПИН.\n1234", "ИНН?\n1000000003", "СНИЛС?\n10000000008",
            "ОГРН?\n1000000000001", "ПИН?\nСколько стоит?\n1234",
            "ИНН?\nНет, мой номер заказа 1000000002", "CVV?\n123 456",
        ]):
            with self.subTest(case=i):
                self.assertEqual(propose(text, []), [])

    def test_swift_country_and_case(self):
        for value in ("password", "testde00", "TESTZZ00"):
            self.assertEqual(propose("SWIFT?\n" + value, []), [])

    def test_other_code_context(self):
        for cue in ("Замок сломан.", "Доставка из магазина.", "Разблокировка телефона.", "Вход в приложение."):
            self.assertEqual(propose(cue + "\nПИН-код?\n5678", []), [])
        self.assertEqual(propose("ПИН-код карты?\n5678", []), [(15, 19, "КАРТА_PIN")])

    def test_preserve_conflicting_fields(self):
        # Эти два конфликта требуют отдельной проверки приоритета в каскаде.
        for text, old, expected in (
            ("Права?\nКлиент: 11 АА 123456", (15, 27, "ПТС"), ["ВУ_СЕРИЯ", "ВУ_НОМЕР"]),
            ("ОГРН?\nКлиент: 5000000000039", (14, 27, "КАРТА_PAN"), ["ОГРН"]),
        ):
            self.assertEqual([k for _, _, k in propose(text, [])], expected)
            self.assertEqual(propose(text, [old]), [])
        self.assertEqual(propose("Права?\nКлиент: 11 АА 123456", [(15, 20, "ТОКЕН")]), [])

    def test_switch(self):
        text = "Оператор: PIN?\nОператор: CVV?\nКлиент: 123"
        self.assertEqual(propose(text, []), [(len(text)-3, len(text), "КАРТА_CVV")])

    def test_qualified_field(self):
        for question, value, kind in [
            ("Укажите свифт банка отправителя", "TESTDE00", "SWIFT"),
            ("CVC2 с оборота карты", "789", "КАРТА_CVV"),
            ("Какой срок у карты?", "12/30", "КАРТА_СРОК"),
            ("Номер прав", "300012", "ВУ_НОМЕР"),
            ("Ваш ежемесячный оклад", "120 000 рублей", "ЗАРПЛАТА"),
            ("Ваш логин для входа", "demo_9", "ЛОГИН"),
            ("Временный пароль от личного кабинета", "Demo#33x", "ПАРОЛЬ"),
        ]:
            with self.subTest(kind=kind):
                prefix = f"Бот: {question}\nКлиент: Минутку, ищу.\nПользователь: "
                self.assertEqual(propose(prefix+value, []), [(len(prefix), len(prefix)+len(value), kind)])

    def test_speaker_conflict(self):
        cases = [
            "Бот: PIN? Поддержка: 1234",
            "Клиент: Срок карты? Пользователь: 10/29",
            "БИК?\nКлиент: Секунду.\nМенеджер: 041234567",
            "Менеджер: ПИН? Клиент: Подождите. Оператор: 1234",
            "Бот: Назовите CVV. Клиент: Секунду. Поддержка: 123. Клиент: 123",
            "Оператор: Срок действия у карты? Клиент: Минутку. Клиент: Сейчас. Клиент: 10/29",
            "Временный пароль из SMS?\nDemo#33x",
            "Номер прав или паспорта?\n300012",
        ]
        for i, text in enumerate(cases):
            with self.subTest(case=i):
                self.assertEqual(propose(text, []), [])

    def test_bik_main_format(self):
        # Сверяем с форматом main все десять вариантов первой цифры.
        from pii.rules import RuleDetector
        for first in "0123456789":
            value = first + "20000001"
            signed = RuleDetector().detect("БИК: " + value)
            actual = propose("БИК?\n" + value, [])
            self.assertEqual(bool(actual), any(s.type == "БИК" for s in signed))
            self.assertEqual(bool(actual), first in "012")

    def test_overlap(self):
        text = "PIN?\n1234\nCVV?\n123"
        existing = [(6, 7, "ЛОГИН")]
        self.assertEqual(propose(text, existing), [(15, 18, "КАРТА_CVV")])
        self.assertEqual(propose(text, existing + [(15, 18, "КАРТА_CVV")]), [])
        self.assertEqual(len(existing), 1)


if __name__ == "__main__":
    unittest.main()

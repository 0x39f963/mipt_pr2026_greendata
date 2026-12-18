"""Все названия и значения в проверках вымышлены."""
import unittest

from experiments.passport_fields import BIRTH, ISSUER, apply


class GeoTest(unittest.TestCase):
    def check(self, text, original, expected=None):
        def spans(labels):
            return [(text.index(value), text.index(value) + len(value), kind) for value, kind in labels]
        initial = spans(original)
        answer = apply(text, initial.copy())
        self.assertEqual(answer, sorted(spans(original if expected is None else expected)))
        self.assertEqual(apply(text, answer), answer)

    def test_issuer(self):
        for value in ("Отделом УФМС России по респ. Лесной в районе г. Дымоград",
                      "Отделом МВД России по району гор. Дымоград", "ОВД г. Дымоград"):
            with self.subTest(value=value):
                self.check("Паспорт выдан " + value + ", код подразделения",
                           [("Дымоград", "ГОРОД"), (value.split()[0], ISSUER)], [(value, ISSUER)])

    def test_region(self):
        value = "ГУ МВД России по Лесной обл."
        self.check("Кем выдан — " + value, [("России", "СТРАНА"), ("Лесной", "МЕСТОПОЛОЖЕНИЕ")],
                   [(value, ISSUER)])
        self.check(value + " (орган выдачи)", [(value, "ОРГАНИЗАЦИЯ")], [(value, ISSUER)])

    def test_birth(self):
        for left, value, right in [
            ("Место рождения: ", "г. с. Дымоград", ", адрес доставки"),
            ("", "город Дымоград", " — место рождения"),
            ("Я родился в ", "Дымоград", "."),
            ("Город рождения\n", "ст. Дымоград (Лесн.)", ""),
        ]:
            with self.subTest(value=value):
                self.check(left + value + right, [("Дымоград", "ГОРОД")], [(value, BIRTH)])

    def test_joint_and_order(self):
        date = ("01.01.2000", "ДАТА_РОЖДЕНИЯ")
        other = ("Полеград", "ГОРОД")
        self.check("Дата рождения 01.01.2000, г. Дымоград. Доставка в Полеград",
                   [other, ("Дымоград", "ГОРОД"), date], [date, ("г. Дымоград", BIRTH), other])

    def test_guards(self):
        for text in ("Доставка: г. Дымоград", "г. Дымоград", "Субъект РФ — Дымоград",
                     "Компания родилась в Дымоград", "ОВД г. Дымоград",
                     "Паспорт. Адрес доставки ОВД г. Дымоград",
                     "Место рождения: г. Дымоград, ул. Сказочная",
                     "Дымоград, место рождения: Полеград"):
            with self.subTest(text=text):
                self.check(text, [("Дымоград", "ГОРОД")])
        self.check("Место рождения: г. Дымоград", [("Дымоград", "ГОРОД"), ("г. Дымоград", "АДРЕС")])
        self.check("Паспорт выдан ОВД г. Дымоград", [("ОВД", "ОРГАНИЗАЦИЯ"), ("Дымоград", "ФАМИЛИЯ")])
        self.check("Кем выдан: ОВД г. Дымоград", [])

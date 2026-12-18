"""Независимые вымышленные проверки для расширения Н2."""

import unittest
from experiments.repeat import propose, DEPT


def part(text, value, kind, last=False):
    at = text.rindex(value) if last else text.index(value)
    return at, at + len(value), kind


class DocumentsTest(unittest.TestCase):
    def test_pairs(self):
        for title, prefix in [("Паспорт", "ПАСПОРТ"), ("Водительское удостоверение", "ВУ")]:
            text = f"{title} серия 3475 номер 981357. В копии 3475 981357."
            fields = [("3475", prefix+"_СЕРИЯ"), ("981357", prefix+"_НОМЕР")]
            existing = [part(text, *f) for f in fields]
            expected = [part(text, *f, last=True) for f in fields]
            self.assertEqual(propose(text, existing), expected)
            self.assertEqual(propose(text, existing[1:]), [])
            self.assertEqual(propose(text, existing + expected[:1]), [])
            self.assertEqual(propose(text, existing + [(0, 4, "ИМЯ")]), expected)

    def test_ambiguous(self):
        for tail in ["Повторно 981357", "Далее 3476 981357", "Платёж 3475 981357",
                     "Цена 3475 981357 рублей", "Снова 3475 981357-9"]:
            text = f"Паспорт серия 3475 номер 981357. {tail}."
            existing = [part(text, "3475", "ПАСПОРТ_СЕРИЯ"), part(text, "981357", "ПАСПОРТ_НОМЕР")]
            self.assertEqual(propose(text, existing), [])

    def test_conflicting_series(self):
        text = "Паспорт серия 3475 номер 981357. В копии 3475 981357. Число 3475."
        existing = [part(text, "3475", "ПАСПОРТ_СЕРИЯ"), part(text, "981357", "ПАСПОРТ_НОМЕР"),
                    part(text, "3475", "ВУ_СЕРИЯ", last=True)]
        self.assertEqual(propose(text, existing), [])

    def test_dept(self):
        for tail, ok in [("В копии продублировали 350-681", True), ("На листе 350-681", False),
                         ("Снова телефон 350-681", False), ("Повторно 350-681 руб.", False),
                         ("Повторно 350-681-01", False)]:
            text = f"Код подразделения: 350-681. {tail}."
            existing = [part(text, "350-681", DEPT)]
            expected = [part(text, "350-681", DEPT, last=True)] if ok else []
            self.assertEqual(propose(text, existing), expected)


if __name__ == "__main__":
    unittest.main()

"""Справочник и имена вымышлены. Проверяем границы и контекст совпадения."""
import io
import json
import unittest
from unittest.mock import Mock

from experiments.bank_roles import find, load


class BankRoleTests(unittest.TestCase):
    def setUp(self):
        item = {"short": "Демобанк", "name": "Пробный Банк",
                "variants": ["Ромашка", "Нет", "SWIFT", "Пробный ИНН", "Не указан"]}
        path = Mock()
        path.open.return_value = io.StringIO("\n" + json.dumps(item) + "\n\n")
        self.root = load(path)

    def test_registered(self):
        for prefix, name in [("Банк получателя: ", "Демобанк"), ("Банк-эмитент: «", "Ромашка"),
                             ("Банк партнёра: ", "Ромашка"), ("🙂 ", "Пробный\u00a0Банк")]:
            text = prefix + name + ("»" if prefix.endswith("«") else "")
            self.assertEqual(list(find(text, self.root)), [(len(prefix), len(prefix)+len(name), "БАНК")])

    def test_other_roles_and_placeholders(self):
        for text in ('Банк: Не указан', 'Банк: SWIFT', 'Банк: "Нет"', 'Банк: Пробный ИНН',
                     'Банк-эмитент: ООО Ромашка', 'Банк-партнер: Магазин Демобанк',
                     'банка "Варенье"', 'Банк: Фантазия', 'Банк: NONE', 'Ромашка', 'ООО Демобанк'):
            with self.subTest(text=text):
                self.assertEqual(list(find(text, self.root)), [])

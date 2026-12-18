"""Синтетические примеры для дополнения к RC2."""
import unittest

from experiments.team_banks import apply
from pii.contracts import Span


class TeamBankTests(unittest.TestCase):
    def test_role(self):
        for key in ("Банк получателя", "Банк плательщика", "Наименование банка получателя",
                    "Банк (плательщика)", "Банк получателя / плательщика", "Банк-эмитент"):
            text = key + ": АО «Факел»"
            org = Span(len(key) + 2, len(text), "ОРГАНИЗАЦИЯ", 0.83, "base")
            with self.subTest(key=key):
                result = apply(text, [org])
                self.assertEqual(result, [Span(org.start, org.end, "БАНК", 0.83, "team:bank-role")])
                self.assertEqual(apply(text, result), result)
                self.assertEqual(org.type, "ОРГАНИЗАЦИЯ")

    def test_missing(self):
        for prefix, name, tail in [
            ("Банк плательщика: ", "«Северный Свет»", ""),
            ("Банк получателя: ", "СВТ", ", БИК 000000000"),
            ("🙂 из ", "Северного Банка", "."),
            ("Перевод в ", "Банке\u00a0«Факел»", "."),
            ("Справка от ", "Банка СВТ", "."),
            ("Перевод через ", "Банк СВТ", "."),
            ("Выдано ", "Факел-Банком", "."),
        ]:
            with self.subTest(name=name):
                row = apply(prefix + name + tail, [])
                self.assertEqual([(s.start, s.end, s.type) for s in row],
                                 [(len(prefix), len(prefix + name), "БАНК")])

    def test_bik(self):
        for key, sep, expected in [
            ("", ", ", "БАНК"), ("Получатель: ", ", ", "ОРГАНИЗАЦИЯ"),
            ("Получатель:\r\n", ", ", "ОРГАНИЗАЦИЯ"),
            ("Получатель средств: ", ", ", "ОРГАНИЗАЦИЯ"),
            ("Получатель | ", ", ", "ОРГАНИЗАЦИЯ"),
            ("Получатель денежных средств: ", ", ", "ОРГАНИЗАЦИЯ"),
            ("Плательщик (юрлицо): ", " ", "ОРГАНИЗАЦИЯ"),
            ("Банк получателя: ; Поставщик: ", ", ", "ОРГАНИЗАЦИЯ"),
            ("", "; ", "ОРГАНИЗАЦИЯ"), ("", "\n", "ОРГАНИЗАЦИЯ"),
            ("", " | ", "ОРГАНИЗАЦИЯ"),
        ]:
            part = key + "АО «Факел»"
            org = Span(len(key), len(part), "ОРГАНИЗАЦИЯ", 0.8)
            with self.subTest(key=key, sep=sep):
                self.assertEqual(apply(part + sep + "БИК: 000000000", [org])[0].type, expected)

    def test_negative(self):
        self.assertEqual(apply("Банк ЭЦП не проверяет.", []), [])
        for text in ("АО «Факел» (далее — Банк). Банк обязан вернуть деньги.",
                     "АО «Факел» (далее — Банк). Банк РФ не упоминает.",
                     "АО «Факел» (далее — Банк). Банк ЭЦП не проверяет.",
                     "Банка «Варенье» на столе.", "Банк РФ",
                     "В Нашем Банке", "Банка БИК: 000000000", "банка «Варенье»",
                     "Банк получателя: НЕТ", "Банк плательщика: «Не указан»",
                     "Банк: «Свет; Получатель: АО»", "Банк: СВТ; БИК 000000000"):
            with self.subTest(text=text):
                self.assertEqual(apply(text, []), [])

    def test_other_keys(self):
        for key in ("Код банка: ", "БИК банка: ", "не банк: "):
            text = key + "АО «Факел»"
            org = Span(len(key), len(text), "ОРГАНИЗАЦИЯ", 0.8)
            with self.subTest(key=key):
                self.assertEqual(apply(text, []), [])
                self.assertEqual(apply(text, [org]), [org])
                self.assertEqual(apply(text + ", БИК 000000000", [org]), [org])

    def test_conflict(self):
        text = "Банк плательщика: «Факел»"
        for kind in ("ИМЯ", "БАНК", "ОРГАНИЗАЦИЯ"):
            existing = Span(text.index("Факел"), len(text)-1, kind, 0.75)
            self.assertEqual(apply(text, [existing]), [existing])

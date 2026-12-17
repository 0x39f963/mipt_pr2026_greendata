import unittest
from experiments.foreign_pass import detect, jobs, take
from pii.contracts import Span


class Extractor:
    def batch_extract_entities(self, texts, labels, **options):
        rows = []
        for text in texts:
            i = text.find("007")
            out = [{"start": i, "end": i+3, "confidence": .77}] if i >= 0 else []
            rows.append({"entities": {"card_cvv": out}})
        return rows


class ForeignTest(unittest.TestCase):
    def test_offsets(self):
        text = "Документ 📄 " * 120 + "cvv 007 " + "пример " * 60
        start = text.index("007")
        for mode in ("crop", "full"):
            result, n = detect(Extractor(), [text], mode=mode)
            self.assertGreater(n, 0)
            self.assertEqual(result[0], [Span(start, start+3, "КАРТА_CVV", .77, "fastino")])

    def test_skip(self):
        self.assertEqual(list(jobs(["только буквы"], "crop")), [])
        self.assertEqual(len(list(jobs(["Карта 001 срок действия 02/28"], "crop"))), 1)

    def test_merge(self):
        old = Span(3, 6, "ЗАРПЛАТА", .4)
        new = Span(2, 8, "КАРТА_PAN", .97)
        self.assertEqual(take([new], [old]), [old])
        self.assertFalse(take([new], threshold=.99))

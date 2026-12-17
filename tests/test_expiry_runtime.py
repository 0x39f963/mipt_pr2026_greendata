"""Проверки на вымышленных строках. Реальные веса и GPU не требуются."""
import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from experiments import expiry_runtime as runtime
from experiments import features_card
from pii.contracts import Span
from pii.labels import CLASS_TO_CATEGORY


class MockDetector:
    def batch_extract_entities(self, texts, labels, **options):
        return [{"entities": {"card_expiry": [
            dict(start=2, end=7, confidence=.987654)]}} for _ in texts]


class ExpiryTest(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        self.src, self.base, self.out = root / "input", root / "base", root / "out"
        self.weights = root / "model"
        self.src.write_text(json.dumps(dict(id=1, text="📄 01/35")) + "\n")
        self.old = dict(start=0, end=2, type="ИМЯ", confidence=.123456,
                        category=CLASS_TO_CATEGORY["ИМЯ"])
        self.base.write_text(json.dumps(dict(id=1, entities=[self.old])) + "\n")
        names = ["confidence", *features_card.FEATURE_NAMES]
        self.params = dict(schema=1, kind=runtime.KIND, names=names,
                           source=hashlib.sha256(Path(features_card.__file__).read_bytes()).hexdigest(),
                           thresholds=dict(conservative=.9, original=.3), bias=0,
                           mean=[0]*len(names), scale=[1]*len(names), coef=[0]*len(names))

    def load(self, **updates):
        self.weights.write_text(json.dumps({**self.params, **updates}))
        return runtime.load_filter(self.weights)

    def test_filter(self):
        span = Span(2, 7, runtime.KIND, .99)
        text = "📄 01/35"
        self.assertFalse(self.load()(text, span))
        self.assertTrue(runtime.load_filter(self.weights, "original")(text, span))
        coef = [4, *self.params["coef"][1:]]
        self.assertTrue(self.load(coef=coef)(text, span))
        self.assertFalse(self.load(coef=coef, scale=[2]*len(coef))(text, span))
        self.assertFalse(self.load(bias=-1000)(text, span))

    def test_invalid_filter(self):
        for bad in [dict(scale=[]), dict(scale=[0]*len(self.params["scale"])),
                    dict(bias=float("nan")), dict(coef=[True]*len(self.params["coef"])),
                    dict(names=["confidence"]), dict(source="wrong"), dict(kind="ИМЯ"),
                    dict(thresholds=dict(conservative=.5))]:
            with self.assertRaises(ValueError):
                self.load(**bad)

    def test_preserve_and_publish_once(self):
        runtime.run(self.src, self.base, self.out, MockDetector(), self.load(bias=4))
        result = json.loads(self.out.read_text())
        self.assertEqual(result["id"], 1)
        self.assertEqual(result["entities"], [self.old, dict(start=2, end=7, type=runtime.KIND,
                         category=CLASS_TO_CATEGORY[runtime.KIND], confidence=.9877)])
        self.assertNotIn("text", result)
        with self.assertRaises(FileExistsError):
            runtime.run(self.src, self.base, self.out, MockDetector(), self.load())
        self.assertEqual(result, json.loads(self.out.read_text()))

    def test_conflicts_and_types(self):
        old = Span(0, 2, "ИМЯ", .1)
        good = Span(2, 7, runtime.KIND, .95)
        others = [Span(1, 5, runtime.KIND, .99), Span(2, 6, runtime.KIND, .9),
                  Span(7, 10, "КАРТА_CVV", 1.), Span(7, 10, runtime.KIND, .49)]
        self.assertEqual(runtime.supplement("📄 01/35 abc", [old], others + [good], self.load(bias=4)),
                         [old, good])

    def test_reject_bad_pairs(self):
        doc = self.src.read_text()
        base = self.base.read_text()
        for left, right in [([doc], []), ([], [base]), ([doc, doc], [base, base]),
                            ([doc], ['{"id":true,"entities":[]}']),
                            ([doc], ['{"id":"1","entities":[]}']),
                            ([doc], ['{"id":1,"id":1,"entities":[]}'])]:
            with self.assertRaises(ValueError):
                list(runtime.documents(left, right))
        for changes in [dict(start=True), dict(end=8), dict(start=-1), dict(end=0),
                        dict(confidence=float("nan")), dict(category="")]:
            row = json.dumps(dict(id=1, entities=[{**self.old, **changes}]))
            with self.assertRaises(ValueError):
                list(runtime.documents([doc], [row]))

    def test_late_failure_publishes_nothing(self):
        self.src.write_text("".join(json.dumps(dict(id=i, text="📄 01/35"))+"\n" for i in range(65)))
        self.base.write_text("".join(json.dumps(dict(id=i, entities=[]))+"\n" for i in range(64)))
        before = set(self.out.parent.iterdir())
        with self.assertRaises(ValueError):
            runtime.run(self.src, self.base, self.out, MockDetector(), lambda *_: True)
        self.assertEqual(set(self.out.parent.iterdir()), before)

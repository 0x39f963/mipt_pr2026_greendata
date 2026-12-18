"""Метки OEG для вымышленных текстов. Веса и сторонний код не загружаются."""

import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from experiments.oeg_fields import OegFields, _FIELDS, _project


def project(value, kind, prefix=""):
    text = prefix + value
    return [(s.type, text[s.start:s.end]) for s in _project(text, len(prefix), len(text), kind, .78)]


class OegFieldsTest(unittest.TestCase):
    def test_loader(self):
        library = Mock()
        loader = library.AutoModelForTokenClassification.from_pretrained
        model = loader.return_value.to.return_value.eval.return_value
        model.config.label2id = {"B-" + name for name in _FIELDS}
        with patch.dict(sys.modules, {"transformers": library}):
            OegFields(Path("mock"))
        library.AutoTokenizer.from_pretrained.assert_called_once_with(
            Path("mock"), use_fast=True, local_files_only=True, trust_remote_code=False
        )
        loader.assert_called_once_with(
            Path("mock"), use_safetensors=True, local_files_only=True, trust_remote_code=False
        )
        loader.return_value.to.assert_called_once_with("cpu")

    def test_checksums(self):
        for value, label, kind in [
            ("123-456-789 64", "SNILS", "СНИЛС"),
            ("1234567809", "INN", "ИНН_ЮЛ"),
            ("123456789047", "INN", "ИНН_ФЛ"),
        ]:
            self.assertEqual(project(value, label), [(kind, value)])
            self.assertEqual(project(value[:-1]+"0", label), [])
        self.assertEqual(project("0000000000", "INN"), [])
        self.assertEqual(project("1234567809", "PHONE"), [])
        self.assertEqual(project("1234567809", "INN", "7-"), [])

    def test_account(self):
        for value, label, kind in [
            ("40702810800000000001", "BANK_ACCOUNT", "РАСЧЕТНЫЙ_СЧЕТ"),
            ("30101810800000000001", "CORR_ACCOUNT", "КОРР_СЧЕТ"),
        ]:
            prefix = "БИК 012345678, счет "
            self.assertEqual(project(value, label, prefix), [(kind, value)])
            self.assertEqual(project(value[:-1]+"2", label, prefix), [])
        self.assertEqual(project("30101810800000000001", "BANK_ACCOUNT"), [])
        self.assertEqual(project("40817000000000000001", "BANK_ACCOUNT")[0][0], "СЧЕТ")

    def test_documents(self):
        self.assertEqual(project("12 34 № 567890", "PASSPORT", "🟢 "), [
            ("ПАСПОРТ_СЕРИЯ", "12 34"), ("ПАСПОРТ_НОМЕР", "567890")
        ])
        self.assertEqual(project("12 АБ 567890", "DRIVER_LICENSE"), [
            ("ВУ_СЕРИЯ", "12 АБ"), ("ВУ_НОМЕР", "567890")
        ])
        for value in ("12 АБ 567890", "1234", "123456", "12345678901", "12\n34 567890"):
            self.assertEqual(project(value, "PASSPORT"), [])

    def test_token_windows(self):
        class Encoded(dict):
            def word_ids(self, j):
                return [[None, 0, 1, 1], [1, 2, None], [0, None]][j]

        engine = OegFields.__new__(OegFields)
        encoded = Encoded(overflow_to_sample_mapping=[0, 0, 1], input_ids=[[1]*4, [2]*3, [3]*2])
        engine.tokenizer = Mock(return_value=encoded)
        other = ("O", .99)
        engine._predict = Mock(return_value=[
            [other, other, ("B-PASSPORT", .86), other],
            [other, ("I-PASSPORT", .71), other],
            [("B-INN", .49), other],
        ])
        texts = ["", "🟢 1234 567890", "\n", "1234567809"]
        rows = engine.detect_many(texts)
        self.assertEqual([len(row) for row in rows], [0, 2, 0, 0])
        self.assertEqual([(s.start, s.end, s.confidence) for s in rows[1]], [(2, 6, .71), (7, 13, .71)])
        self.assertEqual(engine.detect_many([]), [])


if __name__ == "__main__":
    unittest.main()

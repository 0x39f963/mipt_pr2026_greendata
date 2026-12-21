"""Синтетические примеры без весов и входных данных."""
import unittest
from unittest.mock import Mock, patch

from experiments.upgrade import Upgraded
from pii.contracts import Span
from pii.role_filters import filter_roles
from pii.rules import RuleDetector
from pii.text_pipeline import TextPipeline


def field(text, value, kind, source="context"):
    a = text.index(value)
    return Span(a, a + len(value), kind, .95, source)


class RoleTest(unittest.TestCase):
    def check(self, kind, text, value, keep, source="context"):
        span = field(text, value, kind, source)
        self.assertEqual(filter_roles(text, [span]), [span] if keep else [])

    def test_expiry_dates(self):
        for text, value in [
            ("Карта 05.29", "05.29"), ("Карта 05-2029", "05-2029"),
            ("Срок 13/29", "13/29"), ("Срок 5/29", "5/29"),
            ("Срок 14/05/2029", "14/05/2029"), ("Срок 14/05/2029", "05/2029"),
            ("Срок 05/09/29", "05/09"), ("Срок 05.09.29", "05.09"),
            ("Выписка. Дата операции: 05/29", "05/29"),
            ("Выписка. Списание 05/2029", "05/2029"),
        ]:
            self.check("КАРТА_СРОК", text, value, False)

    def test_expiry_cues(self):
        for cue in ("Срок карты", "Действительна", "EXP", "Valid thru", "до"):
            self.check("КАРТА_СРОК", cue + " 05-29", "05-29", True)
            self.check("КАРТА_СРОК", cue + " 05.2029", "05.2029", True)
        for value in ("05/29", "05/2029"):
            self.check("КАРТА_СРОК", "Карта " + value, value, True)

    def test_expiry_after_merge(self):
        text = "Карта 02.29, дата операции 04/29, карта 06-29, срок 07.29"
        kind = "КАРТА_СРОК"
        base = Mock()
        base.detect_many.return_value = [[field(text, "02.29", kind, "format")]]
        fast = field(text, "04/29", kind, "fastino")
        extra = [field(text, v, kind, "context:extended") for v in ("06-29", "07.29")]
        engine = Upgraded(base, ("fastino", "context_extra"), fastino=(Mock(), lambda *_: True))
        with patch("experiments.foreign_pass.detect", return_value=([[fast]], 1)), \
                patch("experiments.upgrade.extra_context", return_value=extra):
            self.assertEqual(engine.detect_many([text]), [[extra[1]]])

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

"""Синтетические примеры без весов и входных данных."""
import unittest
from unittest.mock import Mock, patch

from experiments.upgrade import Upgraded
from pii.contracts import Span
from pii.pipeline import resolve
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

    def test_context_documents(self):
        for kind, value, keep in [
            ("ОСАГО", "АБВ № 321-456-7890", True), ("ОСАГО", "XYZ1234567890", True),
            ("ОСАГО", "АБВ 123456789", False), ("ОСАГО", "1234567890", False),
            ("ПТС", "21 МК № 345678", True), ("ПТС", "164301234567890", True),
            ("ПТС", "2112345678", False), ("ПТС", "345678", False),
        ]:
            self.check(kind, kind + ": " + value, value, keep)
        self.check("ПТС", "ВУ: 21 МК 345678", "21 МК 345678", False, "check")

    def test_licence_wins_overlap(self):
        text = "21 МК 345678 22 МК 123456"
        first = field(text, "21 МК 345678", "ПТС")
        second = field(text, "22 МК 123456", "ПТС")
        for part in [field(text, "21 МК", "ВУ_СЕРИЯ"), field(text, "345678", "ВУ_НОМЕР")]:
            spans = [first, part, second]
            self.assertEqual(resolve(spans), [part, second])
            self.assertEqual(filter_roles(text, spans), [part, second])
            scored = [(part.start, part.end, part.type, part.confidence)]
            with patch("experiments.r18_context.scored", return_value=scored):
                self.assertEqual(TextPipeline._context(Mock(), text, [first, second]), [part, second])

    def test_labelled_pts_keeps_over_weak_licence(self):
        text = "ПТС: 21 МК 345678"
        for source in ("label", "check"):
            pts = field(text, "21 МК 345678", "ПТС", source)
            for value, kind in (("21 МК", "ВУ_СЕРИЯ"), ("345678", "ВУ_НОМЕР")):
                for weak in ("context", "model"):
                    part = field(text, value, kind, weak)
                    self.assertEqual(resolve([pts, part]), [pts])
                    scored = [(part.start, part.end, part.type, part.confidence)]
                    with patch("experiments.r18_context.scored", return_value=scored):
                        self.assertEqual(TextPipeline._context(Mock(), text, [pts]), [pts])
                strong = field(text, value, kind, "check")
                self.assertEqual(resolve([pts, strong]), [strong])

    def test_permissions(self):
        for caption, value in [("chmod", "755"), ("права:", "0755"), ("permissions=", "0644")]:
            text = caption + " " + value
            self.check("ВУ_СЕРИЯ", text, value, False)
            self.assertNotIn("ВУ_СЕРИЯ", [s.type for s in RuleDetector().detect(text)])
        for text in ("Водительские права 0755", "Права 0755 678901", "Серия ВУ 0755"):
            self.check("ВУ_СЕРИЯ", text, "0755", True)
        self.check("ВУ_СЕРИЯ", "Права 0987", "0987", True)

    def test_parcel_pin(self):
        for text in ("Код получения: 2754", "Посылка, PIN 2754", "Пин 2754 для постамата"):
            self.check("КАРТА_PIN", text, "2754", False)
        for text in ("Посылка, PIN карты 2754", "Постамат. PIN 2754", "ПИН-код 2754"):
            self.check("КАРТА_PIN", text, "2754", True)

    def test_request_number(self):
        for label in ("Номер обращения", "Заявка №", "Тикет #", "ticket_id="):
            self.check("ПАСПОРТ_НОМЕР", label + " 345678", "345678", False)
        self.check("ПАСПОРТ_НОМЕР", "В заявке номер паспорта 345678", "345678", True)

    def test_operation_reference(self):
        value = "ХХХ1234567890"
        for label in ("Референс", "Операция", "Код операции"):
            text = label + ": " + value
            self.check("ОСАГО", text, value, False, "format")
            self.assertNotIn("ОСАГО", [s.type for s in RuleDetector().detect(text)])
        self.check("ОСАГО", "Операция по полису ОСАГО " + value, value, True)

    def test_env_assignments(self):
        text = 'export TEST_DB_PASSWORD="sample word"\nDSN_TEST_USER=demo_9;APP_PASS=Test_57;APP_LOGIN = local.dev'
        expected = [("ПАРОЛЬ", "sample word"), ("ЛОГИН", "demo_9"),
                    ("ПАРОЛЬ", "Test_57"), ("ЛОГИН", "local.dev")]
        self.assertEqual([(s.type, s.start, s.end) for s in RuleDetector().detect(text)],
                         [(k, text.index(v), text.index(v) + len(v)) for k, v in expected])

    def test_env_missing_value_or_assignment(self):
        text = "APP_PASS=\nFOO=other\nAPP_USER user_7\nAPP_LOGIN_ENABLED=true\nAPP_PASSWORD=${SECRET}\nAPP_USER=null"
        self.assertFalse({"ЛОГИН", "ПАРОЛЬ"} & {s.type for s in RuleDetector().detect(text)})

"""COOKIE: идентификатор сессии в журнале, граница пары и отличие от ID запросов. Строки вымышленные."""
import unittest

from experiments.accepted_rules.b34 import r_clean_cookie
from experiments.accepted_rules.g6 import r_cookie_fn
from experiments.accepted_rules.tc3 import r_tc3_tech_fp
from pii.contracts import Span
from pii.rules import RuleDetector


def found(text, kind="COOKIE"):
    return [text[s.start:s.end] for s in RuleDetector().detect(text) if s.type == kind]


def chain(text):
    """Находки правил, затем добор g6 и чистка b34, как в поставочной цепочке."""
    spans = [(s.start, s.end, s.type) for s in RuleDetector().detect(text)]
    spans = r_cookie_fn.apply(text, spans)
    return [text[a:b] for a, b, t in r_clean_cookie.apply(text, spans) if t == "COOKIE"]


def chain_all(text):
    """Все типы после поставочной безмодельной цепочки: правила, salary_rule_k, 65 принятых правил
    (PII_B34_ALL=1, в том числе g4.r_login, g6, tc3, b34) и финальные фильтры ролей, срока и доступа."""
    from experiments import accepted_chain, salary_rule_k
    from pii.role_filters import filter_access, filter_expiry, filter_roles
    rules, _ = accepted_chain.resolve_accepted_rules("release", ("release", "candidate"), env={"PII_B34_ALL": "1"})
    spans = salary_rule_k.apply(text, RuleDetector().detect(text))
    spans = accepted_chain.apply(text, spans, rules)
    spans = filter_access(text, filter_expiry(text, filter_roles(text, spans)))
    return sorted((text[s.start:s.end], s.type) for s in spans)


class CriticCases(unittest.TestCase):
    """Слово cookie рядом не меняет тип чужой пары; явный заголовок сохраняет cookie с буквенным значением."""

    def test_other_types_keep_their_type(self):
        self.assertEqual(chain_all("Куки отключены. Оклад: salary=150000 RUB"), [("150000 RUB", "ЗАРПЛАТА")])
        self.assertEqual(chain_all("Cookie policy declined. password=secret123"), [("secret123", "ПАРОЛЬ")])
        self.assertEqual(chain_all("INFO sessionToken=abc123456"), [("abc123456", "ТОКЕН")])
        self.assertEqual(chain_all("2026-12-20 stage=init session_key=88aa77bb66cc55dd44ee batch=7"),
                         [("88aa77bb66cc55dd44ee", "ТОКЕН")])

    def test_explicit_header_keeps_cookie(self):
        self.assertEqual(chain_all("Анкета | Cookie: session_hash=a7f3c91e2b"), [("session_hash=a7f3c91e2b", "COOKIE")])
        self.assertEqual(chain_all("Set-Cookie: user=ivanov; Path=/"), [("user=ivanov", "COOKIE")])
        self.assertEqual(chain_all("Скан | Cookie: сессия=a7f3c91e2b"), [("сессия=a7f3c91e2b", "COOKIE")])
        # OCR заменил латинскую i на кириллическую.
        self.assertEqual(chain_all("Скан | Cookie: u\u0456d=ivanov"), [("u\u0456d=ivanov", "COOKIE")])

    def test_substring_sess_or_uid_alone_is_not_session(self):
        self.assertEqual(chain_all("Assessment form: assessment_id=A73Z9052"), [])
        # Подпись «Student ID» дает ЛОГИН в принятом правиле g4, как и на fb70381.
        self.assertEqual(chain_all("Student ID | uid=ST202601"), [("ST202601", "ЛОГИН")])
        self.assertEqual(found("INFO session_timeout=3600s user_ok"), [])

    def test_token_name_only_in_explicit_cookie_header(self):
        self.assertEqual(chain_all("HTTP Cookie: jwt_token=eyJ1aWQiOjF9.sig4five; Path=/auth; HttpOnly"),
                         [("jwt_token=eyJ1aWQiOjF9.sig4five", "COOKIE")])
        self.assertEqual(found("Cookie mentioned here, token=abc123def456ghi"), [])

    def test_service_holder_only_in_header(self):
        self.assertEqual(chain_all("cookie: view_mode=session_id=ab12cd34ef56; Path=/"),
                         [("session_id=ab12cd34ef56", "COOKIE")])

    def test_holder_only_for_known_inner_cookie(self):
        self.assertEqual(chain_all("Cookie: session_id=part=12ab34"), [("session_id=part=12ab34", "COOKIE")])
        self.assertEqual(chain_all("INFO request_id=sid=ab12cd34 ok"), [])

    def test_percent_encoded_value(self):
        self.assertEqual(chain_all("INFO sid=%2FabC123"), [("sid=%2FabC123", "COOKIE")])
        self.assertEqual(found("INFO sid=%SESSION_ID% done"), [])


class CriticCasesRound2(unittest.TestCase):
    """Близкие варианты: на всех тип и границы совпадают с fb70381."""

    def test_signed_pairs_near_cookie_word_keep_type(self):
        self.assertEqual(chain_all("Куки отключены, compensation=150000 RUB"), [("150000 RUB", "ЗАРПЛАТА")])
        self.assertEqual(chain_all("Cookie policy declined, user=ivan123"), [("ivan123", "ЛОГИН")])
        self.assertEqual(chain_all("Cookie denied, API_KEY=abc123456"), [("abc123456", "ТОКЕН")])
        self.assertEqual(chain_all("No cookies, token=AB123456"), [("AB123456", "ТОКЕН")])

    def test_prose_is_not_rfc_attribute(self):
        self.assertEqual(chain_all("Form | token=ab123456; expires 2026"), [("ab123456", "ТОКЕН")])
        self.assertEqual(chain_all("Login form: user=ivanov; Domain=office"), [("ivanov", "ЛОГИН")])

    def test_identifying_names_in_header_survive(self):
        self.assertEqual(chain_all("Set-Cookie: login_session=abcdefgh; Path=/"), [("login_session=abcdefgh", "COOKIE")])
        self.assertEqual(chain_all("Set-Cookie: __Host-user_hash=aa12b34c56; Path=/; Secure"),
                         [("__Host-user_hash=aa12b34c56", "COOKIE")])
        self.assertEqual(chain_all("Скан | Cookie: сессия_логина=ab12cd34ef56"), [("сессия_логина=ab12cd34ef56", "COOKIE")])
        # OCR заменил латинскую e на кириллическую.
        self.assertEqual(chain_all("Скан | Cookie: s\u0435ssion_hash=ab12cd34ef56"),
                         [("s\u0435ssion_hash=ab12cd34ef56", "COOKIE")])
        self.assertEqual(chain_all("Скан | Cookie: «user=ivanov»"), [("user=ivanov", "COOKIE")])

    def test_uid_outside_header_keeps_login(self):
        self.assertEqual(chain_all("Student ID | uid=ST202601\nExam session: 1"), [("ST202601", "ЛОГИН")])
        self.assertEqual(chain_all("Cartography uid=ab12cd34ef"), [("ab12cd34ef", "ЛОГИН")])

    def test_token_label_before_cookie_pair_keeps_cookie(self):
        self.assertEqual(chain_all("Сохранили session_key=JSESSIONID=ab_cd12ef3gh-ij-k9."),
                         [("JSESSIONID=ab_cd12ef3gh-ij-k9", "COOKIE")])

    def test_service_parts_win_over_session(self):
        self.assertEqual(chain_all("INFO session_trace_id=a7f3c91e2b"), [])
        self.assertEqual(chain_all("INFO session_theme=darkmode2"), [])


class SessionInLog(unittest.TestCase):
    def test_session_names_in_log_are_pairs(self):
        text = ("2026-12-20 10:00:01 INFO login ok sid=a7f3c91e2b user=ivanov\n"
                "2026-12-20 10:00:02 INFO PHPSESSID=k2m9x7q4w1z8 route=/cart\n"
                "2026-12-20 10:00:03 DEBUG JSESSIONID=9F2A7C1E4B8D63A0 status=200\n"
                "2026-12-20 10:00:04 INFO ASPSESSIONIDQACRTSRS=PLMKOJNIHBGF7 ok\n")
        self.assertEqual(found(text), ["sid=a7f3c91e2b", "PHPSESSID=k2m9x7q4w1z8",
                                       "JSESSIONID=9F2A7C1E4B8D63A0", "ASPSESSIONIDQACRTSRS=PLMKOJNIHBGF7"])

    def test_dotted_and_prefixed_session_names(self):
        text = "Сервер выдал auth.sid=s9d8f7g6h5j4k3 и frontend_sid=77ab12cd34ef для клиента."
        self.assertEqual(found(text), ["auth.sid=s9d8f7g6h5j4k3", "frontend_sid=77ab12cd34ef"])
        # Точечное имя сессии не снимает чистка b34, в отличие от свойства объекта.
        self.assertEqual(chain(text), ["auth.sid=s9d8f7g6h5j4k3", "frontend_sid=77ab12cd34ef"])

    def test_request_and_trace_ids_are_not_cookie(self):
        text = ("2026-12-20 10:00:05 INFO request_id=a1b2c3d4e5f6 trace_id=0af7651916cd43dd "
                "X-Trace-Id=9c8b7a6f5e4d rid=f3e2d1c0b9a8 etag=33a64df551425fcc sha256=9f86d081884c7d65\n")
        self.assertEqual(found(text), [])

    def test_session_token_stays_token(self):
        # session_key и session_token — токены; auth_token из словаря имен cookie остается COOKIE (так размечен Д1).
        self.assertEqual(found("2026-12-20 stage=init session_key=88aa77bb66cc55dd44ee batch=7"), [])
        self.assertEqual(found("2026-12-20 stage=init session_token=88aa77bb66cc55dd44ee batch=7"), [])

    def test_numeric_unix_uid_is_not_cookie(self):
        self.assertEqual(found("audit: pid=4242 uid=1000 auid=1000 ses=3 msg=ok"), [])
        # Вне явного заголовка uid не перетипизируется: на fb70381 здесь ЛОГИН.
        self.assertEqual(found("веб-журнал: uid=a77b12c33d44 открыл корзину"), [])
        self.assertEqual(found("Set-Cookie: uid=a77b12c33d44; Path=/"), ["uid=a77b12c33d44"])


class CookieHeader(unittest.TestCase):
    def test_several_pairs_keep_only_identifying(self):
        text = "Cookie: lang=ru; ui_theme=darkmode2; sort=price_asc; PHPSESSID=abc123def456; _ga=GA1.2.345678.901234"
        self.assertEqual(found(text), ["PHPSESSID=abc123def456", "_ga=GA1.2.345678.901234"])
        self.assertEqual(chain(text), ["PHPSESSID=abc123def456", "_ga=GA1.2.345678.901234"])

    def test_set_cookie_attributes_are_not_values(self):
        text = "Set-Cookie: sessionid=9a8b7c6d5e4f3a2b; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT; SameSite=Lax; HttpOnly"
        self.assertEqual(chain(text), ["sessionid=9a8b7c6d5e4f3a2b"])

    def test_preference_cookie_with_attributes_is_dropped(self):
        text = "Set-Cookie: ui_density=compact7; Path=/; Max-Age=3600"
        self.assertEqual(chain(text), [])

    def test_holder_name_keeps_inner_pair(self):
        text = "Set-Cookie: sid=uid=a77b12c33d44ee55f66; Path=/; HttpOnly"
        self.assertEqual(found(text), ["uid=a77b12c33d44ee55f66"])
        self.assertEqual(chain(text), ["uid=a77b12c33d44ee55f66"])
        text = "Коллега передал portal_sid=JSESSIONID=q1w2e3r4t5y6u7 вчера."
        self.assertEqual(chain(text), ["JSESSIONID=q1w2e3r4t5y6u7"])

    def test_placeholder_value_is_not_cookie(self):
        text = "log_format main 'cookie: cs=$cookie_session_value_here us=$upstream_status';"
        self.assertEqual(found(text), [])

    def test_quoted_value_in_header(self):
        text = "headers = {\"Cookie\": \"_session_id=4f2a9c7e1b3d5f60; theme=dark\"}"
        self.assertEqual(chain(text), ["_session_id=4f2a9c7e1b3d5f60"])

    def test_clean_rule_drops_non_identifying_span(self):
        text = "Cookie: view_mode=grid2col; sid=abc123456789"
        p = text.index("view_mode")
        q = text.index("sid=")
        out = r_clean_cookie.apply_spans(text, [Span(p, p + len("view_mode=grid2col"), "COOKIE", .9, "t"),
                                                Span(q, len(text), "COOKIE", .9, "t")])
        self.assertEqual([text[s.start:s.end] for s in out], ["sid=abc123456789"])


if __name__ == "__main__":
    unittest.main()

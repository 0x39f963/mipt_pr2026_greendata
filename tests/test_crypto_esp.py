import hashlib
import random
import unittest

from pii.contracts import Span
from pii.pipeline import resolve
from pii.rules import RuleDetector
from pii.rules.crypto import (B58, BECH, CHECKED, SHAPED, _polymod, b58check, bech32_address,
                              eip55, find, keccak256)


def b58encode(raw: bytes) -> str:
    n = int.from_bytes(raw, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + out


def base58check(version: int, payload: bytes) -> str:
    body = bytes([version]) + payload
    return b58encode(body + hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4])


def bech32_encode(hrp: str, version: int, program: bytes) -> str:
    acc, bits, data = 0, 0, [version]
    for byte in program:
        acc = acc << 8 | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            data.append(acc >> bits & 31)
    if bits:
        data.append(acc << (5 - bits) & 31)
    const = 1 if version == 0 else 0x2BC830A3
    values = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp] + data
    poly = _polymod(values + [0] * 6) ^ const
    return hrp + "1" + "".join(BECH[d] for d in data + [poly >> 5 * (5 - i) & 31 for i in range(6)])


def eth_checksum(hex40: str) -> str:
    digest = keccak256(hex40.lower().encode()).hex()
    return "".join(c.upper() if c.isalpha() and int(h, 16) >= 8 else c.lower() for c, h in zip(hex40, digest))


def spoil(value: str, alphabet: str) -> str:
    """Меняем один знак в середине на другой знак того же алфавита."""
    i = len(value) // 2
    return value[:i] + next(c for c in alphabet if c != value[i]) + value[i + 1:]


RNG = random.Random(20261222)
BTC = base58check(0x00, RNG.randbytes(20))
P2SH = base58check(0x05, RNG.randbytes(20))
TRON = base58check(0x41, RNG.randbytes(20))
LTC = base58check(0x30, RNG.randbytes(20))
DOGE = base58check(0x1E, RNG.randbytes(20))
SEGWIT = bech32_encode("bc", 0, RNG.randbytes(20))
TAPROOT = bech32_encode("bc", 1, RNG.randbytes(32))
ETH = "0x" + eth_checksum(RNG.randbytes(20).hex())


def esp(text):
    return [(text[s.start:s.end], s.source) for s in find(text)]


class Checksums(unittest.TestCase):
    def test_known_vectors(self):
        self.assertEqual(keccak256(b"").hex(), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        # Образцы из EIP-55 и BIP-173/350.
        for value in ("5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "fB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
                      "dbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB", "D1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb"):
            self.assertTrue(eip55(value))
        self.assertFalse(eip55("5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD"))
        self.assertTrue(bech32_address("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4"))
        self.assertTrue(bech32_address("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"))
        # v0 с константой bech32m и v1 с константой bech32 не адреса.
        self.assertFalse(bech32_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh"))
        self.assertFalse(bech32_address("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd"))
        self.assertEqual(b58check("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"), "btc")

    def test_generated_networks(self):
        self.assertEqual([b58check(v) for v in (BTC, P2SH, TRON, LTC, DOGE)], ["btc", "btc", "tron", "ltc", "doge"])
        self.assertTrue(TRON.startswith("T") and LTC.startswith("L") and DOGE.startswith("D"))
        self.assertTrue(bech32_address(SEGWIT) and bech32_address(TAPROOT))


class Detection(unittest.TestCase):
    def test_checked_address_without_hint(self):
        for value in (BTC, P2SH, TRON, LTC, DOGE, SEGWIT, TAPROOT, ETH):
            with self.subTest(value=value[:4]):
                self.assertEqual(esp(f"Отправьте на {value} до пятницы"), [(value, CHECKED)])

    def test_spoiled_address_needs_hint(self):
        for value, alphabet in ((BTC, B58), (TRON, B58), (SEGWIT, BECH)):
            bad = spoil(value, alphabet)
            with self.subTest(value=value[:4]):
                self.assertEqual(esp(f"Отправьте на {bad} до пятницы"), [])
                self.assertEqual(esp(f"wallet: {bad}"), [(bad, SHAPED)])
                self.assertEqual(esp(f"адрес кошелька {bad}"), [(bad, SHAPED)])

    def test_single_case_eth_needs_hint(self):
        lower = ETH.lower()
        self.assertEqual(esp(f"Получатель {lower} подтверждён"), [])
        self.assertEqual(esp(f"USDT ERC20 на {lower}"), [(lower, SHAPED)])
        # Смешанный регистр с неверной суммой равен форме без суммы.
        bad = ETH[:-1] + ("A" if ETH[-1] != "A" else "B")
        if not eip55(bad[2:]):
            self.assertEqual(esp(f"Получатель {bad}"), [])

    def test_hashes_and_ids_are_not_wallets(self):
        h64 = "0x" + RNG.randbytes(32).hex()
        self.assertEqual(esp(f"transfer tx {h64}"), [])
        self.assertEqual(esp(f"sha256: {RNG.randbytes(32).hex()}"), [])
        sid = "0x" + RNG.randbytes(20).hex()
        # 0x-идентификатор сеанса той же длины, что адрес ETH: подсказка в строке не спасает.
        self.assertEqual(esp(f"deposit ok, session_id={sid}"), [])
        self.assertEqual(esp(f"withdraw txid: {sid}"), [])
        self.assertEqual(esp(f"trace {sid}"), [])
        # Длиннее и короче 40 hex не ETH.
        self.assertEqual(esp(f"wallet: 0x{RNG.randbytes(16).hex()}"), [])

    def test_assignment_and_id_suffix(self):
        # «to=адрес» в журнале: знак = слева не мешает; «X-Trace-Id 0x…» — идентификатор, не кошелёк.
        self.assertEqual(esp(f"INFO withdraw to={BTC} amount=3"), [(BTC, CHECKED)])
        self.assertEqual(esp(f"X-Trace-Id 0x{RNG.randbytes(20).hex()} transfer"), [])

    def test_random_like_strings_without_checksum(self):
        # hex без разных регистров и слова не похожи на base58-адрес.
        self.assertEqual(esp("wallet 1f3a9b7c5d2e4f6a8b9c1d3e5f7a9b2c"), [])
        self.assertEqual(esp("deposit 3AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), [])

    def test_url_boundary_is_address_only(self):
        text = f"https://etherscan.io/address/{ETH}"
        # Внутри ссылки обозревателя граница — только адрес; при найденном URL его скроет контейнер.
        self.assertEqual(esp(text), [(ETH, CHECKED)])
        self.assertEqual(esp(f"https://blockchair.com/bitcoin/address/{BTC}?from=x"), [(BTC, CHECKED)])
        text = f"Кошелёк: «{BTC}»."
        found = find(text)
        self.assertEqual([text[s.start:s.end] for s in found], [BTC])

    def test_table_header_gives_hint(self):
        bad = spoil(BTC, B58)
        table = f"| Transaction ID | Wallet Address | Amount |\n| --- | --- | --- |\n| 12345 | {bad} | 50 |\n"
        self.assertEqual(esp(table), [(bad, SHAPED)])
        csv = f"Transaction ID,Wallet Address,Amount\n1,{bad},5.6\n"
        self.assertEqual(esp(csv), [(bad, SHAPED)])
        lower = ETH.lower()
        # Строки JSON с запятой в конце не таблица: шапкой не становится предыдущая строка.
        record = f'{{\n  "transaction_id": "tx-1",\n  "wallet_address": "{bad}",\n  "amount": 1\n}}'
        self.assertEqual(esp(record), [(bad, SHAPED)])
        hashes = f"Tx Hash,Amount,Type\n{lower},5.6,Deposit\n"
        self.assertEqual(esp(hashes), [])

    def test_existing_wallets_kept(self):
        spans = RuleDetector().detect("Кошелёк ЮMoney 410011234567890, WebMoney Z123456789012")
        self.assertEqual(sorted(s.type for s in spans), ["ЭСП", "ЭСП"])


# Примеры критика: B — BTC с верной суммой, H — форма ETH без суммы.
B = "1LFZchdubioquSR2QbFsrrwhrtQyAFWP7P"
H = "0xabcdef12abcdef12abcdef12abcdef12abcdef12"


def typed(text):
    return [(s.type, text[s.start:s.end]) for s in RuleDetector().detect(text)]


class SignedRivals(unittest.TestCase):
    """Подписанные находки других типов криптоадрес не вытесняет: сумма подтверждает форму, не роль."""

    def test_signed_secrets_kept_whole(self):
        cases = [
            (f"Password: {B}", "ПАРОЛЬ", B),
            (f"Пароль: {B}!z9", "ПАРОЛЬ", B + "!z9"),
            (f"Bearer {H} for transfer", "ТОКЕН", H),
            (f"Перевод | pwd={H}", "ПАРОЛЬ", H),
            (f"Login,Action\n{H},Transfer", "ЛОГИН", H),
            (f"API key:\n{H}    Wallet", "ТОКЕН", H),
            ("Пароль:\n1LFZchdubioquSR2QbFsrrwhrtQ yAFWP7P    Перевод", "ПАРОЛЬ", "1LFZchdubioquSR2QbFsrrwhrtQ"),
        ]
        for text, kind, value in cases:
            with self.subTest(text=text[:20]):
                self.assertEqual(typed(text), [(kind, value)])

    def test_role_check_without_other_rules(self):
        # Сам поиск адресов не берёт значение под подписью секрета даже с верной суммой.
        for text in (f"Password: {B}", f"Bearer {H} for transfer", f"Перевод | pwd={H}",
                     f"API key:\n{H}    Wallet", f"Login,Action\n{H},Transfer"):
            with self.subTest(text=text[:20]):
                self.assertEqual(find(text), [])

    def test_hint_only_in_own_field(self):
        # Подсказка в соседнем поле той же строки не считается.
        self.assertEqual(esp(f"Перевод выполнен; {H}"), [])
        self.assertEqual(esp(f"Transfer | ref | {H}"), [])
        self.assertEqual(esp(f"Перевод выполнен. Номер {H}"), [])
        self.assertEqual(esp(f"Перевод на {H}; статус ok"), [(H, SHAPED)])

    def test_critic_regex_cases(self):
        self.assertEqual(esp(f"Вывод отчёта: {H}"), [])
        self.assertEqual(esp(f"Вывод средств: {H}"), [(H, SHAPED)])
        self.assertEqual(esp(f"Мой адрес для вывода: {H}"), [(H, SHAPED)])
        # Инициалы не конец предложения: подсказка слева остаётся в поле.
        self.assertEqual(esp(f"TRANSFER Anna P. -> {H} OK"), [(H, SHAPED)])
        self.assertEqual(esp(f"Blockchain wallet address: {H}"), [(H, SHAPED)])
        self.assertEqual(esp(f"Перевод токенов USDT на кошелёк {H}"), [(H, SHAPED)])
        self.assertEqual(esp(f"Кошелёк–{B}"), [(B, CHECKED)])
        self.assertEqual(esp(f"Wallet Address:\n{H}"), [(H, SHAPED)])
        upper = H.upper()
        self.assertEqual(esp(f"Wallet: {upper}"), [(upper, SHAPED)])
        self.assertEqual(esp(f"Ссылка:\n{upper}"), [])

    def test_weak_rule_token_replaced(self):
        # Токен правил только по форме (без подписи) уступает адресу с верной суммой.
        from pii.rules import Matches, with_wallets
        text = f"отправлено {BTC} вчера"
        m = Matches(text)
        a = text.index(BTC)
        m.add("ТОКЕН", (a, a + len(BTC)), 2)
        self.assertEqual([(s.type, s.source) for s in with_wallets(m)], [("ЭСП", CHECKED)])
        m = Matches(text)
        m.add("ТОКЕН", (a, a + len(BTC)), 4)
        self.assertEqual([(s.type, s.source) for s in with_wallets(m)], [("ТОКЕН", "label")])


class Resolution(unittest.TestCase):
    """Сведение по штатным весам: проверенный адрес 3,97, форма 2,90, модель до 2,00, подпись 4,99."""

    def test_wallet_beats_model_guess(self):
        a = 10
        wallet = Span(a, a + len(BTC), "ЭСП", .97, CHECKED)
        shaped = Span(a, a + len(BTC), "ЭСП", .9, SHAPED)
        token = Span(a, a + len(BTC) + 1, "ТОКЕН", .99, "model:fastino")
        self.assertEqual(resolve([wallet, token]), [wallet])
        self.assertEqual(resolve([shaped, token]), [shaped])
        self.assertEqual(resolve([token]), [token])

    def test_signed_password_beats_wallet(self):
        a = 10
        wallet = Span(a, a + len(BTC), "ЭСП", .97, CHECKED)
        password = Span(a, a + len(BTC) + 3, "ПАРОЛЬ", .99, "label")
        self.assertEqual(resolve([wallet, password]), [password])

    def test_url_keeps_container(self):
        wallet = Span(29, 71, "ЭСП", .97, CHECKED)
        url = Span(0, 71, "URL", .99, "label")
        self.assertEqual(resolve([url, wallet]), [url])


if __name__ == "__main__":
    unittest.main()

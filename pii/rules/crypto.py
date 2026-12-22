"""Адреса криптокошельков как ЭСП.

Контрольная сумма подтверждает форму, а не роль. Адрес с верной суммой (base58check и bech32:
случайная строка проходит с вероятностью около 2⁻³²; EIP-55: 2⁻ⁿ, n — число букв в адресе)
принимается без подсказки, если в его поле нет подписи секрета (пароль, токен, ключ, bearer).
Строка нужной формы без суммы (ETH в одном регистре, испорченный или выдуманный адрес)
принимается только при подсказке в собственном поле: ячейке, шапке её столбца, части строки
между «;», «|», табуляцией и концами предложения, или в подписи на предыдущей строке.
Слова о хешах, транзакциях, сеансах и ключах в поле снимают форму без суммы.
Находки других типов с подписью или проверкой криптоадрес не вытесняет.
"""

import hashlib
import re

from pii.contracts import Span

from .core import OTHER, SERVICE

# source "…:crypto" нужен сведению: такой ЭСП вытесняет пересекающиеся ТОКЕН и ПАРОЛЬ.
CHECKED = "check:crypto"
SHAPED = "format:crypto"

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B58_INDEX = {c: i for i, c in enumerate(B58)}
# Байт версии base58check -> сеть: BTC P2PKH/P2SH, TRON, LTC (L, M), DOGE (D).
VERSIONS = {0x00: "btc", 0x05: "btc", 0x41: "tron", 0x30: "ltc", 0x32: "ltc", 0x1E: "doge"}
BECH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH_HRP = ("bc", "ltc")

# Слева «=» — присваивание (to=…), «-» — тире после нормализации («Кошелёк–адрес»);
# справа это хвост base64 или продолжение слова, поэтому знаки границ разные.
_END = r"(?![\w+=-])"
BASE58_FORM = re.compile(rf"(?<![\w+])[13LMDT][{B58}]{{25,34}}{_END}")
BECH_FORM = re.compile(rf"(?<![\w+])(?:bc|ltc)1[{BECH}]{{11,87}}{_END}", re.I)
ETH_FORM = re.compile(r"(?<![\w+])0[xX][0-9a-fA-F]{40}(?![\w+=-])")

# «address» сам по себе подсказка только без уточнения: почта, IP, улица — не кошелёк.
HINT = re.compile(
    r"wallet|кошел[её]?\w*|(?<!e-mail )(?<!email )(?<!e-mail_)(?<!email_)(?<!\bip )(?<!\bip_)(?<!mac )(?<!mac_)"
    r"(?<!street )(?<!street_)(?<!home )(?<!mailing )(?<!postal )(?<!billing )(?<!shipping )(?<!delivery )"
    r"(?<!server )(?<!web )(?<!office )address|bitcoin|биткоин\w*|ethereum|эфир\w*|erc-?20|trc-?20|bep-?20|"
    r"tether|\b(?:btc|eth|usdt|usdc|tron|trx|ltc|doge)\b|litecoin|dogecoin|crypto(?:currenc\w*|-?wallet)?\b|"
    r"криптовалют\w*|электр\w*\.?\s*средств\w*\.?\s*плат\w*|крипто(?:кошел\w*|бирж\w*)?\b|metamask|binance|"
    # «Вывод отчёта» не кошелёк: вывод только денег или средств.
    r"withdraw\w*|deposit\w*|transfer\w*|перев[оеё]д\w*|(?:для|на) вывод\w*|вывод\w* (?:средств|денег|крипт\w*|на )", re.I)
# Хеш, транзакция, сеанс, ключ в той же части фразы перед значением: такой hex не кошелёк,
# даже через слово («хэш транзакции перевода: 0x…»).
NOT_ADDRESS = re.compile(
    r"(?<![^\W_])(?:tx|txn|txid|tx[ _-]?hash|transaction[ _-]?(?:id|hash)|hash\w*|\w*hash|sha-?\d*|md5|commit\w*|"
    r"block(?:[ _-]?(?:hash|id|number|height|no))?|nonce|signature|sig|session\w*|sess|sid|request(?:[ _-]?id)?|req(?:[ _-]?id)?|trace\w*|uuid|"
    r"digest|checksum|key|otp|ключ\w*|хеш\w*|хэш\w*|сесси\w*|(?:id|номер) запроса|подпис\w*|"
    r"код\w* подтвержд\w*)(?![^\W_])", re.I)
# Секрет в той же части фразы, даже не вплотную: «The API key I am requesting is …».
SECRET_NEAR = re.compile(
    # «kеу» с кириллическими е и у — частая подмена при OCR смешанного текста.
    r"api[ _-]?[kк][eе][yу]|access[ _-]?key|secret|token|bearer|authorization|csrf|password|passwd|pwd|"
    r"private[ _-]?key|seed|mnemonic|"
    r"парол\w*|токен(?:а|у|ом|е)?(?!\w)|секрет\w*|(?:api|приватн\w*|секретн\w*|закрыт\w*)[ -]?ключ\w*|ключ\w* (?:api|доступа)", re.I)


# Роль названа справа сразу за значением: «… is my API key», «… — мой токен», «(токен доступа)».
SECRET_RIGHT = re.compile(
    r"\s*(?:[—–:-]|\(|\bis\b|\bwas\b|это)\s*(?:(?:my|the|our|your|a|an|мой|наш|ваш|это)\s+)?"
    r"(?:\w+\s+){0,2}?(?:api[ _-]?[kк][eе][yу]|access[ _-]?(?:token|key)|token|password|passwd|secret|"
    r"private[ _-]?key|key|токен(?:а|у|ом|е)?(?!\w)|парол\w*|ключ\w*|секрет\w*)", re.I)
# Короткая подпись секрета в первой колонке предыдущей строки, двоеточие могло потеряться при OCR.
_SECRET_CAPTION = 32
# Строка-подпись над значением без двоеточия: не длиннее заголовка поля.
_CAPTION_LINE = 60


def b58check(value: str) -> str | None:
    """Сеть по байту версии, если сумма сошлась."""
    n = 0
    for c in value:
        n = n * 58 + B58_INDEX[c]
    if n.bit_length() > 200:
        return None
    raw = n.to_bytes(25, "big")
    # Ведущие единицы base58 означают нулевые байты; адрес всегда 25 байт.
    if len(value) - len(value.lstrip("1")) != len(raw) - len(raw.lstrip(b"\0")):
        return None
    if hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] != raw[-4:]:
        return None
    return VERSIONS.get(raw[0])


def _polymod(values):
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk


def bech32_address(value: str) -> bool:
    """Сегвит-адрес: v0 только bech32 с длиной программы 20 или 32 байта, v1+ только bech32m."""
    if value != value.lower() and value != value.upper():
        return False
    s = value.lower()
    hrp, _, data = s.rpartition("1")
    if hrp not in BECH_HRP or len(data) < 7 or any(c not in BECH for c in data):
        return False
    values = [BECH.index(c) for c in data]
    const = _polymod([ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp] + values)
    version, program = values[0], values[1:-6]
    if version > 16:
        return False
    if const != (1 if version == 0 else 0x2BC830A3):
        return False
    bits = len(program) * 5
    size = bits // 8
    if bits % 8 >= 5 or not 2 <= size <= 40:
        return False
    return version != 0 or size in (20, 32)


# Keccak-256 (не путать с SHA3-256 из hashlib: другое дополнение блока). Нужен только для EIP-55.
_RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
       0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
       0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
       0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
       0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_M = (1 << 64) - 1


def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & _M if n else x


def keccak256(data: bytes) -> bytes:
    rate = 136
    msg = bytearray(data) + b"\x01"
    msg += b"\0" * (-len(msg) % rate)
    msg[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(msg[off + 8 * i:off + 8 * i + 8], "little")
        for rc in _RC:
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
            a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
            a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            a[0][0] ^= rc
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


def eip55(value: str) -> bool:
    """value = 40 hex без 0x, в смешанном регистре."""
    digest = keccak256(value.lower().encode()).hex()
    return all(c.isdigit() or (c.isupper() == (int(h, 16) >= 8)) for c, h in zip(value, digest))


def _line(text, start, end):
    a = text.rfind("\n", 0, start) + 1
    b = text.find("\n", end)
    return a, len(text) if b < 0 else b


_CELL_SEP = ("|", "\t", ";", ",")


def _header_cell(text, start, end, line_start, line_end):
    """Шапка столбца, в котором стоит значение: верхняя строка того же блока таблицы или CSV.

    Значение должно занимать ячейку целиком: строка JSON с запятой в конце — не строка CSV.
    """
    row = text[line_start:line_end]
    pos = start - line_start
    for sep in _CELL_SEP:
        if row.count(sep) < (2 if sep == "|" else 1):
            continue
        index = row.count(sep, 0, pos)
        if row.split(sep)[index].strip().strip("\"'`") != text[start:end]:
            continue
        header, a = None, line_start
        for _ in range(200):  # блок длиннее 200 строк не разбираем
            if a == 0:
                break
            b = a - 1
            a = text.rfind("\n", 0, b) + 1
            prev = text[a:b]
            if prev.count(sep) != row.count(sep):
                break
            if not re.fullmatch(r"[\s|:+-]*", prev):  # разделитель шапки markdown пропускаем
                header = prev
        if header is None:
            return None
        cells = header.split(sep)
        return cells[index] if index < len(cells) else None
    return None


# Новое предложение начинается с прописной: сокращения «электр. средств. плат.» фразу не делят.
_SENTENCE_LEFT = r"[;|\t]|(?<=[^\W\d_]{2}[.!?])\s+(?=[A-ZА-ЯЁ0-9])"
_SENTENCE_RIGHT = r"[;|\t]|(?<=[^\W\d_]{2})[.!?](?:\s|$)"


def _hint(fragment):
    # Двойные пробелы («Email  address») не должны обходить уточнения address.
    return HINT.search(re.sub(r"\s+", " ", fragment))


def _field(text, start, end):
    """Собственное поле значения: часть строки до ближайших «;», «|», табуляции или конца предложения.

    Возвращает (слева, справа, шапка столбца или None, подпись секрета на прошлой строке).
    Если слева во всей строке пусто, конец предыдущей строки с двоеточием считается подписью
    («Wallet Address:\\n<адрес>»). Короткая подпись секрета в первой колонке предыдущей строки
    («Токен доступа    Операция», «Токен для входа») снимает адрес и без двоеточия.
    """
    a, b = _line(text, start, end)
    cell = _header_cell(text, start, end, a, b)
    # Конец предложения — после слова из двух букв и больше: инициалы «Anna P.» фразу не делят.
    left = re.split(_SENTENCE_LEFT, text[a:start])[-1]
    tail = text[end:b]
    # Точка сразу за адресом закрывает предложение: следующее уже не про этот адрес.
    right = "" if re.match(r"[.!?](?:\s|$)", tail) else re.split(_SENTENCE_RIGHT, tail)[0]
    secret_above = False
    if not text[a:start].strip() and a > 0:
        prev = text[text.rfind("\n", 0, a - 1) + 1:a - 1]
        alone = not text[end:b].strip()
        if prev.rstrip().endswith(":"):
            left = re.split(_SENTENCE_LEFT, prev)[-1] + " "
        elif alone and 0 < len(prev.strip()) <= _CAPTION_LINE and not re.search(r"[.!?]\s*$", prev):
            # Значение одно в строке, над ним короткая строка-подпись без двоеточия («Электронный кошелёк»).
            left = prev.strip() + " "
        first = re.split(r"\s{2,}|\t|\|", prev.strip())[0]
        secret_above = len(first) <= _SECRET_CAPTION and bool(SECRET_NEAR.search(first))
    return left, right, cell, secret_above


def _key_cell(text, start, end):
    """Ячейка слева в строке таблицы с «|», если в ней подсказка и нет хеша, сеанса или секрета."""
    a, b = _line(text, start, end)
    cells = text[a:start].split("|")
    if len(cells) < 3 or text[end:b].lstrip()[:1] != "|":
        return False
    key = cells[-2]
    return bool(_hint(key) and not NOT_ADDRESS.search(key) and not SECRET_NEAR.search(key))


def _secret_field(text, start, end):
    """Подпись пароля, токена или ключа в поле значения (слева, справа, сверху): роль не кошелёк."""
    left, right, cell, secret_above = _field(text, start, end)
    return bool(SECRET_NEAR.search(left[-48:]) or SECRET_RIGHT.match(right[:48]) or secret_above
                or (cell is not None and SECRET_NEAR.search(cell)))


def _shape_allowed(text, start, end):
    """Форма без суммы: нужна подсказка в собственном поле, подпись хеша, сеанса или ключа её снимает."""
    if _secret_field(text, start, end):
        return False
    left, right, cell, _ = _field(text, start, end)
    near = left[-48:]
    if cell is not None:
        if NOT_ADDRESS.search(cell):
            return False
        # Шапка столбца решает: соседние столбцы той же строки подсказкой не служат. Исключение —
        # таблица «поле | значение» с «|»: подпись стоит в ячейке слева («| Wallet address | <адрес> |»).
        return bool(_hint(cell) or _key_cell(text, start, end))
    # Подписи номеров заказа, версии, кода подтверждения снимают и обычные правила (core.OTHER, SERVICE).
    if NOT_ADDRESS.search(near) or OTHER.search(near) or SERVICE.search(near):
        return False
    return bool(_hint(left) or _hint(right))


def _mixed_letters(value):
    return any(c.islower() for c in value) and any(c.isupper() for c in value) and any(c.isdigit() for c in value)


def find(text: str) -> list[Span]:
    """Кандидаты ЭСП-криптоадресов. Граница — сам адрес, без кавычек и окружающего URL."""
    out = []
    for m in BASE58_FORM.finditer(text):
        value = m[0]
        if b58check(value) and not _secret_field(text, m.start(), m.end()):
            out.append(Span(m.start(), m.end(), "ЭСП", .97, CHECKED))
        # Без суммы: смешанный регистр и цифры, как у настоящего адреса, иначе это hex или слово.
        elif len(value) >= 26 and _mixed_letters(value) and _shape_allowed(text, m.start(), m.end()):
            out.append(Span(m.start(), m.end(), "ЭСП", .9, SHAPED))
    for m in BECH_FORM.finditer(text):
        if bech32_address(m[0]) and not _secret_field(text, m.start(), m.end()):
            out.append(Span(m.start(), m.end(), "ЭСП", .97, CHECKED))
        elif m[0] == m[0].lower() and len(m[0]) >= 26 and _shape_allowed(text, m.start(), m.end()):
            out.append(Span(m.start(), m.end(), "ЭСП", .9, SHAPED))
    for m in ETH_FORM.finditer(text):
        digits = m[0][2:]
        if (digits != digits.lower() and digits != digits.upper() and eip55(digits)
                and not _secret_field(text, m.start(), m.end())):
            out.append(Span(m.start(), m.end(), "ЭСП", .97, CHECKED))
        elif _shape_allowed(text, m.start(), m.end()):
            out.append(Span(m.start(), m.end(), "ЭСП", .9, SHAPED))
    return sorted(out, key=lambda s: s.start)


def is_crypto(span: Span) -> bool:
    return span.type == "ЭСП" and span.source in (CHECKED, SHAPED)


SECRETS = {"ТОКЕН", "ПАРОЛЬ"}


def must_yield(text: str, wallet: Span, other: Span) -> bool:
    """Адрес уступает ТОКЕН или ПАРОЛЬ любого источника, у которых есть буквы или цифры за его границами.

    Так адрес не перекрывает более длинный секрет и не отрезает от него часть («sk-live-<адрес>»).
    Кавычка или запятая за границей адреса частью секрета не считаются.
    """
    if other.type not in SECRETS or not (other.start < wallet.end and wallet.start < other.end):
        return False
    outside = text[other.start:wallet.start] + text[wallet.end:other.end]
    return bool(re.search(r"[^\W_]", outside))


def yield_to(text: str, spans, others=None) -> list[Span]:
    """Убираем криптоадреса, которые должны уступить находкам others (по умолчанию — тем же spans)."""
    others = spans if others is None else others
    return [s for s in spans if not (is_crypto(s) and any(o is not s and must_yield(text, s, o) for o in others))]

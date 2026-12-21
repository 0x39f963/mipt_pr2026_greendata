"""Общие условия детекции. Правила работают в координатах исходной строки."""

import re

from pii.contracts import Span
from pii.role_filters import wrong_number_role


def pattern(body: str) -> re.Pattern:
    return re.compile(r"(?<!\w)(?:" + body + r")(?!\w)", re.I)


def label(body: str, *, plain=False) -> re.Pattern:
    # Ищем подпись у правого края контекста перед значением. Разрешаем кавычки и знак номера.
    sep = r"""[\s"'«:№#=.,–—-]""" if plain else r"""[\s"'«»:№#=.,*()–—-]"""
    return re.compile(r"(?<!\w)(?:" + body + ")" + sep + r"{0,12}\Z", re.I)


# Для новых разделителей финансовые правила всегда проверяют сумму.
NEW_SEPARATORS = re.compile(r"[\u2002-\u200a\u205f\u2013\u2212]")
NORMALIZE = str.maketrans({**dict.fromkeys("\u00a0\u202f\u205f" + "".join(map(chr, range(0x2002, 0x200b))), " "),
                           **dict.fromkeys("\u2011\u2013\u2212", "-")})
KEY_SEP = r"(?:\s+|\\?_|-)"
API_KEY = rf"api{KEY_SEP}?keys?(?:\s+(?:for(?:\s+[a-z]+){{0,2}}?|used|such\s+as))?(?:\s+(?:is|was|of))?"
API_LABEL = label(API_KEY)
SMS_KEY = label("sms|смс")
# Исключения полей действуют на все типы, кроме явно разрешённого.
BLOCK_ALL, ALLOW_EMAIL, ALLOW_PHONE = 1, 2, 3
EXCEPTIONS = {"EMAIL": ALLOW_EMAIL, "ТЕЛЕФОН": ALLOW_PHONE}
UUID = pattern(r"[a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12}")
SERVICE = label(r"верси\w*(?: (?:по|программы|приложения|прошивки))?|сборк\w*|релиз\w*|v|ver|version|build|"
                r"(?:otp|sms|смс|одноразовый)(?:[ :.=–—-]{0,6}(?:код|пароль|pin|пин)(?:-код)?)?|код подтверждения")
OTHER = label(r"артикул(?: детали| товара)?|(?:номер )?(?:заказ(?:а|-наряд)?|контракт[а]?|договора?|накладн(?:ая|ой))|"
              r"штрих-?код|id|uuid|order|"
              r"(?:order|shipment|tracking)[ _-]?(?:ref|id|code|number)|трек[ -]?номер|огрнип|imei|"
              r"заявк[аи](?: на доставку)?|код (?:паллеты|товара)|serial(?:[ _-]?(?:no|number))?|"
              r"серийный (?:номер|код)(?: \w{1,20})?\)?|sku|инвентарный номер|"
              r"стс|свидетельство о регистрации(?: тс)?|каско")


SMS = re.compile(r"\s*(?:из |от |via )?(?:sms|смс)\b", re.I)
NON_BANK_CODE = re.compile(
    r"\b(?:смс|sms|otp|одноразов\w*|код подтверждения|домофон\w*|двер\w*|подъезд\w*|замк\w*|замок|"
    r"телефон(?:а|е|ный)?|смартфон\w*|сим|sim|esim|симк\w*|simcard|приложени\w*|разблокиров\w*|вход\w*|доступ\w*|переговорн\w*|"
    r"(?:видео)?конференц\w*|совещани\w*|встреч\w*|комнат\w*|meeting|room|conference|phone|device|"
    r"терминал\w*|телевизор\w*|планшет\w*|почт[аыеу]|офис\w*|"
    r"app|login|unlock|door|intercom|access|passcode|zoom|teams|сейф\w*|роутер\w*)\b", re.I)
CONFIDENCE = {1: 0.8, 2: 0.9, 3: 0.97, 4: 0.99}
# Это приоритеты для сведения. Метка check возможна и по явной подписи поля:
# она не гарантирует, что номер прошел проверку контрольной суммы.
BASIS = {1: "format", 2: "format", 3: "check", 4: "label"}


class Matches:
    """Кандидаты и запрещенные интервалы одного текста, до сведения с моделями."""

    def __init__(self, text: str):
        # Замена один к одному сохраняет смещения исходной строки.
        self.original = text
        self.text = text.translate(NORMALIZE)
        self.items: list[tuple[int, Span]] = []
        self.excluded = bytearray(len(text))
        for m in UUID.finditer(self.text):
            if not API_LABEL.search(self.left(m.start())):
                self.exclude(*m.span())

    def exclude(self, a, b, code=BLOCK_ALL):
        self.excluded[a:b] = bytes([code]) * (b-a)

    def new_separators(self, m):
        return NEW_SEPARATORS.search(self.original, m.start(), m.end())

    def left(self, start: int) -> str:
        return self.text[max(0, start - 96):start]

    def add(self, kind: str, bounds: tuple[int, int], rank: int = 2):
        a, b = bounds
        left = self.left(a)
        if a >= b or (SERVICE.search(left) and not (kind == "ТЕЛЕФОН" and SMS_KEY.search(left))):
            return
        if wrong_number_role(self.text, kind, a, b):
            return
        if kind in {"ПАРОЛЬ", "КАРТА_PIN", "КАРТА_CVV"} and SMS.match(self.text, b):
            return
        # Проверяем и исходное окружение, когда разбор таблицы или присваивания
        # передал только короткую подпись без контекста устройства.
        if kind in {"КАРТА_PIN", "КАРТА_CVV"}:
            before = re.split(r"[;|.!?\n]|(?<=\d), ", left)[-1][-48:]
            after = re.split(r"[,;|.!?\n]|\s+и\s+", self.text[b:b+48])[0]
            # Самостоятельный PIN под заголовком устройства не указывает на карту.
            if kind == "КАРТА_PIN" and re.fullmatch(r"\s*(?:пин|pin)(?:-?код)?[ :=]*", before, re.I):
                heading = left[:-len(before)].rstrip(" \t\r\n.:!?")
                title = re.split(r"[;|.!?\n]", heading)[-1]
                if len(title.split()) <= 3 and NON_BANK_CODE.search(title):
                    return
            if NON_BANK_CODE.search(before) or NON_BANK_CODE.search(after):
                return
        self.items.append((rank, Span(a, b, kind, CONFIDENCE[rank], BASIS[rank])))

    def result(self) -> list[Span]:
        # Подпись сильнее контрольной суммы, равные кандидаты сравниваем по длине.
        used = bytearray(len(self.text))
        out = []
        for _, s in sorted(self.items, key=lambda x: (-x[0], x[1].start - x[1].end)):
            first, last = self.excluded[s.start], self.excluded[s.end-1]
            if first and last:
                allowed = EXCEPTIONS.get(s.type)
                if first != allowed or last != allowed:
                    continue
            if not any(used[s.start:s.end]):
                out.append(s)
                used[s.start:s.end] = b"\1" * (s.end - s.start)
        return sorted(out, key=lambda s: s.start)

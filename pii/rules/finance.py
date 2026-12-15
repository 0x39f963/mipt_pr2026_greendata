"""Банковские реквизиты, карты и идентификаторы. Учитываем формат, подпись и контрольные цифры."""

import re

from .core import KEY_SEP, Matches, OTHER, label, pattern
from .fields import ISO_CODES


def luhn(digits):
    total = 0
    # Справа стоит контрольная цифра. По алгоритму Луна удваиваем каждую вторую от нее.
    for i, n in enumerate(reversed(digits)):
        if i % 2:
            n = 2 * n - (9 if n > 4 else 0)
        total += n
    return total % 10 == 0


def inn(digits):
    def check(weights, i):
        return sum(x*y for x, y in zip(weights, digits)) % 11 % 10 == digits[i]

    base = [2, 4, 10, 3, 5, 9, 4, 6, 8]
    if len(digits) == 10:
        return check(base, 9)
    # У ИНН физлица две контрольные цифры. Вторая проверка включает первую.
    return check([7] + base, 10) and check([3, 7] + base, 11)


def ogrn(digits):
    remainder = 0
    for digit in digits[:-1]:
        remainder = (10 * remainder + digit) % 11
    return remainder % 10 == digits[-1]


def snils(digits):
    total = sum(n * (9-i) for i, n in enumerate(digits[:9]))
    return total % 101 % 100 == 10 * digits[9] + digits[10]


def iban(value):
    # В IBAN первые четыре знака переносятся в конец, буквы заменяются числами от 10 до 35.
    return int("".join(str(int(c, 36)) for c in value[4:] + value[:4])) % 97 == 1


# Длина национальной части не зависит от пробелов в печатном представлении.
LENGTHS = {
    code: size for size, codes in {
        15: "NO", 16: "BE", 18: "DK FI NL", 19: "SI", 20: "AT EE KZ LT LU",
        21: "CH HR LV", 22: "BG DE GB IE RS", 23: "AE IL", 24: "CZ ES RO SA SE SK",
        25: "PT", 26: "IS TR", 27: "FR GR IT MC", 28: "BY CY HU PL", 29: "BR UA",
        31: "MT", 33: "RU",
    }.items() for code in codes.split()
}
IBAN_KEY = label(r"iban(?:[ _-](?:number|no|is))?|международный номер банковского сч[её]та", plain=True)
IBAN = re.compile(r"(?<!\w)[A-Za-z]{2}[0-9]{2}(?:[ -]?[A-Za-z0-9]){11,30}")
# При опечатке нельзя определять конец по национальной длине. Берём слитную
# запись или печатные группы по четыре, не поглощая слова после номера.
PRINTED_IBAN = re.compile(r"[a-zA-Z]{2}[0-9]{2}(?:(?:[ -][a-zA-Z0-9]{4}\b){2,7}"
                          r"(?:[ -][a-zA-Z0-9]{1,3}\b)?|[a-zA-Z0-9]{11,30}\b)")
ACCOUNT = pattern(r"(?:301(?:0[1239]|1[014]|2[23])|40(?:[567]0[1-7]|8(?:02|07|17|20|21|23|24|26))|42[36]0[1-7])(?:[ .-]?\d){15}")
TERM = r"(?:0[1-9]|1[0-2]) ?[/.-] ?(?:20)?\d{2}(?!\w|[./-]\d)"
PAN_SEP = r"(?: ?- ?|[ .])?"
PAN = pattern(rf"\d(?:{PAN_SEP}\d){{12}}(?:(?! {TERM}){PAN_SEP}\d){{0,6}}")
DOTTED = re.compile(r"\d{4}(?:\.\d{4}){3}")
CARD_EXT = label(rf"(?:(?:карт[аыуе]|картой|карточк\w*|pan)|card(?:{KEY_SEP}?(?:number|no))?)"
                 r"(?:\s+(?:visa|mastercard|мир|maestro|amex|jcb|unionpay))?"
                 r"(?:,?\s+(?:номер|number|no|is|was|of|ending\s+in|with(?:\s+the)?\s+number))?")
CARD = label(r"(?:номер\s+)?карт[аы]|pan|card(?:[ _-]?(?:number|no))?", plain=True)
MARKDOWN_CARD = re.compile(r"\*\*[^*\n]{1,48}\*\* *$")
MASK = re.compile(r"[*xх•][ -]?$", re.I)
MASK_AFTER = re.compile(r"[ -]?[*xх•]|[.-]\d", re.I)
ESP = label(r"к?эсп|электронн\w* средств\w* платежа|кошел[её]к|кошелька|юmoney|yoomoney|webmoney|"
            r"wallet(?:[ _-]?(?:esp|id|number))?|esp|номэс|nom[ _]?es")
WALLET = pattern(r"41001(?:[ -]?\d){6,11}|200-\d{10}|[rpzegubk]\d{12}")
TAX = label(r"(?:инн|inn)(?:(?:[ _-]| *\r?\n *)?(?:фл|юл|ип|физлица|(?:физического|юридического) лица|фирмы|организации|компании|банка|получателя|плательщика|контрагента|работодателя)|/кпп)?", plain=True)
REGISTRY = label(r"огрн|ogrn", plain=True)
PENSION_NAME = r"снилс|snils|страховой номер(?: индивидуального лицевого сч[её]та)?"
PENSION = label(r"снилс|snils", plain=True)
PENSION_NEAR = re.compile(rf"\b(?:{PENSION_NAME})\b(?:[ \t]+[^\W\d_]{{1,20}}){{0,4}}[ \t:№#=«»—-]{{1,8}}$", re.I)
PENSION_AFTER = re.compile(rf"[ \t(—-]{{1,6}}(?:{PENSION_NAME})\b", re.I)
OTHER_NUMBER = label(r"телефон|факс|полис|номер полиса|карта|инн|сч[её]т|код|паспорт|phone")
GROUPED_PENSION = re.compile(r"\d{3}([ -])\d{3}\1\d{3}[ -]\d{2}")
REGISTRY_EXT = label(r"огрн\s+(?:организации|компании)")
TAX_EXT = label(r"идентификационн\w*\s+номер\w*\s+налогоплательщика|налогов\w*\s+номер\w*|"
                r"(?:инн|inn)(?:\s*\(?(?:фл|юл|ип|(?:физ|юр)\.?\s*лица|(?:физического|юридического)\s+лица|"
                r"налогоплательщика|фирмы|организации|компании|банка|получателя|плательщика|контрагента|работодателя|"
                r"продавца|застройщика|поставщика|клиента|сотрудника|мой|наш)\)?)?")
TAX_VALUE = pattern(r"\d{10}(?:\d{2})?|\d{4}[ .-](?:\d{6}|\d{8}|\d{4}[ .-]\d{4})|"
                    r"\d{2}(?:[ .-]\d{2}){4,5}|\d{2}[ .:-]\d{2}[ .:-]\d{3}[ .:-]\d{3}[ .:-]\d{2}")
BACK = r"(?:с|на)\s+(?:оборот[ае]|обратной\s+сторон[ые])(?:\s+карты)?"
COPULA = r"(?:,?\s+(?:is|was|of|это|вот))?"
CVV = label(rf"(?:(?:cvv|cvc|csc|cid|cvn|пвк|[цс]в[вс])2?(?:{KEY_SEP}?(?:код|code|number|no))?"
            rf"(?:\s+(?:{BACK}|карты))?|security{KEY_SEP}?code|"
            r"код\s+безопасности(?:\s+карты)?(?:\s+(?:3|три)\s+цифр\w*)?|"
            rf"(?:код|(?:(?:три|3)\s+)?цифр\w*)\s+{BACK}|{BACK}\s+код){COPULA}")
PIN = label(rf"(?:(?:(?:account|card|old|new|your|my|his|her){KEY_SEP}?)?(?:pin|пин)(?:{KEY_SEP}?(?:код|code))?"
            r"(?:\s+(?:(?:(?:от|для|моей|вашей|к)\s+)?(?:банковской\s+)?карты|для\s+снятия\s+наличных"
            r"|for\s+(?:card|atm)|\(\d-digit\s+number\)))?|"
            r"(?:секретн\w*\s+(?:код|комбинац\w*)|парол\w*)\s+(?:от|для)\s+(?:(?:банковской\s+)?карты|банкомата)|"
            rf"(?:код|пароль)\s+для\s+снятия\s+(?:наличных|денег)){COPULA}")
BANK_CONTEXT = re.compile(r"\b(?:карт(?:[аыуе]|ой)|банк(?:а|е|ом)?|банковск\w*|банкомат\w*|наличных|денег|"
                          r"card|credit|debit|atm|bank(?:ing)?|account[ _-]?pin|card[ _-]?pin|cvv2?|cvc2?|pan|exp(?:iry)?)\b", re.I)
GENERIC_CODE = re.compile(r"\b(?:cid|security[ _-]?code|код\s+безопасности)\b", re.I)


def card_code(left, key, text, end):
    before = re.split(r"[;|.!?\n\t]|,\s*(?=\w+[\w ]*[:=])", left)[-1]
    after = re.split(r"[,;|.!?\n\t]", text[end:end+48])[0]
    if BANK_CONTEXT.search(before) or BANK_CONTEXT.search(after):
        return True
    if GENERIC_CODE.search(key[0]):
        return False
    # Самостоятельные поля PIN и CVV встречаются также в таблицах и SQL.
    return key.re is CVV or not re.search(r"\w", before.removesuffix(key[0]))


EXPIRY = label(r"срок(?: действия| окончания)?(?: карты)?(?: до| истекает| у не[её])?|"
               r"действует до|годна до|(?:card[ _-]?)?exp(?:iry|ires|iration)?(?:[ _-]?date)?|"
               r"(?:valid|good)(?:[ _-](?:thru|through|until))?")
EXPIRY_VALUE = pattern(r"(?<!\d[./-])" + TERM)
NON_CARD = re.compile(r"\b(?:сертификат|пропуск|договор|лицензи|приказ|полис)\w*[^;|.\n]{0,45}$", re.I)
FIELDS = [
    ("БИК", label(r"бик(?: банка)?|bik|bic"), pattern(r"[012]\d(?:[ -]?\d{2}){2}[ -]?\d{3}")),
    ("SWIFT", label(r"swift(?:[ /-]?bic|[ -]?(?:code|код))?|bic|свифт"),
     pattern(r"(?=[a-zавекмнорстух0-9]{0,10}[a-z])[a-zавекмнорстух]{6}[a-zавекмнорстух0-9]{2}(?:[a-zавекмнорстух0-9]{3})?")),
    ("ЭСП", ESP, pattern(r"[a-z]?(?:\d{3,4}-\d{6,12}|\d{8,16})")),
    ("КАРТА_CVV", CVV, pattern(r"\d{3,4}|\d(?: \d){2,3}(?! \d)")),
    ("КАРТА_PIN", PIN, pattern(r"\d{4,6}|\d(?: \d){3,5}(?! \d)")),
]


def account_kind(value):
    prefix = value[:5]
    if prefix.startswith("301"):
        return "КОРР_СЧЕТ"
    if prefix.startswith("42") or prefix in {"40817", "40820", "40823", "40824", "40826"}:
        return "СЧЕТ"
    return "РАСЧЕТНЫЙ_СЧЕТ"


def labeled_iban(text, start):
    printed = PRINTED_IBAN.match(text, start)
    if not printed or re.match(r"[\w-]", text[printed.end():printed.end()+1]):
        return
    end = printed.end()
    # В последней группе может быть код банка, но не отдельное слово.
    for group in reversed(re.split("[ -]", printed[0])):
        if not group.isalpha():
            break
        end -= len(group) + 1
    value = re.sub("[ -]", "", text[start:end])
    if (15 <= len(value) <= 34 and value[:2].upper() in ISO_CODES
            and sum(c.isdigit() for c in value[4:]) >= 4):
        return end


def detect(out: Matches):
    text = out.text
    for m in WALLET.finditer(text):
        left = out.left(m.start())
        if not (OTHER.search(left) or CARD.search(left) or MASK.search(left) or MASK_AFTER.match(text, m.end())):
            out.add("ЭСП", m.span())
    for kind, key, rx in FIELDS:
        for m in rx.finditer(text):
            left = out.left(m.start())
            match = key.search(left)
            if match and (key not in (PIN, CVV) or card_code(left, match, text, m.end())):
                out.add(kind, m.span(), 3)

    for m in ACCOUNT.finditer(text):
        out.add(account_kind(m[0]), m.span(), 2)

    for m in IBAN.finditer(text):
        value = re.sub("[ -]", "", m[0]).upper()
        size = LENGTHS.get(value[:2])
        signed = IBAN_KEY.search(out.left(m.start())) and not out.new_separators(m)
        if signed and (end := labeled_iban(text, m.start())):
            out.add("IBAN", (m.start(), end), 4)
            continue
        # Не захватываем следующее латинское слово после последней группы.
        offsets = [i for i, c in enumerate(m[0], 1) if c.isalnum()]
        for n in ([size] if size else range(len(value), 14, -1)):
            if n > len(value):
                continue
            end = m.start() + offsets[n-1]
            # В платежных сообщениях следующий реквизит с буквенным префиксом
            # бывает слит с номером. Отделяем его только после проверки mod 97.
            if re.match(r"\w", text[end:end+1]) and not (
                    size and re.match(r"[A-Z]{2}\d{2}", text[end:end+4])):
                continue
            if iban(value[:n]):
                out.add("IBAN", (m.start(), end), 3)
                break

    # Срок карты может идти сразу за номером, без своей подписи.
    card_ends = set()
    for m in PAN.finditer(text):
        left = out.left(m.start())
        labeled = CARD_EXT.search(left)
        masked = MASK.search(left) and not (labeled and MARKDOWN_CARD.search(left))
        if OTHER.search(left) or masked or MASK_AFTER.match(text, m.end()):
            continue
        digits = [int(c) for c in m[0] if c.isdecimal()]
        dotted = DOTTED.fullmatch(m[0])
        signed = (CARD.search(left) and not dotted and not out.new_separators(m)
                  and " -" not in m[0] and "- " not in m[0])
        if signed or (len(set(digits)) > 1 and luhn(digits)):
            out.add("КАРТА_PAN", m.span(), 3 if signed or labeled or dotted else 1)
            card_ends.add(m.end())

    for m in EXPIRY_VALUE.finditer(text):
        left = out.left(m.start())
        follows_pan = m.start() - (len(left) - len(left.rstrip(" ,;"))) in card_ends
        if follows_pan or (EXPIRY.search(left) and not NON_CARD.search(left)):
            out.add("КАРТА_СРОК", m.span(), 3)

    for kind, key, rx, check in [
        ("ИНН", TAX, TAX_VALUE, inn),
        ("ОГРН", REGISTRY, pattern(r"[15]\d{12}"), ogrn),
        ("СНИЛС", PENSION, pattern(r"\d{3}(?:[ .-]?\d{3}){2}[ .-]?\d{2}"), snils),
    ]:
        for m in rx.finditer(text):
            digits = [int(c) for c in m[0] if c.isdecimal()]
            left = out.left(m.start())
            signed = key.search(left)
            valid = check(digits)
            # В подписанном поле допускаем опечатку. Для некоторых разделителей
            # требуем верную сумму, чтобы не принять за реквизит случайную группу цифр.
            if kind == "СНИЛС":
                if not signed and GROUPED_PENSION.fullmatch(m[0]):
                    signed = (not (OTHER.search(left) or OTHER_NUMBER.search(left))
                              and (PENSION_NEAR.search(left) or PENSION_AFTER.match(text, m.end())))
                if out.new_separators(m):
                    signed = signed and valid
            elif kind == "ИНН":
                signed = (signed and m[0].isdecimal()) or (valid and (signed or TAX_EXT.search(left)))
            elif kind == "ОГРН":
                signed = signed or (valid and REGISTRY_EXT.search(left))
            if not any(digits):
                continue
            if signed or (valid and kind == "СНИЛС" and len(m[0]) > 11):
                name = kind
                if kind == "ИНН":
                    name = "ИНН_ФЛ" if len(digits) == 12 else "ИНН_ЮЛ"
                out.add(name, m.span(), 3 if signed else 2)

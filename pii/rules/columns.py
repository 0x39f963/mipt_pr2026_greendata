"""Контекст столбца. Не переносим неоднозначные подсказки в обычный текст."""

from collections import Counter
import re

from . import fields, finance, identity, network, organizations
from .core import NON_BANK_CODE, OTHER, SERVICE


# Служебный столбец отличается от неизвестного: даже совпадение формата
# во всех строках не превращает артикулы в идентификаторы человека.
IGNORE = "-"
LATIN_CUES = str.maketrans("асеорхуктвм", "aceopxyktbm")
SERVICE_WORD = re.compile(
    r"\b(?:заказ(?:а|у|ов)?|приказ(?:а|у|ов)?|прик|договор\w*|сумм\w*|количество|кол|артикул\w*|арт|"
    r"строк[аи]|стоимость|цена|кпп|штрихкод|сертификат\w*|полиса? каско)\b")
# Значимые слова, включая общепринятые сокращения. Проверка целых слов
# не допускает совпадения «банк» с «банковский» или «дом» с «домофон».
CUES = {
    "ИНН": "инн inn",
    "СНИЛС": "снилс snils",
    "ОГРН": "огрн ogrn",
    "БИК": "бик bik",
    "SWIFT": "swift свифт bic",
    "IBAN": "iban",
    "КАРТА_CVV": "cvv cvc cvv2 cvc2",
    "КАРТА_PIN": "pin пин",
    "ЭСП": "эсп кошелек кошелька",
    "ПТС": "птс эптс",
    "ОСАГО": "осаго",
    "VIN": "vin вин",
    "ГОСНОМЕР": "госномер госном госрегзнак",
    "ЛОГИН": "логин login username аккаунт",
    "ПАРОЛЬ": "пароль password",
    "ТОКЕН": "токен token",
    "COOKIE": "cookie cookies",
    "MAC": "mac мас",
    "IP": "ip ipv4 ipv6",
    "URL": "url сайт сайта",
    "ГЕОЛОКАЦИЯ": "геолокация координаты",
    "EMAIL": "email почта почты",
    "ТЕЛЕФОН": "тел телефон телефона моб мобильный phone",
    "ЗАРПЛАТА": "оклад оклада зарплата зарплаты зарпл",
    "ДОЛЖНОСТЬ": "должность должн должности позиция",
    "ОТРАСЛЬ": "отрасль индустрия",
    "ИНДЕКС": "индекс",
    "СТРАНА": "страна государство гражданство",
    "МЕСТОПОЛОЖЕНИЕ": "регион область обл край",
    "ГОРОД": "город гор",
    "УЛИЦА": "улица ул",
    "ДОМ_КВАРТИРА": "дом дома квартира квартиры кв корпус",
    "БАНК": "банк банка",
    "ОРГАНИЗАЦИЯ": "организация контрагент работодатель компания фирма",
}


def document(words):
    if words & {"паспорт", "паспорта", "пасп", "паспортные"}:
        return "ПАСПОРТ"
    if words & {"ву", "прав", "права", "водительское", "водительского"} or {"в", "у"} <= words:
        return "ВУ"


def tokens(value):
    value = re.sub(r"(?<=\w)[-\u00ad] +(?=\w)", "", value.casefold().replace("ё", "е"))
    # В латинских идентификаторах OCR часто перемежает два алфавита.
    return [w.translate(LATIN_CUES) if re.search("[a-z]", w) else w
            for w in re.findall(r"[^\W_]+|№", value)]


def semantic(value, parent=None):
    if len(value) > 80 or re.search(r"[:=]\s*\S", value):
        return None
    parts = tokens(value)
    words = set(parts)
    name = "".join(parts)
    if not words:
        return None
    if (SERVICE_WORD.search(" ".join(parts)) or name in {"№пп", "пп", "порядковыйномер"}
            or OTHER.fullmatch(value) or SERVICE.fullmatch(value)):
        return IGNORE
    if words & {"пин", "pin", "cvv", "cvc"} and NON_BANK_CODE.search(value):
        return IGNORE
    if words & {"рождение", "рождения", "рожд", "рожденья"}:
        if words & {"место", "мест", "город"}:
            return "МЕСТО_РОЖДЕНИЯ"
        if words & {"дата", "даты", "год", "день", "г"}:
            return "ДАТА_РОЖДЕНИЯ"
    if name in {"др", "гр", "dob"}:
        return "ДАТА_РОЖДЕНИЯ"
    if words & {"дата", "даты", "год"}:
        return IGNORE
    if "налогоплательщика" in words and words & {"номер", "№"}:
        return "ИНН"
    if "деятельности" in words and words & {"вид", "сфера"}:
        return "ОТРАСЛЬ"
    if "код" in words and words & {"подр", "подразд", "подразделения"}:
        return "ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ"
    if words & {"выдан", "выдачи", "выдавший"} and words & {"кем", "орган", "паспорт"}:
        return "ПАСПОРТ_КЕМ_ВЫДАН"
    doc = document(words) or parent
    if doc and not words & {"птс", "тс"}:
        series = bool(words & {"серия", "сер", "серии"})
        number = bool(words & {"номер", "ном", "№"})
        if series != number:
            return doc + ("_СЕРИЯ" if series else "_НОМЕР")
        if series or document(words):
            return doc
    if ("имя" in words and words & {"входа", "вход", "пользователя", "записи"}
            or words & {"учетная", "учетной"} and words & {"запись", "записи"}):
        return "ЛОГИН"
    if "ключ" in words and words & {"доступа", "api"}:
        return "ТОКЕН"
    if "фио" in words or {"ф", "и", "о"} <= words or (words & {"фамилия", "фам"} and "имя" in words):
        return "ФИО"
    if words & {"фамилия", "фам"}:
        return "ФАМИЛИЯ"
    if words & {"отчество", "отч"}:
        return "ОТЧЕСТВО"
    if words & {"счет", "счета", "сч"} or name in {"рс", "кс"}:
        if words & {"корр", "корреспондентский", "кор"} or name == "кс":
            return "КОРР_СЧЕТ"
        if words & {"расчетный", "расч"} or name == "рс":
            return "РАСЧЕТНЫЙ_СЧЕТ"
        return "СЧЕТ"
    if "полиса" in words and words & {"срок", "действия"}:
        return IGNORE
    if words & {"годна", "действительна"} or "срок" in words and words & {"карты", "действия"}:
        return "КАРТА_СРОК"
    if (words & {"гос", "государственный", "регистрационный", "рег"} and
            words & {"знак", "номер", "ном", "№"}):
        return "ГОСНОМЕР"
    if words & {"нас", "населенный"} and "пункт" in words:
        return "ГОРОД"
    if name == "зп" or words & {"заработная", "заработной"} and words & {"плата", "платы"}:
        return "ЗАРПЛАТА"
    if {"e", "mail"} <= words:
        return "EMAIL"
    for kind, keys in CUES.items():
        if not words.isdisjoint(keys.split()):
            return kind
    if words & {"карта", "карты", "pan"}:
        return "КАРТА_PAN"
    if "имя" in words:
        return "ИМЯ"


def shape(value):
    """Один голос на клетку. Не выводим дату рождения из произвольной даты."""
    s = value.replace(" ", "")
    if network.EMAIL.fullmatch(s):
        return "EMAIL"
    if network.IP.fullmatch(s) and network.valid_ip(s):
        return "IP"
    if fields.COOKIE.fullmatch(s) and fields.SESSION.fullmatch(s.split("=")[0]):
        return "COOKIE"
    if network.MAC.fullmatch(s):
        return "MAC"
    if network.URL.fullmatch(s):
        return "URL"
    if network.PHONE.fullmatch(value) and ("+" in s or "(" in s or s.count("-") >= 2):
        return "ТЕЛЕФОН"
    if finance.ACCOUNT.fullmatch(s):
        return finance.account_kind(s)
    if finance.IBAN.fullmatch(s):
        return "IBAN"
    if identity.VEHICLE.fullmatch(s):
        return "ГОСНОМЕР"
    if re.fullmatch(r"[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?", s):
        return "SWIFT"
    if re.fullmatch(r"[А-ЯЁ][а-яё-]+ [А-ЯЁ][а-яё-]+ [А-ЯЁ][а-яё]+(?:вич|вна|ична)", value):
        return "ФИО"
    if organizations.BANK.search(value):
        return "БАНК"
    if organizations.LEGAL.fullmatch(value):
        return "ОРГАНИЗАЦИЯ"
    if fields.LOGIN.fullmatch(s) and re.search(r"[a-z]", s, re.I) and re.search(r"[._]", s):
        return "ЛОГИН"
    digits = s.replace("-", "")
    if digits.isdecimal() and len(set(digits)) > 1:
        if len(digits) == 9 and digits.startswith("04"):
            return "БИК"
        if len(digits) in (10, 12) and finance.inn(list(map(int, digits))):
            return "ИНН"
        if len(digits) == 13 and digits[0] in "15" and finance.ogrn(list(map(int, digits))):
            return "ОГРН"
        if len(digits) == 11 and (finance.snils(list(map(int, digits))) or s.count("-") == 2):
            return "СНИЛС"
        if 13 <= len(digits) <= 19 and finance.luhn(list(map(int, digits))):
            return "КАРТА_PAN"


def majority(values):
    votes = Counter(map(shape, values))
    total = sum(votes.values())
    votes.pop(None, None)
    if votes:
        kind, count = votes.most_common(1)[0]
        # Нужны хотя бы два совпадения и строгое большинство, включая неопознанные строки в знаменателе.
        if count >= 2 and 2*count > total:
            return kind

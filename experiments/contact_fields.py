"""Проверка гипотез F24. Координаты соответствуют исходному тексту."""
import re

from pii.rules.core import NORMALIZE, NON_BANK_CODE, SMS
from pii.rules.network import TEL

# Пробелы внутри значения не должны склеивать строки и колонки таблицы.
_PHONE = re.compile(r"(?<![\w.+-])\+ *[0-9]{1,3}(?: +[0-9]{2,8}){2,4}(?!\w)")
_CONTACT = re.compile(
    r"\b(?:тел(?:ефон\w*)?|моб(?:ильн\w*)?|контакт\w*|факс|phone|tel|mobile|"
    r"(?:пере|по)?звон\w*|связаться|связи|ватсап|whatsapp)"
    r"(?: +(?:по|на|со|мне|мной|номеру|номер|для|связи|клиента|этот|такой|это|мой)){0,4}"
    r"""[ ".:«»'=#№—-]{0,10}\Z""", re.I,
)
_DIGIT = r"(?:н[оу]ль|один|одна|два|две|три|четыре|пять|шесть|семь|восемь|девять)"
_CODE = re.compile(rf"(?:[0-9]{{3,4}}|[0-9](?: +[0-9]){{2,3}}|{_DIGIT}(?: +{_DIGIT}){{2,3}})(?!\w)", re.I)
_MORE = re.compile(rf"(?: *[./:+-]? *\d|,\d| +{_DIGIT}\b)", re.I)
_LABEL = re.compile(
    r"\b(?:cv[cv]2?|csc|цв[вс]|св[вс]|card[ _-]+(?:security|verification)[ _-]+code|"
    r"(?:код|цифр[ыа]) +(?:на|с) +(?:оборот[ае]|обратной +сторон[ые])|"
    r"код +(?:безопасности|проверки|защиты) +(?:банковской +)?карт[ые]|"
    r"(?P<weak>код +безопасности|security +code|(?:тр[её]х|четыр[её]х)значный +код))\b", re.I,
)
_BANK = re.compile(r"\b(?:карт(?:а|ы|у|е|ой)|карточк[аиуе]|card|visa|mastercard|amex|pan)\b", re.I)
# Разрешаем только связующие слова. «CVV неизвестен, код заказа ...» разрывает связь.
_BRIDGE = re.compile(
    r"""[ "'«»:№#=_()—-]{1,10}(?:(?:код|code|безопасности|карты|карте|карточки|"""
    r"банковской|моей|этой|у|на|с|от|для|е[её]|оборот[ае]|обратной|сторон[ые]|"
    r"последние|(?:три|четыре|[34]) +цифр[ыа]|цифр[ыа]|значение|это|вот|равен|будет|такой|мой|is|was)"
    r"""[ "'«»:№#=_()—-]{1,8}){0,6}""", re.I,
)
_SUFFIX = re.compile(
    r"[-/]\w| *(?:\( *)?(?:(?:из|для|от|по) +)?"
    r"(?:смс|sms|otp|приложени\w*|подтверждени\w*|год\w*|г|руб\w*|январ\w*|феврал\w*|"
    r"март\w*|апрел\w*|ма[йя]|ию[нл]\w*|август\w*|сентябр\w*|октябр\w*|ноябр\w*|декабр\w*)\b", re.I,
)
_STOP = re.compile(r"[;|\r\n\t!?]")
_WRONG = re.compile(r"\b(?:пин|pin|паспорт\w*|заявк\w*|заказ\w*|подтверждени\w*|идентификатор|id)\b", re.I)


def _phones(text):
    for m in _PHONE.finditer(text):
        left = _STOP.split(text[max(0, m.start()-64):m.start()])[-1]
        digits = m[0].replace(" ", "")[1:]
        if not (11 <= len(digits) <= 15) or _MORE.match(text, m.end()):
            continue
        # При явной подписи защищаем и замаскированные цифры. Это не валидация реального номера.
        if TEL.search(left) or _CONTACT.search(left):
            yield m.start(), m.end(), "ТЕЛЕФОН"


def _codes(text):
    for key in _LABEL.finditer(text):
        bridge = _BRIDGE.match(text, key.end())
        if bridge is None:
            continue
        code = _CODE.match(text, bridge.end())
        if not code or _MORE.match(text, code.end()):
            continue
        if _SUFFIX.match(text, code.end()) or SMS.match(text, code.end()):
            continue
        before = _STOP.split(text[max(0, key.start()-64):key.start()])[-1]
        if key["weak"] is not None and not _BANK.search(before.rsplit(".", 1)[-1] + " " + bridge[0]):
            continue
        local = before.rsplit(",", 1)[-1] + " " + bridge[0]
        if _WRONG.search(local) or NON_BANK_CODE.search(local):
            continue
        yield code.start(), code.end(), "КАРТА_CVV"


def apply(text, existing):
    """Сохраняем все старые ответы. Оба правила работают только на свободном месте."""
    clean = text.translate(NORMALIZE)
    result = list(existing)
    for candidates in (_phones, _codes):
        for a, b, kind in candidates(clean):
            if not any(a < y and x < b for x, y, _ in result):
                result.append((a, b, kind))
    return sorted(result)

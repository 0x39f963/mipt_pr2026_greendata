"""Проверяем роль числа, когда рядом несколько возможных подписей."""

import re

from pii.rules.core import NON_BANK_CODE

# Даже верная контрольная сумма не исключает накладную или номер договора.
_OTHER_NUMBER = re.compile(
    r"\b(?:id|заказ\w*|договора?|посылк\w*|заявк\w*|номер счета|сч[её]т\w*|трек\w*|"
    r"транзакци\w*|отправлени\w*|снилс|инн|накладн\w*|пропуск\w*|билет\w*|полис\w*|"
    r"удостоверени\w*|товара?|квитанци\w*|телефон\w*|обращени\w*|плат[её]ж\w*|чека?|"
    r"акт\w*|абонент\w*|номер брони|invoice|track(?:ing)?|account|ticket|order|phone)\b"
    r'(?:[ _-]+(?:id|number|no|номер|№|код))?[.:#№=* «"-]{0,12}$', re.I
)
_CARD = re.compile(r"\b(?:карт(?:а|е|у|ой|ы)|карточк\w*|visa|мастеркард|мир|card|amex|mastercard|pan|cvc|cvv)\b", re.I)
_OTHER_PIN = re.compile(
    r"\b(?:достав\w*|курьер\w*|пункт выдачи|заказ\w*|посыл\w*|лояльност\w*|"
    r"подарочн\w*|скидочн\w*|домофон\w*|парол\w*|примеры?|образец|год[ауе]?|"
    r"delivery|courier|order|package|example|year|password)\b", re.I
)


def number_conflict(text, span):
    """Убираем только явный другой реквизит. Отсутствия слова «карта» недостаточно."""
    if span.type != "КАРТА_PAN":
        return False
    before = text[max(0, span.start - 80):span.start]
    around = text[max(0, span.start - 68):span.end + 34]
    return bool(_OTHER_NUMBER.search(before) and not _CARD.search(around))


def pin_allowed(text, vote):
    left = text[max(0, vote.start - 50):vote.start]
    right = text[vote.end:vote.end + 50]
    if re.search(r"\d[ -]?$", left) or re.match(r"[ -]?\d", right):
        return False
    nearby = left + " " + right
    return not (NON_BANK_CODE.search(nearby) or _OTHER_PIN.search(nearby))


def validate_nym(nym):
    config = nym.model.config
    index = config.label2id.get("B-PIN")
    if type(index) is not int or index < 0 or config.id2label.get(index) != "B-PIN":
        raise ValueError("Проверьте поддержку метки PIN в локальной модели Nym")

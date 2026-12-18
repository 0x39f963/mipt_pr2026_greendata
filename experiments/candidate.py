"""Проверяем роль числа, когда рядом несколько возможных подписей."""

import re

from pii.rules.core import NON_BANK_CODE, NORMALIZE

# Даже верная контрольная сумма не исключает накладную или номер договора.
_OTHER_NUMBER = re.compile(
    r"\b(?:id|заказ\w*|договора?|посылк\w*|заявк\w*|номер счета|сч[её]т\w*|трек\w*|"
    r"транзакци\w*|отправлени\w*|снилс|инн|накладн\w*|пропуск\w*|билет\w*|полис\w*|"
    r"удостоверени\w*|товара?|квитанци\w*|телефон\w*|обращени\w*|плат[её]ж\w*|чека?|"
    r"акт\w*|абонент\w*|номер брони|invoice|track(?:ing)?|account|ticket|order|phone)\b"
    r'(?:[ _-]+(?:id|number|no|номер|№|код))?[.:#№=* «"-]{0,12}$', re.I
)
_CARD = re.compile(r"\b(?:карт(?:а|е|у|ой|ы)|карточк\w*|visa|мастеркард|card|amex|mastercard|pan|cvc|cvv)\b", re.I)
_OTHER_PIN = re.compile(
    r"\b(?:достав\w*|курьер\w*|пункт выдачи|заказ\w*|посыл\w*|лояльност\w*|"
    r"подарочн\w*|скидочн\w*|домофон\w*|парол\w*|примеры?|образец|год[ауе]?|"
    r"delivery|courier|order|package|example|year|password)\b", re.I
)


def _around(text, span, before, after):
    # Соседнее предложение не должно менять смысл текущего номера.
    left = text[max(0, span.start - before):span.start].translate(NORMALIZE)
    right = text[span.end:span.end + after].translate(NORMALIZE)
    return left.replace("\t", " "), right.replace("\t", " ")


_END = re.compile(r"[!?;]|[.](?=\s)")


def number_conflict(text, span):
    """Убираем только явный другой реквизит. Отсутствия слова «карта» недостаточно."""
    if span.type != "КАРТА_PAN":
        return False
    left, right = _around(text, span, 80, 34)
    before = _END.split(left)[-1].split("\n")[-1]
    around = before + " " + _END.split(right, 1)[0].split("\n")[0]
    return bool(_OTHER_NUMBER.search(before) and not _CARD.search(around))


def pin_allowed(text, vote):
    left, right = _around(text, vote, 50, 50)
    if re.search(r"\d[ -]?$", left) or re.match(r"[ -]?\d", right):
        return False
    # Ближайшая подпись может быть на отдельной строке вопроса.
    nearby = _END.split(left)[-1] + " " + _END.split(right, 1)[0]
    if "\n" in left and re.search(r"(?:пин|pin)[ -]?(?:код)?[? :]*\n[^\n]*$", left, re.I):
        nearby = left + " " + right
    return not (NON_BANK_CODE.search(nearby) or _OTHER_PIN.search(nearby))


def validate_nym(nym):
    config = getattr(getattr(nym, "model", None), "config", None)
    if config is None or not config.label2id or not config.id2label:
        raise ValueError("Нет описания классов Nym")
    index = config.label2id.get("B-PIN")
    if type(index) is not int or index < 0 or config.id2label.get(index) != "B-PIN":
        raise ValueError("Проверьте поддержку метки PIN в локальной модели Nym")

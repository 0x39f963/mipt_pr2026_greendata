"""Проверки роли и формы значения в координатах исходного текста."""
import re

from .contracts import Span

# Граница слова, для которой подчёркивание тоже разделитель: exp_date, card_expiry.
_START = r"(?<![^\W\d_])"
_MONTH_YEAR = re.compile(r"\d{1,2}\s*[./-]\s*\d{2,4}")
_DAY_MONTH = re.compile(r"\d{1,2}(?:\.?\s+[^\W\d_]{3,9}\.?)?")
# Вплотную стоящие день или год. Хвост номера карты длиннее, три цифры справа похожи на CVV.
_DATE_LEFT = re.compile(r"\d$|(?<!\d)(?:\d{1,2}|(?:19|20)\d{2})[./-]$")
_DATE_RIGHT = re.compile(r"\d|[./-](?:\d{1,2}|\d{4})(?!\d)")
# То же через пробелы. Перед ними номер карты или другой срок датой не считаются.
_SPACED_LEFT = re.compile(r"(?<![\d/.-])\d{1,2}[ \t]*[./-][ \t]*$")
_SPACED_RIGHT = re.compile(r"[ \t]*[./-][ \t]*(?:\d{1,2}|\d{4})(?!\d)")
_EXPIRY_CUE = re.compile(
    rf"(?:{_START}(?:exp(?:iry|ires|iration)?(?:_date)?|valid[_ ]?(?:thru|until|to)|годн[аоы]|годен)|"
    rf"{_START}срок[^\n;|]{{0,40}}{_START}карт\w*|"
    rf"{_START}карт\w*[^\n;|]{{0,40}}{_START}(?:срок\w*|до(?!\w)|действ\w*)|"
    rf"{_START}ср\w*\.? ?де\w*\.? ?к\w*)[^\d\n;|]{{0,28}}$", re.I)
_OPERATION = re.compile(
    r"\b(?:операци\w*|транзакци\w*|списани\w*|зачислени\w*|дата\s+проводки|transaction|posting|posted|"
    r"purchase|card payment|withdrawal|refund)\b", re.I)
_CARD_LINE = re.compile(r"[*•xх]{2,} ?\d{4}|card", re.I)
_OTHER_ROLE = re.compile(
    rf"{_START}(?:гарант\w*|период\w*|договор\w*|предложени\w*|тариф\w*|ключ\w*|сертификат\w*|токен\w*|"
    r"лицензи\w*|кешб[эе]к\w*|балл\w*|цен[аыуе]?\b|аренд\w*|отч[её]т\w*|график\w*|соглашени\w*|полис\w*|"
    r"прав[аоы]?\b|замен\w*|сгорани\w*|резерв\w* копи|доверенност\w*|пропуск\w*|key|token|cert\w*)", re.I)


def filter_expiry(text: str, spans: list[Span]) -> list[Span]:
    """Срок карты по соседям: номер карты, своя подпись, строка операции, чужая роль.

    Нужен весь список находок, поэтому проверка идёт один раз, после объединения источников.
    Без явной причины находка остаётся.
    """
    if not any(s.type == "КАРТА_СРОК" for s in spans):
        return spans
    cards = [s for s in spans if s.type == "КАРТА_PAN"]
    dropped, used = set(), set()
    for span in sorted(spans, key=lambda s: (s.start, s.end)):
        if span.type == "КАРТА_СРОК" and not _expiry_kept(text, span, cards, used):
            dropped.add(span)
    return [s for s in spans if s not in dropped]


def _expiry_kept(text, span, cards, used) -> bool:
    value = text[span.start:span.end]
    if _DAY_MONTH.fullmatch(value):
        return False
    left = text[max(0, span.start - 70):span.start]
    right = text[span.end:span.end + 16]
    cue = bool(_EXPIRY_CUE.search(left))
    if _MONTH_YEAR.fullmatch(value) and not (cue and re.search(r"[:=]\s*$", left)):
        # Модель может отдать только первые или последние два компонента даты.
        if _DATE_LEFT.search(left) or _DATE_RIGHT.match(right):
            return False
        if not cue and _SPACED_LEFT.search(left):
            return False
        if re.search(r"\s", value) and _SPACED_RIGHT.match(right):
            return False
    if cue:
        return True
    start = text.rfind("\n", 0, span.start) + 1
    end = text.find("\n", span.end)
    line = text[start:end if end >= 0 else len(text)]
    before = [c for c in cards if start <= c.end <= span.start and span.start - c.end <= 60]
    if before:
        # В строке выписки сроком может быть только первая дата после номера.
        card = before[-1]
        if card in used:
            return False
        used.add(card)
        return True
    if _OPERATION.search(line) and _CARD_LINE.search(line):
        return False
    sentence = re.split(r"[.;!?]\s", text[max(start, span.start - 60):span.start])[-1]
    return not (any(c.isdigit() for c in value) and _OTHER_ROLE.search(sentence))


_VIN = re.compile(r"(?<!\w)[A-HJ-NPR-Za-hj-npr-z0-9]{17}(?!\w)")
_SEPARATORS = re.compile(r"[^\S\r\n]|[№#‐‑–—−-]")
_LETTERS = r"[а-яА-ЯёЁa-zA-Z]"
_DOCUMENT = {
    "ОСАГО": re.compile(rf"{_LETTERS}{{3}}\d{{10}}"),
    "ПТС": re.compile(rf"(?!00)\d{{2}}{_LETTERS}{{2}}\d{{6}}|\d{{15}}"),
}
_LICENCE = re.compile(
    r"\b(?:в/?у|водительск\w* (?:удостоверени\w*|прав\w*)|права|driver(?:'s|s)? licen[cs]e)"
    r"\b(?:\s+(?:серия|номер)){0,2}[\s:№#=-]*$", re.I)


# Номер свидетельства о регистрации совпадает по форме с бумажным ПТС.
_REGISTRATION = re.compile(
    r"(?:\bстс\b|свиде\w*\s+о\s+регистрации|\bsts\w*|registration_cert|код\w* (?:карточк\w*|архивн\w*)|card_code)"
    r"[^\n;.]{0,34}$", re.I)
_VEHICLE_PASSPORT = re.compile(r"\bптс\b[^\n]{0,14}$|паспорт\w* (?:тс|транспортн|машин)[^\n]{0,24}$", re.I)


def hex_vin(value: str) -> bool:
    compact = re.sub(r"[\s‐‑–—-]", "", value)
    return compact.lower().startswith("0x") or bool(re.fullmatch(r"[0-9a-fA-F]+", compact))


_MARK = r"""[ \t:№#="'«–—-]*$"""
_MODE = re.compile(r"\b(?:chmod(?: +-R)?|permissions?|права(?: доступа| на файл)?)\b" + _MARK, re.I)
_PARCEL = re.compile(r"\b(?:код (?:для )?получения|посылк\w*|постамат\w*)\b", re.I)
_CARD = re.compile(r"\b(?:карт[аыеу]|картой|card|visa|mastercard)\b", re.I)
_REF = r"(?:[ _-]+(?:id|ref|номер|код|no\.?))?" + _MARK
_REQUEST = re.compile(r"\b(?:обращени[еяю]|заявк[аиуе]|тикет[ау]?|ticket)" + _REF, re.I)
_TRANSACTION = re.compile(r"\b(?:референс[ау]?|операци[яиюй]|transaction|reference)" + _REF, re.I)


def wrong_number_role(text: str, kind: str, start: int, end: int) -> bool:
    """Отрицательная подпись относится только к ближайшему полю."""
    if kind not in {"ВУ_СЕРИЯ", "КАРТА_PIN", "ПАСПОРТ_НОМЕР", "ОСАГО"}:
        return False
    left = text[max(0, start - 56):start]
    if kind == "ПАСПОРТ_НОМЕР":
        return bool(_REQUEST.search(left))
    if kind == "ОСАГО":
        return bool(_TRANSACTION.search(left))
    right = text[end:end+40]
    if kind == "ВУ_СЕРИЯ":
        mode = _MODE.search(left)
        if not mode or not re.fullmatch(r"[0-7]{3,4}", text[start:end]):
            return False
        # После «права» может идти полная пара серии и номера удостоверения.
        if mode[0].lower().startswith("права"):
            if re.search(r"\b(?:водительск\w*|в/?у)\s+$", left[:mode.start()], re.I):
                return False
            if re.match(r"[ ,:№-]+(?:номер\s*)?\d{6}\b", right, re.I):
                return False
        return True
    before = re.split(r"[;|.!?\n]|\d,", left)[-1]
    after = re.split(r"[,;|.!?\n]|\s+и\s+", right, 1)[0]
    nearby = before + " " + after
    return bool(_PARCEL.search(nearby) and not _CARD.search(nearby))

# Подразделение, должность или товар слева: это не сфера деятельности организации.
_UNIT = re.compile(
    r"(?<!\w)(?:отдел\w*|служб\w*|департамент\w*|ваканси\w*:?|управлени\w*|"
    r"наименование(?: товара)?:?)\s*[«\"]?$", re.I)
_CODE = re.compile(r"\w{1,6}-\d+")
# Оплата труда рядом со значением; без неё чужие выплаты и суммы зарплатой не считаются.
_PAY = re.compile(r"оклад\w*|зарплат\w*|заработн\w*|salary|з/п|зарабатыва\w*|оплат\w* труда|\bтруда\b|ставк\w*", re.I)
_NOT_PAY = re.compile(
    r"компенсаци\w*|парковк\w*|обучени\w*|материальн\w* помощ\w*|штраф\w*|проезд\w*|аренд\w* жиль\w*|"
    r"доставк\w*|прокат\w*", re.I)
_SUM = re.compile(r"\bсумма\b", re.I)
_PERIOD = re.compile(r"мес|час|год|ежемес", re.I)


def wrong_industry(text: str, start: int, end: int) -> bool:
    """Отрасль — сфера деятельности организации, а не название отдела, вакансии или код."""
    return bool(_UNIT.search(text[max(0, start - 40):start]) or _CODE.fullmatch(text[start:end]))


def wrong_salary(text: str, start: int, end: int) -> bool:
    """Зарплата — плата за труд человека. Компенсации, штрафы и суммы услуг снимаются,
    только если рядом слева нет слов об оплате труда. Число без подписи остаётся."""
    left = text[max(0, start - 90):start].rsplit("\n", 1)[-1]
    if _PAY.search(left[-40:]):
        return False
    value = text[start:end]
    if _NOT_PAY.search(left) or _SUM.search(left) and not _PERIOD.search(value):
        return True
    return bool(re.fullmatch(r"\d{6}", value))


def _allowed(text: str, span: Span) -> bool:
    if wrong_number_role(text, span.type, span.start, span.end):
        return False
    if span.type == "ОТРАСЛЬ" and wrong_industry(text, span.start, span.end):
        return False
    if span.type == "ЗАРПЛАТА" and wrong_salary(text, span.start, span.end):
        return False
    context = span.source.split(":", 1)[0] == "context"
    if span.type == "VIN":
        value = text[span.start:span.end]
        if hex_vin(value) or text[max(0, span.start - 2):span.start].lower() == "0x":
            return False
        if context:
            match = _VIN.match(text, span.start)
            return bool(match and match.end() == span.end and any(c.isdigit() for c in value))
    if span.type == "ПТС":
        left = text[max(0, span.start - 64):span.start]
        if _LICENCE.search(left) or _REGISTRATION.search(left) and not _VEHICLE_PASSPORT.search(left):
            return False
    if context and span.type in _DOCUMENT:
        if (span.start and text[span.start - 1].isalnum()) or text[span.end:span.end+1].isalnum():
            return False
        value = _SEPARATORS.sub("", text[span.start:span.end])
        return bool(_DOCUMENT[span.type].fullmatch(value))
    return True


def _strong(span: Span) -> bool:
    return span.source.split(":", 1)[0] in {"label", "check"}


def prefer_licence(spans: list[Span], extra=()) -> list[Span]:
    """Проверяем до выбора по весу, пока видны обе трактовки одной серии.

    ПТС с подписью или проверкой уступает только такой же сильной находке ВУ, не догадке модели.
    """
    if not any(s.type == "ПТС" for s in spans):
        return spans
    licences = [s for row in (spans, extra) for s in row if s.type in {"ВУ_СЕРИЯ", "ВУ_НОМЕР"}]
    return [s for s in spans if s.type != "ПТС" or not any(
        s.start < other.end and other.start < s.end and (_strong(other) or not _strong(s))
        for other in licences)]


def filter_roles(text: str, spans: list[Span]) -> list[Span]:
    return prefer_licence([s for s in spans if _allowed(text, s)])

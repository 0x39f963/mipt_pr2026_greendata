"""Подписи таблиц и проверка содержимого одной ячейки без соседних значений."""

from datetime import date
import re

from pii.contracts import Span
from pii.labels import CLASSES
from . import fields, finance, identity, network, organizations, scan
from .columns import IGNORE, document, majority, semantic, tokens
from .core import Matches, NORMALIZE


def normalize(value):
    return re.sub(r"[\W_]+", "", value.casefold().replace("ё", "е"))


HEADERS = {normalize(name): name for name in CLASSES}
for kind, aliases in {
    "ЛОГИН": ("login", "username", "имя пользователя"),
    "ПАРОЛЬ": ("password", "пароль доступа"),
    "ТОКЕН": ("token", "api key", "ключ доступа", "токен доступа"),
    "СЧЕТ": ("личный счет", "лицевой счет", "номер счета"),
    "КОРР_СЧЕТ": ("корреспондентский счет", "к/с"),
    "РАСЧЕТНЫЙ_СЧЕТ": ("р/с",),
    "КАРТА_PAN": ("карта", "PAN", "номер карты"),
    "КАРТА_CVV": ("cvv", "cvc", "cvv2", "cvc2"),
    "КАРТА_PIN": ("pin", "пин", "пин карты", "pin карты", "пин-код"),
    "КАРТА_СРОК": ("срок карты", "срок действия", "срок действия карты"),
    "ЭСП": ("кошелёк", "эл. кошелёк", "электронный кошелек", "номер ЭСП"),
    "ИНН": ("ИНН", "ИНН организации", "ИНН физлица"),
    "ВУ_СЕРИЯ": ("серия ВУ",), "ВУ_НОМЕР": ("номер ВУ",),
    "ПАСПОРТ_СЕРИЯ": ("серия паспорта",), "ПАСПОРТ_НОМЕР": ("номер паспорта",),
    "ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ": ("код подразделения",),
    "ПАСПОРТ_КЕМ_ВЫДАН": ("кем выдан", "кем выдан паспорт", "орган выдачи"),
    "ОСАГО": ("полис ОСАГО",), "ЗАРПЛАТА": ("оклад", "заработная плата"),
    "ИНДЕКС": ("почтовый индекс",), "МЕСТОПОЛОЖЕНИЕ": ("регион", "область"),
    "ДОМ_КВАРТИРА": ("дом и квартира", "дом", "квартира"),
    "EMAIL": ("эл. почта", "электронная почта", "почта"),
    "ТЕЛЕФОН": ("номер телефона", "тел.", "phone"),
    "IP": ("ip-адрес",), "MAC": ("mac-адрес", "мас-адрес"),
    "URL": ("сайт", "адрес сайта"), "ГЕОЛОКАЦИЯ": ("координаты",),
}.items():
    HEADERS.update({normalize(name): kind for name in aliases})


def heading(value):
    if len(value) > 55 or re.search(r"[:=]\s*\S", value):
        return None
    return HEADERS.get(normalize(value))


FORM_LABELS = {
    "числомесяцигодрождения": "ДАТА_РОЖДЕНИЯ",
    "числомесяцгодрождения": "ДАТА_РОЖДЕНИЯ",
    "паспортсерия": "ПАСПОРТ_СЕРИЯ",
    "выдан": "ПАСПОРТ_КЕМ_ВЫДАН",
    "пп": IGNORE,
    "фио": "ФИО",
}


def form_heading(value):
    """Точные подписи для поиска шапки, без голосования по значениям."""
    return heading(value) or FORM_LABELS.get(normalize(value))


def approximate(value):
    # Только внутри уже найденной таблицы. Однозначная замена одной буквы OCR.
    name = normalize(value)
    if len(name) >= 5 and name.isalpha():
        kinds = {kind for key, kind in HEADERS.items() if len(key) == len(name)
                 and sum(x != y for x, y in zip(key, name)) == 1}
        if len(kinds) == 1:
            return kinds.pop()


NUMERIC = {
    "ИНДЕКС": r"[1-6]\d{5}", "ИНН_ЮЛ": r"\d{10}", "ИНН_ФЛ": r"\d{12}",
    "БИК": r"[012]\d{8}", "СНИЛС": r"\d{11}", "ОГРН": r"[15]\d{12}",
    "ПАСПОРТ_СЕРИЯ": r"\d{4}", "ВУ_СЕРИЯ": r"\d{2}(?:\d{2}|[а-яa-z]{2})",
    "ПАСПОРТ_НОМЕР": r"\d{6}", "ВУ_НОМЕР": r"\d{6}",
    "ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ": r"\d{6}",
    "КАРТА_CVV": r"\d{3,4}", "КАРТА_PIN": r"\d{4,6}", "КАРТА_PAN": r"\d{13,19}",
    "ЭСП": r"[a-zа-я]?\d{8,16}", "ТЕЛЕФОН": r"\+?\d{10,15}",
}
FORMATS = {kind: rx for kind, _, rx in finance.FIELDS + identity.FIELDS}
FORMATS.update({"КАРТА_СРОК": finance.EXPIRY_VALUE, "ГОСНОМЕР": identity.VEHICLE,
                "MAC": network.MAC, "ЛОГИН": fields.LOGIN, "ТОКЕН": fields.TOKEN})
WORDS = {"БАНК", "ОРГАНИЗАЦИЯ", "ДОЛЖНОСТЬ", "ОТРАСЛЬ", "СТРАНА", "МЕСТОПОЛОЖЕНИЕ",
         "УЛИЦА", "ГОРОД", "МЕСТО_РОЖДЕНИЯ"}
LATIN = str.maketrans("АВСЕНКМОРТХУасеорх", "ABCEHKMOPTXYaceopx")


def classify(kind, value):
    compact = value.replace(" ", "")
    number = re.sub(r"[().–—-]", "", compact)
    if kind == "EMAIL":
        compact = re.sub(r"\(собака\)|\[at\]|\(at\)|собака", "@", compact, flags=re.I)
        compact = compact.replace("точка", ".")
    if network.EMAIL.fullmatch(compact):
        return "EMAIL"
    if kind in {"ЛОГИН", "ПАРОЛЬ", "ТОКЕН"} and fields.KNOWN.fullmatch(compact):
        return "ТОКЕН"
    if kind in {"MAC", "VIN", "SWIFT", "IBAN", "ТОКЕН"}:
        compact = compact.translate(LATIN)
    if kind == "ДАТА_РОЖДЕНИЯ":
        value = re.sub(r"(?<=\d) +(?:года|г\.?)$", "", value, flags=re.I)
        if re.fullmatch(r"(?:18|19|20)\d{2}", value) and int(value) <= date.today().year:
            return kind
    if kind == "ИНН":
        kind = "ИНН_ФЛ" if len(number) == 12 else "ИНН_ЮЛ"
    if kind in NUMERIC:
        if re.fullmatch(NUMERIC[kind], number, re.I) and any(ch in "123456789" for ch in number):
            return kind
    elif kind in {"СЧЕТ", "РАСЧЕТНЫЙ_СЧЕТ", "КОРР_СЧЕТ"}:
        if finance.ACCOUNT.fullmatch(number):
            return finance.account_kind(number)
    elif kind in WORDS:
        if (re.search(r"[^\W\d_]{2}", value) and not re.search(r"[@=]|://", value)
                and not re.fullmatch(r"банк|bank", value, re.I)):
            return "БАНК" if kind == "ОРГАНИЗАЦИЯ" and organizations.BANK.search(value) else kind
    elif kind in {"ИМЯ", "ФАМИЛИЯ", "ОТЧЕСТВО"}:
        if re.fullmatch(r"[^\W\d_]+(?:[- ][^\W\d_]+)*\.?", value):
            return kind
    elif kind == "ДОМ_КВАРТИРА":
        if re.search(r"\d", value) and re.fullmatch(r"[\w., /-]+", value):
            return kind
    elif kind == "ПАСПОРТ_КЕМ_ВЫДАН":
        if identity.AUTHORITY.search(value) or (value.isupper() and len(value.split()) >= 3):
            return kind
    elif kind == "ПАРОЛЬ":
        if len(compact) >= 4 and "://" not in compact:
            return kind
    elif kind == "ТОКЕН":
        if fields.TOKEN.fullmatch(compact) or (len(compact) >= 20 and re.fullmatch(r"[\w+./~=-]+", compact)):
            return kind
    elif kind == "ЗАРПЛАТА":
        if re.search(r"\d", value) and re.search(r"руб|[₽$€]|тыс|млн|мес|rub|usd|eur|\bр\.", value, re.I):
            return kind
    elif kind == "COOKIE":
        if fields.COOKIE.fullmatch(compact):
            return kind
    elif kind == "URL":
        if network.URL.fullmatch(compact) or re.fullmatch(network.DOMAIN, compact, re.I):
            return kind
    elif kind in FORMATS and FORMATS[kind].fullmatch(compact):
        return kind

    # Для дат, IBAN, IP и координат нужен тот же контроль, что и в обычном тексте.
    # Например, одно совпадение с шаблоном еще не проверяет диапазон широты.
    # Самостоятельный формат спасает значение и при ошибке в подписи.
    if kind in {"IBAN", "IP"}:
        value = compact
    prefix = kind + ": " if kind in {"IBAN", "IP"} else "Дата рождения: " if kind == "ДАТА_РОЖДЕНИЯ" else ""
    local = Matches(prefix + value)
    scan(local)
    for s in local.result():
        if s.start == len(prefix) and s.end == len(local.text):
            return s.type


def empty(value):
    return (not any(c.isalnum() for c in value) or fields.EMPTY.fullmatch(value)
            or organizations.EMPTY.fullmatch(value)
            or re.fullmatch(r"см\.? *выше\.?|нет данных|н/д", value, re.I))


def column_types(headers, values, *, form=False):
    """Тип действует только в пределах столбца. Неясная шапка не отменяет соседей."""
    if any(re.search(r"[:=]\s*\S", h) or h.endswith(":") for h in headers):
        return
    lookup = form_heading if form else heading
    kinds = [lookup(h) or semantic(h) for h in headers]
    # Номер или дата прямо в шапке служебного поля — строка
    # реквизитов над документом. Нельзя маскировать текст под ней.
    if any(k == IGNORE and re.search(r"\d{2}", h) for h, k in zip(headers, kinds)):
        return
    # Общий документ обычно центрирован над парой «серия», «номер».
    # Распространяем только на соседнюю подпись части того же документа.
    for j, h in enumerate(headers):
        if kinds[j] or not set(tokens(h)) & {"серия", "сер", "номер", "ном", "№"}:
            continue
        for k in (j-1, j+1):
            if 0 <= k < len(headers) and (parent := document(set(tokens(headers[k])))):
                kinds[j] = semantic(h, parent)
                break
    explicit = sum(bool(k) for k in kinds)
    inferred = False
    for j, col in enumerate(values):
        if not kinds[j]:
            vote = majority(v for v in col if not empty(v))
            inferred |= vote is not None
            kinds[j] = vote or approximate(headers[j])
    if not any(k and k != IGNORE for k in kinds) and explicit < 2:
        return
    if (not inferred and sum(bool(k) for k in kinds) < 2
            and (max(map(len, values)) < 2 or any(h and not k for h, k in zip(headers, kinds)))):
        return
    return kinds


NAME = re.compile(r"[^\W\d_]+(?:-[^\W\d_]+)*\.?")
MULTIPLE = {"EMAIL", "ТЕЛЕФОН", "ЛОГИН", "IP", "MAC", "URL", "ИНН", "БИК", "СНИЛС", "ОГРН"}


def pieces(kind, value):
    """Интервалы в локальном тексте клетки, без разделителей."""
    if kind == "ФИО":
        for person in re.finditer(r"[^;|]+", value):
            names = list(NAME.finditer(value, *person.span()))
            if not 2 <= len(names) <= 3 or NAME.sub("", person[0]).strip(" ,") or empty(person[0].strip()):
                continue
            labels = ("ФАМИЛИЯ", "ИМЯ", "ОТЧЕСТВО")
            if names[0][0].endswith(".") and not names[-1][0].endswith("."):
                labels = (*labels[1:len(names)], labels[0])
            for m, label in zip(names, labels):
                yield m.start(), m.end(), label
        return
    if kind in {"ВУ", "ПАСПОРТ"}:
        match = identity.PAIR.fullmatch(value)
        if match and match["number"]:
            for key, label in (("series", "_СЕРИЯ"), ("number", "_НОМЕР")):
                if classify(kind+label, match[key]) == kind+label:
                    yield *match.span(key), kind+label
        return
    # Запятая и точка с запятой могут быть частью пути или параметров одной ссылки.
    if kind == "URL" and network.URL.fullmatch(value):
        yield 0, len(value), kind
        return
    if kind in MULTIPLE:
        for m in re.finditer(r"[^,;|]+", value):
            item = m[0].strip()
            if empty(item):
                continue
            a = m.start()+len(m[0])-len(m[0].lstrip())
            if actual := classify(kind, item):
                yield a, a+len(item), actual
        return
    if actual := classify(kind, value):
        yield 0, len(value), actual


def candidates(text, cells, spans):
    # Снимаем независимые находки только в тех ячейках, которые удалось разобрать или исключить.
    covered = bytearray(len(text))
    for kind, parts in cells:
        found = []
        if kind and kind != IGNORE:
            value = " ".join(text[a:b] for a, b in parts).translate(NORMALIZE)
            if not empty(value) and not heading(value):
                found = list(pieces(kind, value))
                if not found:
                    # Сохраняем независимые находки при неподходящей форме.
                    continue
        offset = 0
        for a, b in parts:
            covered[a:b] = b"\1" * (b-a)
            for start, end, actual in found:
                left, right = max(a, a+start-offset), min(b, a+end-offset)
                if left < right:
                    yield Span(left, right, actual, .99, "label:cell")
            offset += b-a+1
    for s in spans:
        if not any(covered[s.start:s.end]):
            yield s

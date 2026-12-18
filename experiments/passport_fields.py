"""Уточнение двух паспортных полей по уже найденным фрагментам."""
import re

BIRTH = "МЕСТО_РОЖДЕНИЯ"
ISSUER = "ПАСПОРТ_КЕМ_ВЫДАН"
GEO = {"ГОРОД", "МЕСТОПОЛОЖЕНИЕ"}
AGENCY_PARTS = GEO | {"СТРАНА", "ОРГАНИЗАЦИЯ", "РЕГИОН", ISSUER}

# «г. с. Название» встречается в анкетах с двумя указателями населённого пункта.
SETTLEMENT = r"(?i:[гскпд]\.|ст\.|клх\b|гор(?:\.|\b)|пгт\.?|рп\.|пос\.|дер\.|городе?\b|сел[ое]\b|деревн[яе]\b)"
PREFIX = re.compile(rf"(?<!\w)(?:{SETTLEMENT}[ \t]*){{1,2}}\Z")
SUFFIX = re.compile(r"[ \t]+\([А-ЯЁа-яё]{3,10}\.\)")
NAME = r"[А-ЯЁ][А-ЯЁа-яё]+(?:-(?:на-|де-)?[А-ЯЁ][А-ЯЁа-яё]+)*"
CITY = rf"(?:{SETTLEMENT}[ \t]*)?{NAME}"
REGION = rf"(?:(?i:респ\.|республике) +{NAME}|{NAME} +(?i:обл\.|област[ьи]|кра[юй]|АО))"
AGENCY = re.compile(
    r"\b(?i:(?:(?:отдел(?:ом|ением|ение)?|гу|мо|управлением?) +)?"
    r"(?:[оу]?мвд|о?у?фмс|[руг]?овд|г?увд))\b"
    rf"(?: +(?i:России|РФ))?(?: +(?i:по) +(?:{REGION}(?: +(?i:в районе) +{CITY})?"
    rf"|(?i:району) +{CITY}|{CITY})| +{SETTLEMENT} *{NAME})(?![\w-])"
)
ISSUE_KEY = re.compile(
    r"\b(?:кем[ _]выдан|орган[ _]выдачи|выдан(?:о|а)?|выдавш\w*|issued[ _]by|issuer)\b", re.I
)
PASSPORT = re.compile(r"\b(?:паспорт\w*|код[ _]подразделения|passport)\b", re.I)
BLOCK = re.compile(
    r"\b(?:адрес\w*|достав\w*|прожив\w*|регистрац\w*|пропис\w*|нахождени\w*|"
    r"субъект\w*|работ\w*|получател\w*|организац\w*|работодател\w*)\b", re.I
)
PLACE_KEY = (
    r"(?:мест[оае]|город[ае]?|пункт)[ _]+рожд(?:ени[яе]|енья|\.)|"
    r"место[ _]рожд\b|place[ _]of[ _]birth|birth[ _]?place"
)
SEPARATOR = r"""[\s"'«»()=:,—–-]{0,10}"""
PLACE_LEFT = re.compile(
    rf"\b(?:{PLACE_KEY}|родом +из|урожен(?:ец|ка)|где +родил(?:ся|ась|ись))"
    rf"(?: +(?:по паспорту|в паспорте|у меня|это|указано|записано))?{SEPARATOR}$", re.I
)
PLACE_RIGHT = re.compile(rf"^{SEPARATOR}(?:это +)?(?:мо[её] +)?(?:{PLACE_KEY})\b(?! *[:=])", re.I)
NARRATIVE = re.compile(
    rf"(?:^|[.!?;\n] *|\b(?:я|он|она|реб[её]нок) +)"
    rf"(?:родил(?:ся|ась)|рожд[её]на?)(?: +(?:я|он|она))? +в{SEPARATOR}$", re.I
)
DOB_LINK = re.compile(r"[ \t,;|—–-]{1,6}(?:в +)?", re.I)
STREET = re.compile(r"[ \t,]*(?:ул\.|улица\b|дом\b|д\. *\d|проспект\b|пер\.)", re.I)


def _issuer_context(text, start, end):
    left = text[max(0, start - 90):start]
    right = text[end:end + 45]
    # Связываем с ближайшим паспортным полем, не перенося смысл через адрес.
    near = list(ISSUE_KEY.finditer(left)) + list(PASSPORT.finditer(left))
    if near:
        gap = left[max(m.end() for m in near):]
        if len(gap) <= 65 and not BLOCK.search(gap) and not re.search(r"[.!?] +[А-ЯЁ]|[;|]", gap):
            return True
    field = re.match(rf"{SEPARATOR}(?:кем +выдан|выдан|орган +выдачи|код +подразделения|паспорт\w*)\b",
                     right, re.I)
    return field and not BLOCK.search(left[-35:])


def _birth_bounds(text, start, end, dates):
    match = PREFIX.search(text[max(0, start - 25):start])
    if match:
        start -= len(match[0])
    suffix = SUFFIX.match(text, end)
    if suffix:
        end = suffix.end()
    left = text[max(0, start - 80):start]
    right = text[end:end + 50]
    if STREET.match(right):
        return
    if PLACE_LEFT.search(left) or NARRATIVE.search(left):
        return start, end
    if not BLOCK.search(left[-35:]) and PLACE_RIGHT.match(right):
        return start, end
    # Совместное поле даты и места. Для соседства с датой требуем явный префикс.
    if re.match(SETTLEMENT, text[start:end]) and any(
        0 < start - d <= 8 and DOB_LINK.fullmatch(text[d:start]) for d in dates
    ):
        return start, end


def apply(text, existing):
    """Возвращает полную разметку с полуоткрытыми границами исходного текста."""
    result = sorted(existing)
    dates = [end for _, end, kind in result if kind == "ДАТА_РОЖДЕНИЯ"]

    def replace(start, end, kind, allowed):
        inside = [s for s in result if s[0] < end and start < s[1]]
        # Частичное пересечение или чужой класс блокируют замену целиком.
        # Не заменять отдельный регион на место рождения или учреждение без второй опоры.
        if inside and all(t == "МЕСТОПОЛОЖЕНИЕ" for _, _, t in inside):
            return
        if inside and all(start <= a < b <= end and t in allowed for a, b, t in inside):
            result[:] = [s for s in result if s not in inside]
            result.append((start, end, kind))

    for m in AGENCY.finditer(text):
        suffix = SUFFIX.match(text, m.end())
        end = suffix.end() if suffix else m.end()
        if _issuer_context(text, m.start(), end):
            replace(m.start(), end, ISSUER, AGENCY_PARTS)

    for start, end, kind in result.copy():
        if kind in GEO:
            bounds = _birth_bounds(text, start, end, dates)
            if bounds:
                replace(*bounds, BIRTH, GEO)
    return sorted(result)

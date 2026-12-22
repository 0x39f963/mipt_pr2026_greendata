"""Записи значений, которые прежние правила не узнавали.

Каждое правило проверяет и форму значения, и его роль: подпись или слова рядом.
Одной формы мало: 11 цифр бывают телефоном, 17 знаков бывают артикулом.
"""

import re
from datetime import date

from pii.role_filters import hex_vin

from .core import Matches, OTHER
from .finance import inn, snils
from .identity import MONTH, MONTH_NUMBERS
from .network import valid_angle

# Координаты в градусах, минутах и секундах с русскими полушариями: «55°45′20″ с. ш. 37°37′06″ в. д.».
_ANGLE = r"(\d{1,3}) ?° ?(\d{1,2}) ?[′'] ?(\d{1,2}(?:[.,]\d{1,8})?) ?[″\"]"
_NS = r"(?:[сю]\.? ?ш\.?|[NS])"
_EW = r"(?:[вз]\.? ?д\.?|[EW])(?![\w])"
DMS_WORDS = re.compile(rf"(?<![\w.]){_ANGLE} ?{_NS}[,;]? {{0,3}}{_ANGLE} ?{_EW}")
# Десятичные градусы со значком: «55.7558° N, 37.6173° E», «55,75° с. ш. 37,61° в. д.».
DEGREES = re.compile(rf"(?<![\w.])([+-]?\d{{1,2}}(?:[.,]\d{{1,8}})?) ?° ?{_NS}[,;]? {{0,3}}"
                     rf"([+-]?\d{{1,3}}(?:[.,]\d{{1,8}})?) ?° ?{_EW}")
# Пара параметров ссылки или строки запроса: «lat=55.75&lon=37.61». Граница — от lat до конца долготы.
LAT_LON = re.compile(r"(?<![\w])(?:lat|latitude)=([+-]?\d{1,2}\.\d{2,10})&(?:amp;)?(?:lon|lng|long|longitude)="
                     r"([+-]?\d{1,3}\.\d{2,10})(?![\w.])", re.I)

# Пара десятичных градусов в коде и JSON: до 15 знаков после точки, перенос строки после запятой,
# порядок «долгота, широта» (GeoJSON). Только при слове о координатах рядом слева.
DECIMAL_PAIR = re.compile(r"(?<![\w.])([+-]?\d{1,3}\.\d{3,15}),[ \t]*(?:\r?\n[ \t]*)?([+-]?\d{1,3}\.\d{3,15})(?![\w.%])")
GEO_CUE = re.compile(r"(?<![^\W\d_])(?:coord\w*|cent(?:er|re)|setcenter|placemark\w*|latlng|latlon|lat|lng|lon|ll|"
                     r"geocode|location|координат\w*|широт\w*|долгот\w*)(?![^\W\d_])", re.I)
# Экранные координаты: та же пара чисел в разметке и графике, единица измерения справа.
UNIT_AFTER = re.compile(r"[ \t]*(?:px|pt|em|rem|dp|vh|vw|%)(?![^\W\d_])", re.I)
GRAPHIC = re.compile(r"(?<![^\W\d_])(?:px|svg|canvas|viewbox|width|height|transform|translate|offset|pixel\w*|x|y)(?![^\W\d_])",
                     re.I)

# СНИЛС одной группой из 11 цифр или с тире в пробелах («123 - 456 - 789 01»). Без разделителей это может быть и телефон, поэтому нужны
# верная контрольная сумма и слово о пенсионном страховании в той же строке слева.
SNILS_RUN = re.compile(r"(?<![\w.,+-])(?:\d{11}|\d{3} [-–] \d{3} [-–] \d{3}(?: [-–] | )\d{2})(?![\w-]|[.,]\d)")
# Только прямые названия страхового номера. «Телефон пенсионера», «pension hotline» роли СНИЛС не задают.
PENSION_CUE = re.compile(r"(?<![^\W\d_])(?:снилс|snils|страх(?:\.|ов\w*)\s+(?:ном(?:\.|ер\w*)|свидетельств\w*)|"
                         r"pension[ _-]?(?:reg\w*|no|num\w*|id|insurance\s+(?:number|no))|"
                         r"(?:пенсионн\w*|insurance)\s+(?:номер|number|no)\w*)(?![^\W\d_])", re.I)
# Подпись другого поля между словом и значением забирает роль на себя.
PENSION_STOP = re.compile(r"(?<![^\W\d_])(?:т[еe]л\w*|tel(?:ephone)?\w*|phone\w*|mobile|моб\w*|факс|fax|call\w*|hotline|contact\w*|"
                          r"звон\w*|связ\w*|инн|inn|паспорт\w*|карт\w*|код\w*|заказ\w*|заявк\w*|договор\w*|полис\w*|"
                          r"order\w*|contract\w*|invoice\w*)(?![^\W\d_])|\d|[;|]", re.I)
# Подпись есть, а значения нет: «СНИЛС не указан, звоните …», «Insurance number: N/A, mobile: …».
NEGATION = re.compile(r"(?<![^\W\d_])(?:не\s+(?:указан\w*|заполнен\w*|известн\w*|предоставлен\w*|имеет\w*)|нет|"
                      r"отсутств\w*|n/?a|none|unknown|null|missing|not\s+(?:provided|given|known))(?![^\W\d_])|"
                      r"[:=]\s*[—–-]+\s*(?:[,\n]|\Z)", re.I)

# Дата рождения словами, с днём в кавычках или без и со словом года: «15» марта 1990 года, 7 мая 1995 г.
# Эталон включает кавычки и слово года, если они есть.
WORD_DATE = re.compile(rf"(?<![\w«])(?:«(?P<quoted>\d{{1,2}})»|(?P<day>\d{{1,2}}))\s+(?P<month>{MONTH})\s+(?P<year>\d{{4}})"
                       r"(?: {1,2}(?:года|г\.)| {1,2}г(?![\w.]))?(?![\w])", re.I)
# Слово о рождении в своей строке слева. Между ним и датой нет другой даты, числа или поля выдачи.
BIRTH_CUE = re.compile(r"(?<![^\W\d_])(?:рождени\w*|рожд[её]н\w*|родил(?:ся|ась|ись|а|и)?(?![^\W\d_])|родивш\w*|birth(?:[ _-]?(?:date|dt)|day(?![ \t]+(?:party|cake|celebrat\w*|gift\w*)))?(?![^\W\d_])|born|dob|д\.\s?р\.)", re.I)
BIRTH_STOP = re.compile(r"\d|[;|?]|(?<![^\W\d_])(?:выда\w*|регистрац\w*|issue\w*|заключ\w*|подпис\w*|смерт\w*|"
                        r"паспорт\w*|получ\w*|постановк\w*|отношени\w*|кроме|expir\w*|valid\w*|срок\w*|действ\w*|"
                        r"certificate|свидетельств\w*)", re.I)

# VIN по форме: 17 знаков без I, O, Q, заглавные латинские буквы и цифры вперемешку, не шестнадцатеричный ID.
VIN_FORM = re.compile(r"(?<![\w-])(?=[A-Z0-9]*\d[A-Z0-9]*\d)(?=[A-Z0-9]*[A-Z][A-Z0-9]*[A-Z][A-Z0-9]*[A-Z])"
                      r"[A-HJ-NPR-Z0-9]{17}(?![\w-])")
# Роль значения задаёт ближайшая подпись: VIN или слова о машине. Артикул, деталь, узел, код
# позиции забирают роль на себя: такой же 17-значный шифр бывает у запчасти.
VIN_KEY = re.compile(r"(?<![^\W\d_])(?:(?:vin|вин|vni|вни)(?:[ _-]?(?:code|код\w*|номер\w*|number|no))?|вн-код|vehicle[\s_]+identification|идентификационн\w*\s+номер\w*\s+(?:тс|кузова|"
                     r"транспортн\w*|автомобил\w*)|идентификатор\w*\s+(?:кузова|автомобил\w*|тс|транспортн\w*))(?![^\W\d_])", re.I)
VIN_CUE = re.compile(r"(?<![^\W\d_])(?:vehicle\w*|машин(?:а|ы|е|у|ой|ою|ам|ами|ах)?|автомобил\w*|авто|транспортн\w*\s+средств\w*|кузов\w*|шасси|"
                     r"фургон\w*|тягач\w*|прицеп\w*|полуприцеп\w*|грузовик\w*|truck\w*|car|fleet\s+unit\w*)(?![^\W\d_])", re.I)
PART_CUE = re.compile(r"(?<![^\W\d_])(?:артикул\w*|ариткул\w*|арт\.|sku|part\w*|детал\w*|запчаст\w*|узл\w*|узел|"
                      r"позици\w*|каталожн\w*|шифр\w*|наклейк\w*|коробк\w*|бирк\w*|упаковк\w*|article|item|"
                      r"код|code|товар\w*|номенклатур\w*|серийн\w*|serial|заказ\w*|order\w*|накладн\w*)(?![^\W\d_])", re.I)
TABLE_RULE = re.compile(r"[\s|:+-]*")


def _cell_bounds(line, sep):
    """Границы ячеек строки (относительно её начала). Кавычки CSV не делят ячейку."""
    out, start, quote = [], 0, None
    for i, c in enumerate(line):
        if quote:
            quote = None if c == quote else quote
        elif c in "\"'" and sep != "|" and not line[start:i].strip():
            quote = c
        elif c == sep:
            out.append((start, i))
            start = i + 1
    out.append((start, len(line)))
    if sep == "|":
        out = [x for k, x in enumerate(out) if line[x[0]:x[1]].strip() or 0 < k < len(out) - 1]
    return out


def _cell(line, bounds):
    return line[bounds[0]:bounds[1]].strip().strip("\"'").strip()


def table_header(text, start, end, *, depth=200):
    """Шапка столбца и подпись строки для значения в ячейке таблицы или CSV, иначе None.

    Столбец определяется по позиции значения в строке, а не по совпадению текста ячейки.
    """
    a = text.rfind("\n", 0, start) + 1
    b = text.find("\n", end)
    b = len(text) if b < 0 else b
    line = text[a:b]
    value = text[start:end]
    for sep in ("|", ";", "\t", ","):
        if sep not in line:
            continue
        bounds = _cell_bounds(line, sep)
        if len(bounds) < 2:
            continue
        col = next((k for k, (x, y) in enumerate(bounds) if x <= start - a and end - a <= y), None)
        if col is None or _cell(line, bounds[col]) != value:
            continue
        top, pos = None, a
        for _ in range(depth):
            if pos == 0:
                break
            above = text.rfind("\n", 0, pos - 1) + 1
            row = text[above:pos - 1]
            if not row.strip() or sep not in row or len(_cell_bounds(row, sep)) < len(bounds):
                break
            if not TABLE_RULE.fullmatch(row):
                top = row
            pos = above
        if top is None:
            return None
        head = _cell_bounds(top, sep)
        header = _cell(top, head[col]) if col < len(head) else ""
        return header, (_cell(line, bounds[0]) if col else "")
    return None


def vin_role(text, start, end):
    """VIN по шапке столбца, по подписи строки или по последней подсказке слева."""
    table = table_header(text, start, end)
    if table:
        return any(VIN_KEY.search(cell) and not NEGATION.search(cell) for cell in table)
    a = text.rfind("\n", 0, start) + 1
    left = text[max(a, start - 160):start]
    if not left.strip(" \t\"'«:=-—–"):
        # Значение на своей строке: подпись в строке выше.
        left = text[max(0, text.rfind("\n", 0, max(0, a - 1)) + 1, a - 160):start]
    keys = [(m.end(), "vin") for m in VIN_KEY.finditer(left)] + [(m.end(), "car") for m in VIN_CUE.finditer(left)]
    parts = [m.end() for m in PART_CUE.finditer(left)]
    if not keys:
        return False
    last_key = max(keys)
    if NEGATION.search(left[last_key[0]:]):
        return False
    if parts and max(parts) > last_key[0]:
        return False
    return last_key[1] == "vin" or not parts


# ИНН с подписью, которую общее правило не принимало: «ИНН перевозчика», «ИНН ю/л», «TIN», «налоговый номер».
TAX_CUE = re.compile(r"(?<![^\W\d_])(?:инн|и\.\s?н\.\s?н\.?|inn|tin|tax[ _-]?id(?:entifier|entification)?\w*|"
                     r"tax\s+identifi\w+(?:\s+number)?|taxpayer\s+id\w*|налогов\w*\s+номер\w*|"
                     r"идентификатор\w*\s+налогоплательщик\w*)(?![^\W\d_])", re.I)
TAX_STOP = re.compile(r"\d|[;|]|(?<![^\W\d_])(?:кпп|kpp|огрн|ogrn|бик|bic|снилс|snils|паспорт\w*|"
                      r"passport|т[еe]л\w*|phone|окпо|оквэд|заказ\w*|order\w*|contract\w*|invoice\w*|договор\w*|"
                      r"сч[её]т\w*-фактур\w*|сч[её]т\w*\s+на\s+оплат\w*)(?![^\W\d_])", re.I)
TAX_VALUE = re.compile(r"(?<![\w.,+-])\d{10}(?:\d{2})?(?![\w-]|[.,]\d)")


def _line_left(text, start, size):
    """Слева в пределах size знаков, не дальше одной предыдущей строки (подпись над значением)."""
    left = text[max(0, start - size):start]
    parts = left.split("\n")
    return "\n".join(parts[-2:]) if len(parts) > 2 else left


# Разделитель ячейки или поля вплотную перед значением не мешает: «СНИЛС | 123…», «дата_рождения;«15»…».
CELL_TAIL = re.compile(r"[\s;|:=,—–-]*\Z")


# Конец предложения между подписью и значением: «Родился в Анапе. Дата: …» — дата уже другого поля.
SENTENCE_END = re.compile(r"(?<=[^\W\d_]{3})[.!?…]\s+(?:[А-ЯЁA-Z—–-]|[^\W\d_]+(?:[ _][^\W\d_]+)?\s*:)")


def _cue_before(text, start, end, cue, stop, size):
    """Подпись в шапке столбца или подписи строки таблицы, иначе в той же строке слева
    или в строке выше, если значение начинает строку. Роль столбца окончательна:
    под шапкой «Телефон» подпись соседнего столбца не ищется."""
    table = table_header(text, start, end)
    if table:
        header, row = table
        if cue.search(header) and not NEGATION.search(header):
            return True
        return bool(cue.search(row) and not (stop.search(header) or NEGATION.search(row)))
    line = text.rfind("\n", 0, start) + 1
    left = text[max(line, start - size):start]
    if not left.strip(" \t\"'«|:=—–-*") and line:
        above = text.rfind("\n", 0, line - 1) + 1
        left = text[max(above, start - size):start]
    found = list(cue.finditer(left))
    if not found:
        return False
    gap = left[found[-1].end():]
    if NEGATION.search(gap):
        return False
    gap = gap[:CELL_TAIL.search(gap).start()]
    return not (stop.search(gap) or SENTENCE_END.search(gap))


def _valid_word_date(m):
    try:
        return 1800 <= int(m["year"]) and date(int(m["year"]), MONTH_NUMBERS[m["month"].casefold()],
                                                int(m["quoted"] or m["day"])) <= date.today()
    except (ValueError, KeyError):
        return False


def coordinates(out: Matches):
    text = out.text
    for m in DMS_WORDS.finditer(text):
        if valid_angle(m[1], m[2], m[3].replace(",", "."), 90) and valid_angle(m[4], m[5], m[6].replace(",", "."), 180):
            out.add("ГЕОЛОКАЦИЯ", m.span(), 3)
    for m in DECIMAL_PAIR.finditer(text):
        a, b = sorted(abs(float(v)) for v in m.groups())
        window = _line_left(text, m.start(), 48)
        if (a <= 90 and b <= 180 and a + b > 0 and GEO_CUE.search(window)
                and not GRAPHIC.search(window) and not UNIT_AFTER.match(text, m.end())):
            out.add("ГЕОЛОКАЦИЯ", m.span(), 3)
    for rx in (DEGREES, LAT_LON):
        for m in rx.finditer(text):
            lat, lon = (abs(float(v.replace(",", "."))) for v in m.groups())
            if lat <= 90 and lon <= 180:
                out.add("ГЕОЛОКАЦИЯ", m.span(), 3)


def pension_numbers(out: Matches):
    text = out.text
    for m in SNILS_RUN.finditer(text):
        digits = [int(c) for c in m[0] if c.isdecimal()]
        if len(set(digits)) < 3 or not snils(digits):
            continue
        if _cue_before(text, m.start(), m.end(), PENSION_CUE, PENSION_STOP, 96):
            out.add("СНИЛС", m.span(), 3)


def word_birth_dates(out: Matches):
    text = out.text
    for m in WORD_DATE.finditer(text):
        if _valid_word_date(m) and _cue_before(text, m.start(), m.end(), BIRTH_CUE, BIRTH_STOP, 96):
            out.add("ДАТА_РОЖДЕНИЯ", m.span(), 3)


def vins(out: Matches):
    text = out.text
    for m in VIN_FORM.finditer(text):
        if hex_vin(m[0]) or text[max(0, m.start() - 2):m.start()].lower() == "0x":
            continue
        if OTHER.search(out.left(m.start())):
            continue
        if vin_role(text, m.start(), m.end()):
            out.add("VIN", m.span(), 3)


def tax_numbers(out: Matches):
    text = out.text
    for m in TAX_VALUE.finditer(text):
        digits = [int(c) for c in m[0]]
        if len(set(digits)) < 3 or not inn(digits) or OTHER.search(out.left(m.start())):
            continue
        if _cue_before(text, m.start(), m.end(), TAX_CUE, TAX_STOP, 96):
            out.add("ИНН_ФЛ" if len(digits) == 12 else "ИНН_ЮЛ", m.span(), 3)


def candidates(out: Matches):
    coordinates(out)
    pension_numbers(out)
    word_birth_dates(out)
    vins(out)
    tax_numbers(out)


def extend(matches: Matches, found):
    """Добавляет новые записи только на свободное место.

    Находку прежних правил новая запись не перетипизирует и не снимает. Допускается лишь
    расширение той же находки того же типа (дата рождения вместе с «г.»).
    """
    extra = Matches(matches.original)
    extra.excluded = matches.excluded
    candidates(extra)
    result = list(found)
    for _, s in sorted(extra.items, key=lambda x: (x[1].start - x[1].end, x[1].start)):
        first, last = matches.excluded[s.start], matches.excluded[s.end - 1]
        if first and last:
            continue
        over = [f for f in result if f.start < s.end and s.start < f.end]
        if over:
            # Расширять можно одну прежнюю находку того же типа и только строго шире.
            # Совпавший интервал остаётся прежним вместе с источником и уверенностью.
            if len(over) > 1:
                continue
            f = over[0]
            if f.type != s.type or not (s.start <= f.start and f.end <= s.end) or (s.start, s.end) == (f.start, f.end):
                continue
        result = [f for f in result if f not in over] + [s]
    return sorted(result, key=lambda x: x.start)

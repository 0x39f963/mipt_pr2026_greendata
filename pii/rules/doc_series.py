"""Серия и номер ВУ и паспорта по отдельной подписи.

Значение получает тип, только если рядом есть и роль (серия или номер), и вид
документа. Роль берётся из ближайшей подписи: слева в строке, на строке выше,
в ключе записи (`series=`, `"permit_number":`), в соседней ячейке или в шапке
столбца таблицы. Вид документа ищется сначала в самой подписи, затем в той же
строке, в ключе-родителе JSON, в шапке и в нескольких строках выше. Номер
обращения, заказа или бланка с той же формой цифр отсекается словами подписи.
"""

import re
from bisect import bisect_right

from .core import Matches

# Серия: четыре цифры, можно с пробелом посередине. Номер: шесть цифр.
# Пара «серия номер» в одном значении остаётся правилу полной подписи.
SERIES_VALUE = re.compile(r"(?<![\w.,/-])(?<!\d:)(?!00)\d{2} ?\d{2}(?![\w/]|[.,:-]\d| ?\d)")
NUMBER_VALUE = re.compile(r"(?<![\w.,/-])(?<!\d:)(?<!\d )(?!000000)\d{6}(?![\w/]|[.,:-]\d|[ \t]+\d)")

# Роль значения. Короткие латинские сокращения считаются ролью только рядом
# со словом документа («DL s.», «Pasp. no.», «Lic. no.»).
ROLE = re.compile(r"(?<![\w/])(?:(?P<series>сери[яиюей]|сер|series|ser|s)|"
                  r"(?P<number>номер(?:а|ом|у)?|ном|нмр|number|num|nmr|no|nr|n)|(?P<sign>№))(?!\w)")
SHORT = {"s", "n", "no", "nr"}
LICENSE = re.compile(r"(?<![\w/])(?:в/?у|водит\w*|вод|удостовер(?!\w*\s+личност|яющ)\w*|удост|уд|"
                     r"driv(?:er\w*|ing)|licen[cs]e\w*|lic|permit\w*|dl|прав[оа]\s+(?:на\s+)?управлени\w*)(?!\w)")
# «Права» бывают и в заголовке «Права и обязанности»: слово считаем только в своей строке.
RIGHTS = re.compile(r"(?<!\w)прав[а]?(?!\w)")
PASSPORT = re.compile(r"(?<![\w/])(?:пасп\w*|passp(?:ort\w*)?|pasp|"
                      r"(?:документ\w*,?\s+)?удостоверя\w*\s+личност\w*|(?:удостоверени|подтвержд)\w*\s+личност\w*)(?!\w)")
# Чужой документ со своей серией и номером: перебивает вид документа и в контексте.
OTHER_DOC = re.compile(r"(?<!\w)(?:паспорт\w*\s+(?:тс|транспорт\w*)|vehicle\s+passport|э?птс|pts|стс|sts|"
                       r"свидетельств\w*|осаго|osago|полис\w*|policy|сертификат\w*|certificat\w*|диплом\w*|"
                       r"пропуск\w*|снилс|инн|огрн|plates?|госномер\w*|номерн\w*\s+знак\w*|"
                       r"(?:work|residence|building|parking|entry|access|fishing|hunting)\s+permit\w*|"
                       r"паспорт\w*\s+(?:изделия|оборудования|товара|прибора|объекта|безопасности|качества|здания|сделки|"
                       r"проекта|продукции|устройства|системы|участка|техники)|техн\w*\.?\s*паспорт\w*|"
                       r"(?:product|equipment|device|technical)\s+passport\w*|разрешени\w*\s+на\s+\w+|"
                       r"(?:служебн|пенсионн|ветеранск|военн|депутатск|адвокатск|пожарн|охотнич|рыболов)\w*\s+удостоверени\w*|"
                       r"удостоверени\w*\s+(?:ветерана|многодетн\w*|инвалид\w*|сотрудника|участника|о\s+\w+))(?!\w)")
# Чужая роль числа рядом с самой подписью.
OTHER_ROLE = re.compile(r"(?<!\w)(?:заказ\w*|order\w*|обращени\w*|обращ|заявк\w*|ticket\w*|appeal\w*|case|"
                        r"invoice\w*|сч[её]т\w*|накладн\w*|табельн\w*|инвентарн\w*|договор\w*|contract\w*|"
                        r"телефон\w*|phone|карт[аыу]?|card\w*|бланк\w*|form|лист(?:ок|ка|а|е)?|акт(?:а|е|ом|у|ы)?|приказ\w*|трек\w*|"
                        r"tracking|ref\w*|реф\w*|артикул\w*|sku|serial\w*|серийн\w*|рейс\w*|папк\w*|folder|"
                        r"ячейк\w*|протокол\w*|кпп|бик|индекс\w*|zip|postal|почт\w*|инд|кабинет\w*|офис\w*|"
                        r"заявлени\w*|квартир\w*|дом\w*|адрес\w*|address|account\w*|pin|пин|batch|партии|lot|route|маршрут\w*|групп\w*|страниц\w*|page)(?!\w)")
# Владельцы собственного номера: такое слово в той же фразе ближе слова документа отбирает роль.
OWNER = re.compile(r"(?<!\w)(?:заказ\w*|order\w*|обращени\w*|заявк\w*|ticket\w*|appeal\w*|case|invoice\w*|"
                   r"накладн\w*|табельн\w*|инвентарн\w*|договор\w*|contract\w*|бланк\w*|приказ\w*|артикул\w*|"
                   r"sku|serial\w*|серийн\w*|трек\w*|tracking)(?!\w)")
CAMEL = re.compile(r"(?<=[a-z])(?=[A-Z])")
FILLER = re.compile(r"[\s:=№#\"'«»().,/—–-]*(?:\d{1,2}[\s:)]*)?[\s:=#\"'«»().,—–-]*")
HARD_CUT = re.compile(r"[|;\t\n]| {2,}")
TABLE_SEP = re.compile(r"[\s|:-]+")
VALUE_CELL = re.compile(r"[\d\s.,:/№—–-]*")
CAPTION, LINE = "caption", "line"
LETTER_SERIES = re.compile(r"\d{2}[ -]?[^\W\d_]{2}[ №]*\Z")
DRIVER = re.compile(r"(?<![\w/])(?:в/?у|водит\w*|вод|driv(?:er\w*|ing)|licen[cs]e\w*|lic|permit\w*|dl|управлени\w*)(?!\w)")
# Код подразделения бывает только у паспорта: рядом с ним «удостоверение» значит паспорт.
DIVISION = re.compile(r"код\w*\s+подр\w*|код\s*:?\s*\d{3}-\d{3}|подраз\w*\s*[:№]?\s*\d{3}-?\d{3}(?!\d)|"
                      r"division\s+code|department\s+code", re.I)
DOCS = {"ВУ_СЕРИЯ", "ВУ_НОМЕР", "ПАСПОРТ_СЕРИЯ", "ПАСПОРТ_НОМЕР"}


SPACED = re.compile(r"(?<!\w)(?:[^\W\d_] ){3,}[^\W\d_](?!\w)")


def normal(text):
    # Разреженный заголовок OCR «П А С П О Р Т» читаем как слово, длина строки не важна.
    text = SPACED.sub(lambda m: m[0].replace(" ", ""), text)
    return CAMEL.sub(" ", text).replace("_", " ").lower()


def nearest(text, *, rights=False):
    """Ближайший к правому краю вид документа: "ВУ", "ПАСПОРТ", "" — нет слова, None — ближе чужой документ."""
    found = [(m.end(), "ВУ") for m in LICENSE.finditer(text)]
    if rights:
        found += [(m.end(), "ВУ") for m in RIGHTS.finditer(text)]
    found += [(m.end(), "ПАСПОРТ") for m in PASSPORT.finditer(text)]
    found += [(m.end(), None) for m in OTHER_DOC.finditer(text)]
    # При равной правой границе чужой документ сильнее: «work permit», «служебное удостоверение».
    return max(found, key=lambda f: (f[0], f[1] is None))[1] if found else ""


def unambiguous(text):
    """Вид документа, если в тексте только он один; иначе "" (смесь или чужой документ)."""
    found = {kind for _, kind in _kinds(text)}
    return found.pop() if len(found) == 1 and None not in found else ""


def _kinds(text):
    found = [(m.end(), "ВУ") for m in LICENSE.finditer(text)]
    found += [(m.end(), "ПАСПОРТ") for m in PASSPORT.finditer(text)]
    found += [(m.end(), None) for m in OTHER_DOC.finditer(text)]
    # Слово ВУ внутри названия чужого документа («служебное удостоверение») не считаем.
    other = [m.span() for m in OTHER_DOC.finditer(text)]
    return [(e, k) for e, k in found if k is None or not any(x < e <= y for x, y in other)]


def caption(text):
    """Подпись перед значением -> (роль, вид, где найден вид, знак №). None: подписи нет или она чужая.

    Роль ищется последним словом роли. После него допускаются слова описания
    документа («серия ранее действовавшего удостоверения»), номер-индекс поля
    («ВУ нмр. 2:») и знаки препинания, но не цифры значения. Вид документа:
    CAPTION — в самой подписи, LINE — левее в той же фразе, "" — не найден.
    """
    s = normal(text)
    roles = list(ROLE.finditer(s))
    if not roles:
        return None
    m = roles[-1]
    rest, before = s[m.end():], s[:m.start()]
    words = rest
    if FILLER.match(rest).end() != len(rest):
        # Слова описания документа, затем знаки и индекс поля.
        tail = re.match(r"((?:[\s.,«»\"'—–-]*[^\W\d_]+\.?){1,8})", rest)
        if not tail or FILLER.match(rest, tail.end()).end() != len(rest):
            return None
        words = tail[1]
    if OTHER_ROLE.search(words) or OTHER_DOC.search(words):
        return None
    near = " ".join(re.findall(r"[^\W_]+|№", before)[-2:])
    if OTHER_ROLE.search(near):
        return None
    # Чужая роль в той же фразе ближе слова документа: «в поле бланка напечатано «Серия …».
    clause = re.split(r"[.!?]\s", before)[-1]
    other = max((m.end() for m in OWNER.finditer(clause)), default=-1)
    if other >= 0 and other > max((m.end() for m in (*LICENSE.finditer(clause), *PASSPORT.finditer(clause))), default=-1):
        return None
    role = "СЕРИЯ" if m["series"] else "НОМЕР"
    kind, where = nearest(words, rights=True) or nearest(near, rights=True), CAPTION
    if kind is None:
        return None
    if not kind:
        if m[0] in SHORT:
            return None
        kind, where = nearest(before, rights=True), LINE
        if kind is None:
            return None
        if not kind:
            where = ""
    return role, kind, where, bool(m["sign"])


def json_parent(text, start):
    """Ключ объекта JSON, внутри которого стоит значение."""
    depth = 0
    for i in range(start - 1, max(0, start - 600) - 1, -1):
        c = text[i]
        if c == "}":
            depth += 1
        elif c == "{":
            if depth == 0:
                key = re.search(r"""["']?([\w -]{1,60})["']?\s*:\s*\Z""", text[max(0, i-70):i])
                return key[1] if key else ""
            depth -= 1
    return ""


def context_kind(text, line_start, start):
    """Вид документа выше по тексту: ключ-родитель JSON, затем до шести строк выше."""
    parent = json_parent(text, start)
    if parent:
        kind = unambiguous(normal(parent))
        if kind:
            return kind
    lines = text[max(0, line_start - 700):line_start].split("\n")[-7:]
    return unambiguous(normal("\n".join(lines)))


def cells(line):
    """Ячейки строки таблицы: [(начало, конец)] без крайних пустых."""
    bounds, a = [], 0
    for m in re.finditer(r"\|", line):
        bounds.append((a, m.start()))
        a = m.end()
    bounds.append((a, len(line)))
    if bounds and not line[slice(*bounds[0])].strip():
        bounds.pop(0)
    if bounds and not line[slice(*bounds[-1])].strip():
        bounds.pop()
    return bounds


def table_caption(text, lines, i, a, b):
    """Подпись из соседней ячейки строки или из шапки столбца. False: чужая подпись."""
    ls, line = lines[i]
    row = cells(line)
    index = next((k for k, (x, y) in enumerate(row) if ls + x <= a and b <= ls + y), None)
    if index is None or line[slice(*row[index])].strip(" \"'") != text[a:b]:
        return None
    for x, y in reversed(row[:index]):
        cell = line[x:y].strip()
        if VALUE_CELL.fullmatch(cell):
            continue
        found = caption(cell + ":")
        if found:
            return (*found, ls)
        if ROLE.search(normal(cell)):
            return False
        break
    # Шапка: верхняя строка блока с тем же числом ячеек.
    header = None
    for j in range(i - 1, -1, -1):
        up = lines[j][1]
        if "|" not in up:
            break
        if TABLE_SEP.fullmatch(up):
            continue
        if len(cells(up)) != len(row):
            break
        header = j
    if header is None:
        return None
    hs, head = lines[header]
    hx, hy = cells(head)[index]
    found = caption(head[hx:hy].strip() + ":")
    if not found:
        return None
    role, kind, where, sign = found
    if where != CAPTION:
        # Вид документа в соседней шапке или в начале строки, иначе над таблицей.
        kind = nearest(normal(head[:hy]), rights=True)
        if kind == "":
            kind = nearest(normal(line[:row[index][0]]), rights=True)
        if kind is None:
            # Ближе всего чужой документ (полис, ПТС): дальше не классифицируем.
            return False
        where = LINE if kind else ""
    return role, kind, where, sign, hs


def classify(text, lines, i, a, b):
    """-> (роль, вид или "", где найден вид, знак №, начало строки для поиска выше) или None."""
    ls, line = lines[i]
    if "|" in line:
        found = table_caption(text, lines, i, a, b)
        if found is not None:
            return found or None
    left = text[ls:a]
    if not left.strip() and not text[b:ls+len(line)].strip(" \t.,;"):
        # Значение на своей строке: подпись на предыдущей непустой строке.
        for j in (i - 1, i - 2):
            if j >= 0 and lines[j][1].strip():
                prev = lines[j][1].strip()
                if len(prev) <= 120 and not SERIES_VALUE.search(prev) and not NUMBER_VALUE.search(prev):
                    found = caption(prev)
                    if found:
                        return (*found, lines[j][0])
                return None
        return None
    cut = 0
    for m in HARD_CUT.finditer(left.rstrip(" \t")):
        cut = m.end()
    found = caption(left[cut:])
    if not found:
        return None
    role, kind, where, sign = found
    if not kind and cut:
        kind = nearest(normal(left[:cut]), rights=True)
        if kind is None:
            return None
        where = LINE if kind else ""
    return role, kind, where, sign, ls


def bare_licence(text, above, a):
    """От начала подписи до значения нет явных слов ВУ. Короткий заголовок
    («DL», «ВУ») прямо над подписью тоже считается её частью."""
    start = min(above, a)
    prev = text.rfind("\n", 0, max(0, start - 1))
    if start and len(text[prev + 1:start].strip()) <= 30:
        start = prev + 1
    return not DRIVER.search(normal(text[start:a]))


def foreign_heading(text, lines, above, a):
    """Чужая роль прямо над подписью («Договор», «Счёт») или в ключе-родителе JSON."""
    parent = json_parent(text, a)
    if parent and OTHER_ROLE.fullmatch(normal(parent).strip()):
        return True
    i = bisect_right([s for s, _ in lines], min(above, a)) - 1
    for j in range(i - 1, max(-1, i - 3), -1):
        head = normal(lines[j][1]).strip(" \t:.—–-")
        if head:
            return bool(OTHER_ROLE.fullmatch(head))
    return False


def division_closer(text, a, b):
    """Код подразделения ближе к значению, чем слово ВУ: значит, речь о паспорте."""
    lo = max(0, a - 200)
    window = text[lo:b+200].lower()

    def distance(rx):
        return min((max(lo + m.start() - b, a - lo - m.end(), 0) for m in rx.finditer(window)), default=None)
    div = distance(DIVISION)
    if div is None:
        return False
    lic = [d for d in (distance(LICENSE), distance(DRIVER)) if d is not None]
    return not lic or div < min(lic)


def find(text):
    """[(начало, конец, тип, вид из своей строки)] для отдельных серий и номеров."""
    if not re.search(r"сер|ser|номер|ном|нмр|num|nmr|no|nr|№|\bn\b|\bs\b", text, re.I):
        return []
    lines, pos = [], 0
    for part in text.split("\n"):
        lines.append((pos, part))
        pos += len(part) + 1
    starts = [s for s, _ in lines]
    values = sorted([(m.start(), m.end(), "СЕРИЯ") for m in SERIES_VALUE.finditer(text)] +
                    [(m.start(), m.end(), "НОМЕР") for m in NUMBER_VALUE.finditer(text)])
    out = []
    last = None  # (строка, вид, конец) прошлой находки: подписи одного блока без слова документа
    for a, b, want in values:
        i = bisect_right(starts, a) - 1
        found = classify(text, lines, i, a, b)
        if not found or found[0] != want:
            continue
        role, kind, where, sign, above = found
        # Номер после буквенной серии («77 КА № …») принадлежит ПТС или СТС.
        if LETTER_SERIES.search(text, max(0, a-12), a):
            continue
        if sign and where != CAPTION:
            # Знак № без слова документа в подписи слишком часто означает приказ или договор.
            # Исключение — пара «сер. 4510 № 123456» сразу после принятой серии.
            if not (last and want == "НОМЕР" and re.fullmatch(r"[ ,]*№[ ]*", text[last[2]:a])):
                continue
            kind, where = last[1], where or LINE
        if not kind and foreign_heading(text, lines, above, a):
            continue
        if not kind:
            # Соседняя подпись того же блока: между ней и значением нет слов никакого документа.
            # Новое слово документа или чужой документ между ними обрывают блок.
            between = nearest(normal(text[last[2]:a]), rights=True) if last and i - last[0] <= 4 else ""
            if between is None:
                continue
            inherited = not between and last and i - last[0] <= 4
            kind = between or (last[1] if inherited else context_kind(text, above, a))
            if not kind:
                continue
            explicit = bool(inherited and last[3])
        else:
            explicit = False
        line_end = text.find("\n", b)
        explicit = explicit or not bare_licence(text, above, a)
        if (kind == "ВУ" and not explicit
                and (DIVISION.search(text, b, line_end if line_end >= 0 else len(text)) or division_closer(text, a, b))):
            kind = "ПАСПОРТ"
        last = (i, kind, b, kind == "ВУ" and explicit)
        out.append((a, b, f"{kind}_{want}", bool(where)))
    return out


def detect(out: Matches, protected=()):
    """Только добавления на свободном месте.

    Вызывается после всех прочих правил. Значение, на которое уже есть любая
    находка, не трогаем: прежние находки не снимаются и не меняют тип.
    protected — интервалы, которые страница добавит позже (поля анкеты и
    номера по геометрии): их тоже не занимаем.
    """
    taken = [(s.start, s.end) for _, s in out.items] + [(s.start, s.end) for s in protected]
    for a, b, kind, own in find(out.text):
        if any(x < b and a < y for x, y in taken):
            continue
        out.add(kind, (a, b), 4 if own else 3)

"""Документы, рождение, адрес и транспорт. Вид документа определяет смысл серии и номера."""

import re
from datetime import date

from pii.role_filters import hex_vin

from .core import KEY_SEP, Matches, OTHER, label, pattern

PASSPORT = (r"(?:загран)?паспорт(?:а|у|ом)?(?:\s+(?:рф|гражданина\s+рф|получателя|клиента|владельца|за[её]мщика))?|"
            r"пасп\.?|passport|pass(?=[ _](?:series|number|num|no))")
FULL_PASSPORT = r"паспорте|паспортн\w*\s+данн\w*|данн\w*\s+паспорта|документ\w*,?\s+удостоверяющ\w*\s+личность"
LICENSE = (r"в/?у|водительск\w*(?:\s+(?:удостоверени\w*|прав\w*))?|удостоверени\w*\s+водителя|прав(?:а|ам|ами)?|"
           rf"driver(?:s|\x27s)?{KEY_SEP}licen[cs]e|licen[cs]e")
SERIES = r"(?:[ ,_:(\s-]{1,5}(?:сери[яию](?:\s+и\s+номер)?|сер\.|номер|№|no|series|number|num)){0,2}"
LICENSE_KEY = label(rf"(?:{LICENSE}){SERIES}")
PASSPORT_KEY = label(rf"(?:{PASSPORT}){SERIES}")
FULL_KEY = label(rf"(?:{FULL_PASSPORT}){SERIES}")
BARE_SERIES = label(r"сери[яию](?:\s+и\s+номер)?")
DOC_CONTEXT = re.compile(rf"\b(?:(?P<license>{LICENSE})|(?:{PASSPORT}|{FULL_PASSPORT}))\b", re.I)
DOCUMENT_KEYS = [LICENSE_KEY, PASSPORT_KEY, BARE_SERIES, FULL_KEY]
FOREIGN_PASSPORT_KEY = label(rf"(?:(?:загран|иностранный )паспорт(?:а|у|ом)?|passport){SERIES}")
FOREIGN = pattern(r"[a-z]{1,3}\d{6,9}|\d{2}[ -]?\d{7}")


def document_kind(left, *, complete=False):
    if LICENSE_KEY.search(left):
        return "ВУ"
    if PASSPORT_KEY.search(left) or (complete and FULL_KEY.search(left)):
        return "ПАСПОРТ"
    if BARE_SERIES.search(left):
        # У общей подписи «серия» приоритет имеет последний названный документ.
        kind = "ПАСПОРТ"
        for m in DOC_CONTEXT.finditer(left):
            kind = "ВУ" if m["license"] else "ПАСПОРТ"
        return kind


PAIR = pattern(r"(?P<series>(?!00)\d{2}[ -]?(?:\d{2}|[а-яa-z]{2}))"
               r"(?:[ ,:;№#-]{0,5}(?:(?:номер|no\.?|n)[ :№#-]{0,4})?(?P<number>(?!000000)\d{6}))?")
NUMBER = pattern(r"(?!000000)\d{6}")
PLATE = r"[авекмнорстухabekmhopctyx]"
REGION = r"(?:[1-9]?(?:0[1-9]|[1-9]\d))"
VEHICLE = pattern(rf"(?:{PLATE} ?(?!000)\d{{3}} ?{PLATE}{{2}}|{PLATE}{{2}} ?(?!000)\d{{3}} ?{PLATE})[- /]?{REGION}")
PLATE_KEY = label(rf"(?:(?:licen[cs]e|registration){KEY_SEP}?plates?(?:\s+(?:number|no\.?))?|vehicle{KEY_SEP}?numbers?)"
                  r"(?:\s+(?:of\s+the\s+vehicle\s+)?(?:is|was))?")
# Только явные форматы. Российский номер без региона не подходит и под английской подписью.
PLATE_VALUE = re.compile(r"(?<![\w-])(?!(?:BMW|KIA|VAZ|NET|NIL|NAN|TBD|ERR|SKU|REF|ID|KOD|ART)(?=[0-9 -]))"
                         r"(?:[A-Z]{2,3}[ -]?[0-9]{3,4}(?:[ -]?[A-Z]{2})?|[0-9][A-Z]{3}[0-9]{3}|"
                         r"[A-Z]{2}[0-9]{2} [A-Z]{3}|[A-Z] [0-9]{4} [A-Z]{2}|[A-Z][0-9][A-Z]-[0-9]{3})(?![\w-])")
VIN_LETTER = r"[a-hj-npr-z0-9авекмнрстухз]"
POLICIES = set("ААА ВВВ ССС ЕЕЕ ККК МММ ННН РРР ХХХ ТТТ ААВ ААС ААК ААМ ААН ЕЕК ХХС ТТХ".split())
CYRILLIC = str.maketrans("ABEKMHOPCTYX", "АВЕКМНОРСТУХ")
FIELDS = [
    ("VIN", label(r"(?:vehicle[ _])?vin(?:[ -]?код\w*)?|вин(?:[ -]?код\w*)?|шасси|кузов\w*"),
     pattern(rf"(?=[a-z0-9а-я -]{{0,15}}[a-zа-я]){VIN_LETTER}{{3}}[ -]?{VIN_LETTER}{{6}}[ -]?{VIN_LETTER}{{4}}\d{{4}}")),
    ("ПТС", label(r"(?:номер )?(?:э?птс|паспорт (?:тс|транспортного средства)|e?pts(?:[ _]number)?)"),
     pattern(r"(?!00)\d{2}[ -]?[а-яa-z]{2}[ №-]{0,4}\d{6}|\d{15}")),
    ("ОСАГО", label(r"(?:номер )?(?:осаго|полис(?:а)?(?: осаго)?|osago(?:[ _]policy)?|policy[ _](?:no|number))"),
     pattern(rf"{PLATE}{{3}}[ №-]{{0,4}}\d{{10}}")),
    ("ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ", label(r"(?:код[ _-]?)?подразделени\w*|к/п|division[ _]code|department[ _]code"),
     pattern(r"\d{3}[ –—-]?\d{3}(?!-\d)")),
]
OTHER_DOC = label(r"телефон|тел|инн|код|гост")
ZIP = label(r"(?:почтовый[ _])?индекс(?: (?:места|адреса) (?:регистрации|проживания))?|"
            r"адрес[уе]?(?: регистрации| проживания)?|zip(?:[ _]code)?|postal(?:[ _]code)?|postcode")
ADDRESS_COUNTRY = label(r"россия|рф")
NON_POSTAL = label(r"(?:биржевой|фондовый|ценовой|числовой|товарный) индекс|индекс (?:цен|массы тела)")
CITY = re.compile(r"\s*(?:,\s*)?(?:г\.|город |обл\.|россия\b|рф\b)", re.I)
# Индекс может стоять в конце адреса или перед названием региона без «г.».
ADDRESS_END = re.compile(r"\b(?:ул\.|улица|проспект|г\.|город|россия|область)\s+[^;:]{1,85},\s*$", re.I)
ADDRESS_START = re.compile(r",\s*[А-ЯЁ][^;:\n]{1,65}\s+"
                           r"(?i:область\b|край\b|республика\b|улица\b|ул\.|дом\b|д\.)")
# Через перенос строки нужны как минимум два компонента адреса.
# Иначе соседняя ячейка таблицы может оказаться началом другого поля.
ADDRESS_PARTS = re.compile(r"(?:[ ,;/]{1,6}|[\s,;/]{1,6}(?:[А-ЯЁ][\w-]*(?: [\w-]+){0,3}[\s,;/]{1,6}){1,2})"
                           r"(?i:г\.|гор\.|ул\.|пер\.|пр-т\b|пос\.|с\.|дер\.|д\.|город\b|улица\b|дом\b) +\w")
PLACE_LABEL = (r"место[ _]рождения(?: \(полное\))?|место рожд\.?|place[ _]of[ _]birth|birth[ _]?place|"
               r"место[ _]рожденья|родом из|урожен(?:ец|ка)|"
               r"(?:родил(?:ся|ась|ись)|рожд[её]н[аы]?|появил(?:ся|ась) на свет)"
               r"(?: +(?:я|он|она))?(?: +\d{1,4} *[./-] *\d{1,2} *[./-] *\d{1,4}| +\d{4} +году)? +в")
PLACE_KEY = label(PLACE_LABEL)
PLACE = re.compile(rf"(?i:\b(?:место рождения[^\n;:=]{{0,50}}[.?][ \t]*\n(?:\[[^\n\]]{{1,20}}\] +\w+: +)?[^\n;:=]{{0,60}}?"
                   rf"(?:указано|записано|родом из)|{PLACE_LABEL}))"
                   r"""["' :=\t\r\n–—-]{1,10}""")
SETTLEMENT = (r"(?i:[гскпд]\.|ст\.|клх\b|гор\.|ст-ца|пгт\.?|рп\.|пос\.|дер\.|"
              r"городе?|деревн[яе]|сел[ое]|пос[её]л(?:ок|ке))")
NEXT_FIELD = re.compile(r"[\w-]+(?:[ \t]+[а-яёa-z-]+){0,3}[ \t]*[:=]")
LOCATION = re.compile(
    rf"(?:{SETTLEMENT} *){{0,2}}"
    r"[А-ЯЁA-Z][а-яёА-ЯЁa-zA-Z-]+(?:,? +(?!(?i:дата|место|пол|адрес|код|гражданство|"
    r"паспорт|телефон|серия|фамилия|имя|выдан|проживает|улица|ИНН)\b)"
    rf"(?!{NEXT_FIELD.pattern})"
    rf"(?:(?:{SETTLEMENT} *)?[А-ЯЁA-Z][а-яёА-ЯЁa-zA-Z-]+|област[ьи]|обл\.|кра[йя]|район[ае]?|р-н[ае]?|муниципальный|округ)){{0,6}}")
NARRATIVE = re.compile(r"родил|рожд[её]н|появил|родом", re.I)
PERSON = re.compile(r"\b(?:я|ты|он[аи]?|мы|вы|кто|котор\w+|что|а|мама|папа|сын|дочь|отец|мать)$", re.I)
NOT_PLACE = re.compile(
    r"(?:нет|не|нет данных|неизвестно|не установлено|null|none|unknown|дата|место|гражданство|"
    r"выдан|паспорт|пол|серия|номер|фамилия|имя|отчество|код|адрес|регистрация|подпись|"
    r"date|place|passport|surname|name|sex|nationality|signature|issued|address)\b", re.I)


def birth_places(text, person_ends=None):
    """В повествовании проверяем подлежащее. В анкете достаточно самой подписи."""
    for key in PLACE.finditer(text):
        before = text[max(0, key.start()-80):key.start()]
        field = PLACE_LINE.fullmatch(key[0].strip())
        if person_ends is not None and not field:
            end = key.start() - (len(before) - len(before.rstrip()))
            if not NARRATIVE.match(key[0]) or end not in person_ends:
                continue
        elif NARRATIVE.match(key[0]):
            subject = re.split(r"[.,;:!?\n|]", before)[-1].strip()
            if (re.search(r"\w$", subject) and not PERSON.search(subject)
                    and not re.search(r"\b(?:я|он|она)\b", key[0], re.I)):
                continue
        m = LOCATION.match(text, key.end())
        if not m or NOT_PLACE.match(m[0]):
            continue
        # Следующий ключ, пустая строка или инструкция вместо географического имени.
        if (key[0].count("\n") > 1 or NEXT_FIELD.match(text, key.end())
                or re.match(r"[А-ЯЁ][а-яё]+(?:ть|ться)$", m[0])):
            continue
        # Продолжать можно только явное поле, а не фразу «родился в …».
        region = JOINT_REGION.match(text, m.end()) if field else None
        if person_ends is not None and field:
            # На бланке модель иногда дробит обе строки на обрывки ФИО.
            # При таком конфликте даём каждой строке собственную рамку.
            if (region and not before.rsplit("\n", 1)[-1].strip()
                    and m[0].isupper() and region[0].isupper()
                    and any(i in person_ends for i in range(m.start()+1, m.end()))
                    and any(i in person_ends for i in range(region.start(1)+1, region.end()))):
                yield m.span()
                yield region.span(1)
            continue
        yield m.start(), region.end() if region else m.end()


ISSUER = label(r"(?:кем[ _]выдан|орган выдачи|орган,? выдавший)(?: паспорт[а]?)?|"
               r"выдан(?:о)?(?: \d{2}[./-]\d{2}[./-]\d{4})?|(?:pass(?:port)?[ _])?(?:issued[ _]by|issuer|issuing[ _]authority)")
AUTHORITY = re.compile(r"\b(?:отдел(?:ом|ением|ение)? по вопросам миграции|"
                       r"(?:отдел(?:ом|ением|ение)?|управление[м]?) управления|"
                       r"(?:(?:отдел(?:ом|ением|ение)?|управление[м]?|гу|мо|тп ?№? ?\d{1,3})\s+)?"
                       r"(?:[оу]?мвд|о?у?фмс|пвс|[руг]?овд|г?увд|министерств\w* внутренних дел)\b)", re.I)
CONTINUATION = re.compile(r"\b(?:по|г\.|гор\.|р-ну|району|республике)\s*$", re.I)
STOP = re.compile(r"""[;\n\r"'|]|,\s*(?=\d|\w+[ :=])|(?<!\bг)(?<!\bпос)(?<!\bул)(?<!\bр)\.(?= +(?-i:[А-ЯЁ][а-яё]+) )|\s+(?:код\b|к/п|дата\b|выдан\b|"""
                  r"зарегистрирован|адрес\b|серия\b|\d{1,4}[./-]\d{2}|\w+[:=])", re.I)

# Подпись о выдаче вплотную перед значением, с опечатками («выдн», «выадан»), датой
# и словом «органом»: «Выдана премия сотруднику …» сюда не подходит.
_ISSUE_DATE = r"(?:\d{1,2} ?[./-] ?\d{1,2} ?[./-] ?\d{2,4}|\d{4}[./-]\d\d[./-]\d\d|\d{1,2} [а-яё]+ \d{4}(?: г\.?)?)"
ISSUE_CUE = re.compile(r"(?:\b(?:кем\s+)?(?:вы[а-яё]{0,2}д[а-яё]{0,2}н[а-яё]{0,4}|выда[а-яё]{0,4}|выд\.)"
                       r"(?:\s+(?:паспорт\w*|пасп\.?|псп\.?))?"
                       rf"(?:\s+{_ISSUE_DATE})?(?:\s+(?:органом|орган|организацией|отделом|отделением|подразделением|в|через))?"
                       r"|\bорган\w*,?\s+(?:выдач\w*|выда\w*|оформ\w*)[^\n:;]{0,48}"
                       r"|\bкем[^\n:;]{0,20}(?:выд|оформ)\w*[^\n:;]{0,20}"
                       r"|\bподразделени\w* выдачи|issued[ _]by|issuer\w*|issuing[ _]authority)"
                       r"[\s:=«\"'—–-]{0,6}$", re.I)
# Слова о паспорте в 400 знаках слева: орган здесь выдал паспорт, а не работает в новости.
PASSPORT_WORD = re.compile(r"паспорт\w*|пасп\b|псп\b|passport|разворот\w*|код\w* подр\w*|серия|сер\.:|оригинал\w*|"
                           r"удостоверени\w* личности|удостоверяющ\w* личность|подтверждающ\w* личность", re.I)
DOCUMENT_CUE = re.compile(rf"{PASSPORT_WORD.pattern}|докумен\w*|бланк\w*|папк\w*", re.I)
# Другой документ, упомянутый после паспорта, забирает роль органа на себя.
OTHER_DOC_CUE = re.compile(r"certificat\w*|сертификат\w*|водительск\w*|\bправ[аы]?\b|\bВУ\b|свидетельств\w*|полис\w*|диплом\w*|лицензи\w*|"
                           r"пропуск\w*|справк\w*|удостоверени\w*(?! личности)|driver\w*|licen[cs]e", re.I)
# Серия и номер паспорта рядом со значением; код подразделения только с подписью.
PASSPORT_NEAR = re.compile(r"(?<!\d)\d{2} ?\d{2}[\s;,№]{1,4}\d{6}(?!\d)|"
                           r"\bкод(?:\s+подр(?:азделения|\.)?)?[ \t:№=-]*\d{3}-\d{3}(?!\d)", re.I)
# Ведомство как работодатель или участник новости: вакансия, пресс-служба, сотрудник.
_ROLE_WORDS = (r"пресс-?\w*|служб\w*|центр\w*|начальник\w*|участков\w*|полици\w*|полицейск\w*|"
               r"сотрудник\w*|руководител\w*|сообщи\w*|заяви\w*|следовател\w*|ваканси\w*|должност\w*|"
               r"работодател\w*|работа\w*|employer|employ\w*|job|required|требу\w*|преми\w*|отч[её]т\w*|"
               r"company|organi[sz]ation|компани\w*|получател\w*|ответчик\w*|истц\w*|адресат\w*|"
               r"направ\w*|отправ\w*|обращ\w*|запрос\w*|жалоб\w*|наград\w*|грамот\w*|"
               r"(?:место\s+работы|организация|контрагент|workplace)\s*[:=]|"
               r"подан\w*\s+в\b")
AGENCY_ROLE = re.compile(rf"(?:{_ROLE_WORDS})[^\n.;]{{0,40}}\s*$", re.I)
# Конфликтующая роль внутри самой фразы о выдаче: «орган выдачи премии сотруднику».
ROLE_IN_CUE = re.compile(rf"(?:{_ROLE_WORDS})", re.I)

def authority_value(text, start):
    tail = text[start:start+180]
    # Перенос в территориальном уточнении органа, без сдвига границ.
    for br in list(re.finditer(r"\r?\n", tail))[:2]:
        if not (CONTINUATION.search(tail[:br.start()]) or
                re.match(r"[ \t]*(?:по|россии|краю|области|району)\b", tail[br.end():], re.I)):
            break
        tail = tail[:br.start()] + " " * len(br[0]) + tail[br.end():]
    value = STOP.split(tail, 1)[0].rstrip(" .,")
    if "«" not in value:
        value = value.rstrip("»")
    return value


# Без подписи границу задаёт полное название: ведомство, «России», территория «по …».
# Точка после сокращения перед названием («г.», «с.», «респ.») значение не обрывает,
# «обл.» входит в значение и завершает его, если дальше не идёт «в городе …».
# Дата, «в день …» или глагол после названия уже не часть органа.
_ABBR = "".join(rf"(?<!\W{a})(?<!\W{a.upper()})" for a in ("г", "гор", "с", "п", "пос", "ст", "к", "д", "дер", "х", "рп", "пгт", "респ",
                                          "р-н", "ул", "обл"))
# Строчное слово после названия завершает орган, кроме служебных слов территории
# и сокращений с точкой («г.», «с.», «клх.»).
_PLACE_WORD = (r"(?:в|во|по|на|городе|город|районе|района|району|район|р-ну|области|область|обл|край|края|краю|"
               r"округа|округу|округ|автономного|автономному|автономной|автономная|республике|республики|республика|"
               r"[а-яё]{1,4}\.)(?!\w)|(?:и|[а-яё]{1,4})(?=\s+(?:[А-ЯЁ]|област|обл\b|кра[яюй]))")
# Служебное слово или лишняя точка в конце после обрыва значения.
_AGENCY_TAIL = re.compile(r"(?:\s+(?:в|во|по|на|и|городе|район[ае]?))+$|(?<![А-ЯЁа-яё]{4})(?<=[^\W\d_]{5})\.$|(?<=\))\.$")
AGENCY = re.compile(r"(?<!\w)(?:(?:ТП ?№? ?\d+\s+)?(?:ГУ|О|МО|ТП(?: ?№? ?\d+)?|ОТДЕЛ\w*|УПРАВЛЕНИ\w*|МИНИСТЕРСТВ\w*|"
                    r"[Оо]тдел\w*|Управлени\w*|Министерств\w*)(?:\s+№ ?\d+)?\s+(?:внутренних дел\s+)?)?(?:О?УФМС|У?МВД|ГУ МВД|УВД|ОВД|внутренних дел)"
                    r"(?:\s+(?:России|РОССИИ|РФ))?\s+(?:по|ПО)\s+[^\n\\;|»\",:]{3,80}?"
                    rf"(?:(?<=\Wобл\.)(?=\s|$)(?!\s+в\s)|(?=[\\;|»\",:\n]|{_ABBR}\.(?:\s|$)|$|\s—|\s+\d|\s+-\s+\d"
                    rf"|\s+(?=[а-яё])(?!{_PLACE_WORD})|\s+[\w-]+[ \t]*[:=]"
                    r"|(?i:\s+(?:дата|код|адрес|серия|номер|выдан\w*|фио|date|issued|unit|city|status|name|phone|address|"
                    r"фамилия|к/п|зарегистрирован\w*|full\s+name|birth\s+place)\b)"
                    r"|\s+(?=[a-z])))")
# Перенос строки скана внутри территории: «по Московской\nобласти».
_AGENCY_BREAK = re.compile(r"(?<=\sи)\r?\n(?=[ \t]*[а-яё-]+\s+области\b)|"
                           r"\r?\n(?=[ \t]*(?:области|обл\b|края|краю|району|района|округу|округа|республике|"
                           r"и\s+(?:[А-ЯЁ]|област|обл\b|кра)|в\s+г(?:\.|ороде)))", re.I)


def _join_breaks(text):
    """Перенос строки внутри территории заменяется пробелами той же длины."""
    def keep(br):
        return " " * len(br[0]) if CONTINUATION.search(text[max(0, br.start()-20):br.start()]) else br[0]
    text = re.sub(r"\r?\n", keep, text)
    return _AGENCY_BREAK.sub(lambda br: " " * len(br[0]), text)

def issuing_authorities(text):
    """Орган выдачи паспорта целиком: (начало, конец, ранг).

    С подписью «кем выдан» ранг 3 и прежние границы. Без точной подписи орган
    принимается по роли: подпись с опечаткой, слова о паспорте слева или серия
    и номер рядом. Ведомство в вакансии или новости не принимается.
    """
    found = []
    for m in AUTHORITY.finditer(text):
        a = m.start()
        left = text[max(0, a-96):a]
        if ISSUER.search(left) or re.search(r"\bкем выдан\b[^\n]{0,40}\n[^;\n]{0,50}$", left, re.I):
            found.append((a, a+len(authority_value(text, a)), 3))
    joined = _join_breaks(text)
    for m in AGENCY.finditer(joined):
        a, b = m.span()
        if any(x < b and a < y for x, y, _ in found):
            continue
        l80 = text[max(0, a-80):a]
        passport = list(PASSPORT_WORD.finditer(l80))
        other = list(OTHER_DOC_CUE.finditer(l80))
        if other and (not passport or other[-1].start() > passport[-1].start()):
            continue
        near = PASSPORT_NEAR.search(text, max(0, a-200), min(len(text), b+200))
        cue = ISSUE_CUE.search(l80)
        if cue and ROLE_IN_CUE.search(cue[0]):
            cue = None
        if cue or not AGENCY_ROLE.search(l80) and (DOCUMENT_CUE.search(text[max(0, a-400):a]) or near):
            value = _AGENCY_TAIL.sub("", m[0].rstrip()).rstrip()
            if value.count("(") < value.count(")"):
                value = value.rstrip(")").rstrip()
            found.append((a, a + len(value), 2))
    return found

BIRTH = label(rf"(?:дат[аыу]{KEY_SEP}?рождени[яе]|рождени[яе]|дата\s+рожд\.?|день\s+рождения|дата\s+появления\s+на\s+свет)"
              r"(?:\s+(?:мо[яю]|у\s+меня|реб[её]нка|клиента|сотрудника))?|"
              r"(?:родил(?:ся|ась)|рожд[её]на?|появил(?:ся|ась)\s+на\s+свет)(?:\s+(?:я|он|она))?|д\.? ?р\.?|"
              rf"(?:dob|birth(?:day|{KEY_SEP}?date)?|date{KEY_SEP}of{KEY_SEP}birth)(?:\s+(?:is|was|of))?|born(?:\s+on)?")
MONTHS = "января февраля марта апреля мая июня июля августа сентября октября ноября декабря".split()
ENGLISH = "january february march april may june july august september october november december".split()
MONTH_NUMBERS = {name: i for names in (MONTHS, ENGLISH) for i, name in enumerate(names, 1)}
MONTH_NUMBERS.update({name[:3]: i for i, name in enumerate(ENGLISH, 1)})
MONTH = "|".join(MONTH_NUMBERS)
DATE = pattern(r"(?P<year>\d{4})(?P<sep>[./-])(?P<month>\d\d)(?P=sep)(?P<day>\d\d)|"
               r"(?P<d>\d{1,2}) ?(?P<delim>[./-]) ?(?P<m>\d{1,2}) ?(?P=delim) ?(?P<y>\d{4}|\d{2})|"
               rf"(?:(?P<first>\d{{1,2}})(?:st|nd|rd|th)? +(?P<name>{MONTH})|"
               rf"(?P<english>{MONTH}) +(?P<last>\d{{1,2}})(?:st|nd|rd|th)?),? +(?P<full>\d{{4}})")
BORN = re.compile(r"\s*г\.?\s*р(?:\.|ождения\b)", re.I)
DATE_CAPTION = r"дата +рождения|date +of +birth|birth +date|dob"
PLACE_CAPTION = r"место +рождения|place +of +birth|birthplace"
SERIES_CAPTION = r"серия(?: +паспорта)?|(?:passport +)?series"
NUMBER_CAPTION = r"номер(?: +паспорта)?|(?:passport +)?(?:number|no\.?)|№"
PAIR_CAPTION = r"серия +и +номер(?: +паспорта)?|(?:passport +)?series +and +number"
PASSPORT_FORM = re.compile(r"\b(?:паспорт(?:а| +выдан)?|passport|код +подразделения)\b", re.I)
NOT_PASSPORT = re.compile(r"\b(?:загранпаспорт|паспорт +(?:тс|транспортного)|водительск\w*|птс|в/у)\b", re.I)
OTHER_CAPTION = re.compile(r"(?:дата +(?:выдачи|регистрации)|date of issue|место выдачи|place of issue|"
                           r"адрес|место жительства|номер заказа|артикул|индекс|код подразделения)\b", re.I)


def caption(body):
    # Вторая часть подписи бывает переводом на той же строке.
    return re.compile(rf"(?:{body})(?:[ /|()-]+(?:{body}))?[ ):№.]*", re.I)


DATE_LINE = caption(DATE_CAPTION)
PLACE_LINE = caption(PLACE_CAPTION)
SERIES_LINE = caption(SERIES_CAPTION)
NUMBER_LINE = caption(NUMBER_CAPTION)
PAIR_LINE = caption(PAIR_CAPTION)


def passport_lines(out):
    """Подпись и значение на соседних строках в порядке чтения OCR."""
    text = out.text
    dates = set()
    if "\n" not in text or not re.search(r"рождения|birth|dob|паспорт|passport|подразделения", text, re.I):
        return dates
    lines = list(re.finditer(r"^[^\n]*", text, re.M))
    values = ["", ""] + [m[0].strip() for m in lines] + ["", ""]
    for i, line in enumerate(lines, 2):
        value = values[i]
        if not value or len(value) > 100:
            continue
        prev, following = values[i-1], values[i+1]
        a = line.start() + len(line[0]) - len(line[0].lstrip())
        b = a + len(value)
        # При двух возможных значениях предпочитаем обычный порядок сверху вниз.
        if not following.endswith(":") and DATE_LINE.fullmatch(following) and DATE.fullmatch(value):
            if not (DATE.fullmatch(values[i+2]) or OTHER_CAPTION.match(prev)):
                dates.add(a)
        if (not following.endswith(":") and PLACE_LINE.fullmatch(following)
                and not (NOT_PLACE.match(value) or OTHER_CAPTION.match(prev))):
            if LOCATION.fullmatch(value) and (NOT_PLACE.match(values[i+2]) or not LOCATION.fullmatch(values[i+2])):
                out.add("МЕСТО_РОЖДЕНИЯ", (a, b), 4)
        if not value[0].isdigit():
            continue
        window = text[max(0, a-400):b+400]
        if not PASSPORT_FORM.search(window) or NOT_PASSPORT.search(window):
            continue
        if OTHER_CAPTION.match(prev) or OTHER.fullmatch(prev):
            continue
        pair = PAIR.fullmatch(value)
        if pair and pair[1][-1].isdecimal():
            if pair[2]:
                # Боковая запись часто читается отдельно от подписи паспорта.
                if not (PAIR_LINE.fullmatch(prev) or PAIR_LINE.fullmatch(following)
                        or re.fullmatch(r"\d{2} \d{2} [№ ]*\d{6}", value)):
                    continue
                out.add("ПАСПОРТ_НОМЕР", (a+pair.start(2), b), 4)
            elif not (SERIES_LINE.fullmatch(prev) or SERIES_LINE.fullmatch(following)):
                continue
            out.add("ПАСПОРТ_СЕРИЯ", (a, a+pair.end(1)), 4)
        elif NUMBER.fullmatch(value) and (NUMBER_LINE.fullmatch(prev) or NUMBER_LINE.fullmatch(following)):
            out.add("ПАСПОРТ_НОМЕР", (a, b), 4)
    return dates


def valid_birth_date(m):
    y = m["year"] or m["y"] or m["full"]
    d = m["day"] or m["d"] or m["first"] or m["last"]
    month = m["month"] or m["m"] or MONTH_NUMBERS.get((m["name"] or m["english"]).casefold(), 0)
    try:
        year = int(y)
        # Если две цифры дали бы будущий год, берем предыдущее столетие.
        if len(y) == 2:
            year += 2000 if year <= date.today().year % 100 else 1900
        return year >= 1800 and date(year, int(month), int(d)) <= date.today()
    except ValueError:
        return False


def birth_dates(out, above_caption, consumed=()):
    for m in DATE.finditer(out.text):
        left = out.left(m.start())
        if PLACE_KEY.search(left):
            continue
        by_label = m.start() not in consumed and BIRTH.search(left)
        if not (m.start() in above_caption or by_label or BORN.match(out.text, m.end())):
            continue
        if valid_birth_date(m):
            out.add("ДАТА_РОЖДЕНИЯ", m.span(), 3)


JOINT_LINK = r"(?:[ \t]+рождения)?(?:[ \t]+и[ \t]+|[ \t]*[,/][ \t]*)"
JOINT_CAPTION = re.compile(
    rf"\b(?:дата{JOINT_LINK}место|место{JOINT_LINK}дата)[ \t]+рождения\b"
    r"[ \t]*(?:(?P<sep>[:=–—-])[ \t]*)?(?:\r?\n[ \t]*)?", re.I)
YEAR_SUFFIX = re.compile(r"[ \t]+года\b", re.I)
JOINT_GAP = re.compile(r"(?:[ \t]*[,;/|–—-][ \t]*(?:\r?\n[ \t]*)?|[ \t]*\r?\n[ \t]*|[ \t]+)")
JOINT_END = re.compile(r"[ \t]*(?:\.?(?:$|\r?\n)|[;|]|,(?=[ \t]*[\w -]+[ \t]*[:=]))")
REGION_NAME = r"[А-ЯЁ][а-яёА-ЯЁ-]+(?:[ \t]+[А-ЯЁ][а-яёА-ЯЁ-]+){0,2}"
JOINT_REGION = re.compile(
    rf",?[ \t]*\r?\n[ \t]*({REGION_NAME}[ \t]+(?i:область|обл\.|край|республика|асср)|"
    rf"(?i:республика|асср)[ \t]+{REGION_NAME})(?={JOINT_END.pattern}|{JOINT_GAP.pattern}\d)")
JOINT_NONPLACE = re.compile(r"(?:нет|неизвестно|не указано|отсутствует|нет данных|null|none|unknown|скрыто|прочерк|указать|заполнить|регион)\b", re.I)


def joint_place(text, start):
    if NEXT_FIELD.match(text, start):
        return
    place = LOCATION.match(text, start)
    if not place or NOT_PLACE.match(place[0]) or JOINT_NONPLACE.match(place[0]):
        return
    # Несколько слов без маркера географии могут быть ФИО.
    if len(place[0].split()) > 1 and not (re.match(SETTLEMENT, place[0], re.I)
            or re.search(r"\b(?:область|край|республика|асср|район)\b", place[0], re.I)):
        return
    region = JOINT_REGION.match(text, place.end())
    return start, region.end() if region else place.end()


COLUMN_BAR = re.compile(r"\|[ \t]*")
COLUMN_BREAK = re.compile(r"[;|\r\n]")
ISSUE_AFTER = re.compile(r"[ \t]*(?:[|–—-][ \t]*)?(?:дата +(?:выдачи|регистрации)|date +of +issue)"
                         r"[ \t]*(?=\r?\n|$)", re.I)
ISSUE_FIELD = re.compile(r"\b(?:выдач[аи]|выдан[ао]?|регистраци[ия]|issued)\b", re.I)


def joint_values(text, start, *, column=False):
    # Порядок слов в подписи не задаёт порядок значений.
    m = DATE.match(text, start)
    if m:
        suffix = YEAR_SUFFIX.match(text, m.end())
        gap = JOINT_GAP.match(text, suffix.end() if suffix else m.end())
        place = joint_place(text, gap.end()) if gap else None
        if place and not JOINT_END.match(text, place[1]):
            place = None
    else:
        place = joint_place(text, start)
        gap = JOINT_GAP.match(text, place[1]) if place else None
        m = DATE.match(text, gap.end()) if gap else None
        suffix = YEAR_SUFFIX.match(text, m.end()) if m else None
    # Привязка внутри колонки требует двух значений без соседних
    # полей между ними. Перенос региона остаётся внутри интервала места.
    if column and (not m or not place or COLUMN_BREAK.search(gap[0])
                   or ISSUE_FIELD.search(text, *place) or OTHER.fullmatch(text, *place)):
        return None, None, None
    return m, suffix, place


def right_birth_caption(out, head):
    """Слева от конечной подписи нужна целая пара. Переносим только регион."""
    text = out.text
    end = head.start()
    line = text.rfind("\n", 0, end) + 1
    tail = text[line:end].rstrip(" \t")
    if tail.endswith(("|", "—", "–", "-")):
        tail = tail[:-1].rstrip(" \t")
    elif line + len(tail) == end:
        return False
    if not tail:
        return False
    prev = text.rfind("\n", 0, line-1) + 1 if line else 0
    starts = (prev, line) if line else (0,)
    for start in starts:
        value = text[start:line + len(tail)]
        offset = len(value) - len(value.lstrip(" \t"))
        m, suffix, place = joint_values(value, offset, column=True)
        if not m or not valid_birth_date(m):
            continue
        if max(place[1], (suffix or m).end()) != len(value):
            continue
        previous = text[text.rfind("\n", 0, start-1)+1:start] if start else ""
        if (OTHER_CAPTION.search(previous) or ISSUE_FIELD.search(previous)) and not DATE.search(previous):
            return False
        date_end = suffix.end() if m["name"] and suffix else m.end()
        out.add("ДАТА_РОЖДЕНИЯ", (start + m.start(), start + date_end), 3)
        out.add("МЕСТО_РОЖДЕНИЯ", (start + place[0], start + place[1]), 4)
        return True
    return False


def joint_birth(out):
    """Только соседняя дата и место с однозначной общей подписью."""
    text = out.text
    consumed = set()
    for head in JOINT_CAPTION.finditer(text):
        if (not head["sep"] and (head.end() == len(text) or "\n" in head[0])
                and right_birth_caption(out, head)):
            # У этой подписи уже есть пара. Следующая строка относится к другому полю.
            consumed.add(head.end())
            continue
        bar = COLUMN_BAR.match(text, head.end()) if "\n" not in head[0] else None
        start = bar.end() if bar else head.end()
        m, suffix, place = joint_values(text, start, column=bool(bar))
        if not m:
            continue
        if ISSUE_AFTER.match(text, (suffix or m).end()):
            consumed.add(m.start())
            continue
        valid = valid_birth_date(m)
        if bar and (not valid or not JOINT_END.match(text, max(place[1], (suffix or m).end()))):
            continue
        if valid:
            # В отделённом текстовом поле сохраняем словесную дату целиком.
            # На бланке с обычным пробелом граница остаётся после цифр.
            column = place and "\n" not in head[0] and (bar or head[0].endswith(("  ", "\t")))
            end = suffix.end() if (head["sep"] or column) and m["name"] and suffix else m.end()
            out.add("ДАТА_РОЖДЕНИЯ", (m.start(), end), 3)
        if place:
            out.add("МЕСТО_РОЖДЕНИЯ", place, 4)
    return consumed


def distinctive(kind, value):
    if kind == "VIN":
        return value.isascii() and any(c.isalpha() for c in value)
    if kind == "ОСАГО":
        return value[:3].upper().translate(CYRILLIC) in POLICIES
    if kind == "ПТС":
        if value.isdecimal():
            return bool(re.match(r"16430[1-4]", value)) and int(value[:-1]) % 11 % 10 == int(value[-1])
        return bool(re.fullmatch(r"\d{2}[ -]?[а-ик-щэ-яabekmhopctyx]{2}[ №-]{0,4}\d{6}", value, re.I))
    return False


def detect(out: Matches):
    text = out.text
    # Разбор присваиваний может оставить только последнее слово «индекс»,
    # а вертикальная форма связать код подразделения с заголовком «Паспорт».
    if out.items:
        out.items = [(rank, s) for rank, s in out.items
                     if not (s.type == "ИНДЕКС" and NON_POSTAL.search(out.left(s.start))
                             or s.type == "ПАСПОРТ_НОМЕР" and OTHER_CAPTION.fullmatch(
                                 out.left(s.start).rstrip(" \n\r:").split("\n")[-1].strip()))]
    dates = passport_lines(out)
    consumed = joint_birth(out)
    birth_dates(out, dates, consumed)
    for bounds in birth_places(text):
        if bounds[0] not in consumed:
            out.add("МЕСТО_РОЖДЕНИЯ", bounds, 4)
    for m in VEHICLE.finditer(text):
        out.add("ГОСНОМЕР", m.span())
    for kind, key, rx in FIELDS:
        for m in rx.finditer(text):
            if kind == "VIN" and hex_vin(m[0]):
                continue
            left = out.left(m.start())
            if key.search(left):
                out.add(kind, m.span(), 3)
            elif distinctive(kind, m[0]) and not (OTHER.search(left) or OTHER_DOC.search(left)):
                out.add(kind, m.span())
    for m in PLATE_VALUE.finditer(text):
        if PLATE_KEY.search(out.left(m.start())):
            out.add("ГОСНОМЕР", m.span(), 3)
    for m in FOREIGN.finditer(text):
        left = out.left(m.start())
        # Девять цифр допустимы у загранпаспорта. ВУ имеет шестизначный номер.
        if FOREIGN_PASSPORT_KEY.search(left):
            out.add("ПАСПОРТ_НОМЕР", m.span(), 3)
    for m in PAIR.finditer(text):
        kind = document_kind(out.left(m.start()), complete=bool(m[2]))
        # Не выдаём обрывок документа, если границу с номером не разобрали.
        if not m[2] and re.match(r"[./-] *\d{6}\b", text[m.end():m.end()+12]):
            continue
        if kind and (kind == "ВУ" or m[1][-1].isdecimal()):
            out.add(kind + "_СЕРИЯ", m.span(1), 3)
            if m[2]:
                out.add(kind + "_НОМЕР", m.span(2), 3)
    for m in NUMBER.finditer(text):
        left = out.left(m.start())
        kind = document_kind(left)
        if kind:
            out.add(kind + "_НОМЕР", m.span(), 3)
        if kind or OTHER.search(left) or OTHER_DOC.search(left) or NON_POSTAL.search(left):
            continue
        if ZIP.search(left) or ADDRESS_COUNTRY.search(left):
            out.add("ИНДЕКС", m.span(), 3)
        elif (CITY.match(text, m.end()) or ADDRESS_END.search(left) or ADDRESS_START.match(text, m.end())
              or ADDRESS_PARTS.match(text, m.end())):
            out.add("ИНДЕКС", m.span(), 1)
    for a, b, rank in issuing_authorities(text):
        out.add("ПАСПОРТ_КЕМ_ВЫДАН", (a, b), rank)

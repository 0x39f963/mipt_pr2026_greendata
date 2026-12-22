"""Проверки роли и формы значения в координатах исходного текста."""
import re

from .contracts import Span

# Граница слова, для которой подчёркивание тоже разделитель: exp_date, card_expiry.
_START = r"(?<![^\W\d_])"
_MONTH_YEAR = re.compile(r"\d{1,2}\s*[./-]\s*\d{2,4}")
_DAY_MONTH = re.compile(r"\d{1,2}(?:\.?\s+[^\W\d_]{3,9}\.?)?")
# Вплотную стоящие день или год. Хвост номера карты длиннее, три цифры справа похожи на CVV.
# Цифра вплотную — только до \Z: «$» совпадает и перед переводом строки, тогда срок в начале строки
# после строки с цифрой на конце («Номер: 4000…7899\n05/29») считался бы куском даты. Часть даты
# с разделителем на конце прошлой строки («12.\n05.2026») по-прежнему снимает находку.
_DATE_LEFT = re.compile(r"\d\Z|(?<!\d)(?:\d{1,2}|(?:19|20)\d{2})[./-]$")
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
# Месяц и год без подписи срока. Карту выпускают на 3–5 лет, поэтому год срока 20…39 (2020…2039);
# «03-14» или «12-05» в выписке — это месяц и день операции, а не срок.
# Компоненты в одной строке: «05\n/19» после OCR может склеить разные строки.
_YEAR_FORM = re.compile(r"(?:0?[1-9]|1[0-2])[ \t]*([./ -])[ \t]*(\d{2}|\d{4})")
# Подпись срока для проверки года — шире _EXPIRY_CUE: без слова «карта», по-английски, с пояснением
# формата «(ММ/ГГ)», через «|», табуляцию, тире, перенос строки и отступ после OCR.
_TERM_WORD = (r"(?:срок\w*(?:[ \t]+(?:действи|окончани)\w*)?(?:[ \t]+карт\w*)?(?:[ \t]+(?:до|истека\w*))?|"
              r"действ\w*[ \t]+до|"
              r"годн\w*(?:[ \t]+до)?|годен(?:[ \t]+до)?|(?:card[ _-]?)?exp(?:iry|ires|iration)?(?:[ _-]?date)?|"
              r"(?:valid|good)(?:[ _-]?(?:thru|through|until|till|to))?)")
_TERM_CAPTION = re.compile(
    rf"{_START}{_TERM_WORD}(?![^\W\d_])(?:[ \t]*\([^()\n]{{0,15}}\))?[ \t:=|*—–-]*(?:\r?\n[ \t]*)?\Z", re.I)
# Шапка столбца срока: подпись без значения даты, цифры номера столбца или страницы допустимы.
_EXPIRY_HEADER = re.compile(
    rf"{_START}(?:срок\w*|exp(?:iry|ires|iration)?(?![^\W\d_])|valid\w*|good[ _-]?(?:thru|through|until)|"
    r"действ\w*[ \t]+до|годн\w*|годен)", re.I)
_ANY_DATE = re.compile(r"\d{1,2}[ \t]*[./-][ \t]*\d{2,4}")
_OTHER_ROLE = re.compile(
    rf"{_START}(?:гарант\w*|период\w*|договор\w*|предложени\w*|тариф\w*|ключ\w*|сертификат\w*|токен\w*|"
    r"лицензи\w*|кешб[эе]к\w*|балл\w*|цен[аыуе]?\b|аренд\w*|отч[её]т\w*|график\w*|соглашени\w*|полис\w*|"
    r"прав[аоы]?\b|замен\w*|сгорани\w*|резерв\w* копи|доверенност\w*|пропуск\w*|key|token|cert\w*)", re.I)


def filter_expiry(text: str, spans: list[Span], series: bool = True) -> list[Span]:
    """Срок карты по соседям: номер карты, своя подпись, строка операции, чужая роль.

    Нужен весь список находок, поэтому проверка идёт один раз, после объединения источников.
    Без явной причины находка остаётся.
    """
    if not any(s.type == "КАРТА_СРОК" for s in spans):
        return spans
    cards = [s for s in spans if s.type == "КАРТА_PAN"]
    dropped, used = (_date_series(text, spans, cards) if series else set()), set()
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
    # Год проверяется только у «ММ-ДД» в строке операции без CVV: архивные «ММ/ГГ», «ММ.ГГ» и годы
    # из четырёх цифр по одной форме не снимаются. Подпись срока, шапка столбца и первая дата
    # после полного номера карты год не ограничивают.
    form = _YEAR_FORM.fullmatch(value.strip())
    if (form and _MONTH_DAY.fullmatch(value.strip()) and not before and not _card_year(form[2])
            and (_OPERATION.search(line) or _PURCHASE.search(line)) and not _CODE_NEAR.search(line)
            and not _has_term(left) and not (start and _header_above(text, start))):
        return False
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


# Последние четыре цифры маски или полного номера карты; после маски любые пробелы, в том числе неразрывные.
_GAP = "[ \\t\u00a0\u202f]"
_CARD_TAIL = re.compile(
    rf"(?:[*•xх]{{2,}}{_GAP}*|\d{{4}}{_GAP}?-?\d{{2}}[*•xх\d]{{2}}{_GAP}?-?[*•xх\d]{{4}}{_GAP}?-?)(\d{{4}})(?!\d)", re.I)


def _header_above(text, start) -> bool:
    """Строкой выше в пределах 12 строк есть шапка столбца срока без самой даты."""
    lines = text[max(0, start - 3000):start].translate(_SPACES).split("\n")[-13:-1]
    # Дата проверяется в своей ячейке: «Остаток на 01.12.2026» в соседнем столбце шапку не отменяет.
    return any(
        _EXPIRY_HEADER.search(cell) and not _ANY_DATE.search(cell)
        for line in lines
        for cell in re.split(r"[|\t;]", line)
    )


def _has_term(left):
    """Подпись срока: та же, что у финансовых правил (кавычки, типографские знаки, «срок у неё»), или своя."""
    # Импорт внутри функции: pii.rules.core сам импортирует этот модуль.
    from .rules.core import NORMALIZE
    from .rules.finance import EXPIRY

    norm = left.translate(NORMALIZE)
    return EXPIRY.search(norm) or _TERM_CAPTION.search(norm)


# Месяц и день операции; год из четырёх цифр и «ММ/ГГ» серией не снимаются.
_MONTH_DAY = re.compile(r"(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])")
_MONEY = re.compile(r"(?<![\d.,])\d{1,3}(?:[ \u00a0]?\d{3})*[.,]\d{2}(?![\d.,])")
_PURCHASE = re.compile(r"\bпокупка\b", re.I)
_STATEMENT = re.compile(r"\b(?:statement|выписк\w*)\b", re.I)
_CODE_NEAR = re.compile(r"\b(?:cvv2?|cvc2?|код\w* безопасности)\b", re.I)


def _date_series(text, spans, cards) -> set:
    """Даты операций выписки, принятые за срок: три и больше «ММ-ДД» без подписи срока,
    по одной на строке, у строки карты или в одном столбце.

    Снимается только дата с признаком операции: слово операции или сумма в своей строке;
    сумма строкой ниже — только в выписке, при найденной карте и без CVV на той строке. Не входят в серию первая дата после
    полного номера карты и дата рядом с CVV. Список разных карт и таблица с шапкой срока
    (в пределах 12 строк выше) остаются целиком: в выписке одна-две карты повторяются,
    а в списке большинство карт разные (перевыпущенная карта может встретиться дважды).
    """
    statement = bool(_STATEMENT.search(text))
    group = []
    for span in spans:
        if span.type != "КАРТА_СРОК" or not _MONTH_DAY.fullmatch(text[span.start:span.end].strip()):
            continue
        start = text.rfind("\n", 0, span.start) + 1
        end = text.find("\n", span.end)
        line = text[start:end if end >= 0 else len(text)]
        if any(start <= c.end <= span.start and span.start - c.end <= 60 for c in cards) or _CODE_NEAR.search(line):
            continue
        group.append(span)
    out = set()
    if len(group) >= 3:
        starts, tails, columns, proof = set(), [], set(), []
        for span in group:
            start = text.rfind("\n", 0, span.start) + 1
            above = text.rfind("\n", 0, max(start - 1, 0)) + 1 if start else start
            end = text.find("\n", span.end)
            end = end if end >= 0 else len(text)
            below = text.find("\n", end + 1) if end < len(text) else end
            left = text[max(0, span.start - 70):span.start]
            if _EXPIRY_CUE.search(left) or _has_term(left) or (start and _header_above(text, start)):
                break
            starts.add(start)
            columns.add(span.start - start)
            near = text[above:end]
            pan = [c for c in cards if above <= c.start and c.end <= span.start]
            tail = text[pan[-1].end - 4:pan[-1].end] if pan else None
            found = _CARD_TAIL.findall(near)
            tails.append(tail or (found[-1] if found else None) or ("card" if _CARD_LINE.search(near) else None))
            # Признак операции — в своей строке; сумма строкой ниже засчитывается только в выписке,
            # при найденной карте и без CVV на той строке.
            around = text[start:span.start] + " " + text[span.end:end]
            next_line = text[end:below if below >= 0 else len(text)]
            proof.append(bool(_OPERATION.search(around) or _MONEY.search(around)
                              or (statement and found and _MONEY.search(next_line) and not _CODE_NEAR.search(next_line))))
        else:
            digits = [t for t in tails if t and t != "card"]
            card_list = len(digits) >= 2 and len(set(digits)) > len(digits) / 2
            if len(starts) == len(group) and not card_list and (all(tails) or len(columns) == 1):
                out.update(span for span, ok in zip(group, proof) if ok)
    return out


def _card_year(year: str) -> bool:
    return 20 <= int(year[-2:]) <= 39 and (len(year) == 2 or year.startswith("20"))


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

_W = r"(?<![^\W\d_])"
_E = r"(?![^\W\d_])"
# Граница ячейки или строки, как в pii/rules/layout.py: табуляция, два пробела и больше, перевод строки.
_CELL = re.compile(r"\t| {2,}|\r|\n")
# Подразделение, должность или товар прямо перед значением в той же ячейке: это не сфера деятельности.
_UNIT = re.compile(
    rf"{_W}(?:отдел(?:а|у|ом|е|ы|ов|ам|ами|ах)?|служб(?:а|ы|е|у|ой|ам|ами|ах)?|"
    rf"департамент(?:а|у|ом|е|ы|ов|ам|ами|ах)?|ваканси(?:я|и|ю|ей|й)|управлени(?:е|я|ю|ем|и)|"
    rf"наименование товара){_E} ?:? ?[«\"]?\Z", re.I)
# Код сектора или сегмента («Sector: AB-12») — не отрасль. Любая другая подпись код сохраняет.
_CODE = re.compile(r"[^\W\d_]{1,6}-\d{2,}")
_SECTOR = re.compile(r"""\b(?:sector|сегмента?)\b[ "'«:=–—-]*\Z""", re.I)

# Слова об оплате труда. Защищают находку, если стоят ближе к ней, чем чужая выплата.
_PAY = re.compile(
    rf"{_W}(?:оклад\w*|зарплат\w*|заработн\w*|зп|з/п|зарабатыва\w*|оплат\w* труда|труда|ставк\w*|"
    rf"на[ \u00a0\u202f]+руки|получа\w*|плат(?:ят|ит|им|или)|salary|salaries|wages?|pay|payroll|compensation){_E}",
    re.I)
# Явное название оплаты труда левее чужого слова: «ставка на время обучения 50 000».
_SALARY = re.compile(
    rf"{_W}(?:оклад\w*|зарплат\w*|заработн\w*|зп|з/п|зарабатыва\w*|оплат\w* труда|ставк\w*|"
    rf"плат(?:ят|ит|им|или)|salary|wages?|pay){_E}", re.I)
_NOT_PAY = re.compile(
    rf"{_W}(?:компенсаци\w*|парковк\w*|обучени\w*|материальн\w* помощ\w*|штраф\w*|проезд\w*|"
    rf"аренд\w* жиль\w*|доставк\w*|прокат\w*|сумма к оплате){_E}", re.I)
# Эти слова называют и место работы («служба доставки», «после обучения»). Расходом сумму делает
# только явный признак: компенсация, оплата, стоимость или «стоило».
_AMBIGUOUS = re.compile(r"(?:проезд|парковк|обучени|доставк|прокат)", re.I)
_EXPENSE = re.compile(rf"{_W}(?:компенсаци\w*|оплат[аыуе]|стоимост\w*|цен[аыу]){_E}[^\d]*\Z", re.I)
_COST = re.compile(rf"{_W}(?:стоил[аои]?|обош[её]л\w*|обошл\w*){_E}", re.I)
# Конец фразы или ячейки: слово из прошлого предложения или соседнего поля значение не описывает.
_CLAUSE = re.compile(r"[;|\n\r!?\t]| {2,}|\.(?=\s)")
_TO_CYRILLIC = str.maketrans("aAeEoOpPcCxXyBHKkMT", "аАеЕоОрРсСхХуВНКкМТ")
_TO_LATIN = str.maketrans("аАеЕоОрРсСхХуВНКкМТ", "aAeEoOpPcCxXyBHKkMT")


def _script(word: str) -> str:
    """OCR путает буквы в обе стороны: «Оклaд» читаем как «Оклад», «Sаlary» как «Salary».

    Слово приводим к алфавиту, которого в нём больше; длина не меняется.
    """
    cyr = len(re.findall("[а-яё]", word, re.I))
    lat = len(re.findall("[a-z]", word, re.I))
    if not cyr or not lat:
        return word
    return word.translate(_TO_CYRILLIC if cyr >= lat else _TO_LATIN)


def _cyrillic(part: str) -> str:
    return re.sub(r"\w+", lambda m: _script(m[0]), part)


def wrong_industry(text: str, start: int, end: int) -> bool:
    """Отрасль — сфера деятельности организации, а не название отдела, вакансии или код сектора.

    Смотрим только текущую ячейку: подпись соседнего столбца к значению не относится.
    """
    left = _CELL.split(_cyrillic(text[max(0, start - 40):start]))[-1]
    return bool(_UNIT.search(left)) or _sector_code(text[start:end], left)


def _sector_code(value: str, left: str) -> bool:
    return bool(value.isupper() and _CODE.fullmatch(value) and _SECTOR.search(left))


def wrong_salary(text: str, start: int, end: int) -> bool:
    """Зарплата — плата за труд человека, в том числе число без подписи, понятное по фразе.

    Снимаем только чужую выплату в той же фразе или ячейке: компенсацию, штраф, оплату обучения,
    проезда, доставки, сумму к оплате услуги. Слово об оплате труда ближе к значению, справа от него
    или подпись на строке выше находку сохраняют.
    """
    value = text[start:end]
    window = _cyrillic(text[max(0, start - 90):start])
    left = _CLAUSE.split(window)[-1]
    right = _CLAUSE.split(_cyrillic(text[end:end + 40]), 1)[0]
    if re.search(r"\bкод[ \t:№]*\Z", left, re.I) and re.fullmatch(r"\d{6}", value):
        return True
    if _PAY.search(right[:25]):
        return False
    if not left.strip():
        # Значение в начале строки или ячейки: подпись бланка стоит строкой выше.
        lines = window.split("\n")
        if len(lines) > 1 and _PAY.search(lines[-2]):
            return False
    neg = None
    for neg in _NOT_PAY.finditer(left):
        pass
    if not neg or len(left) - neg.end() > 40:
        return False
    between = left[neg.end():]
    if re.search(r"\d", between) or _PAY.search(between):
        return False
    before = left[:neg.start()]
    # «За вычетом штрафа», «без компенсации проезда»: выплата исключена из суммы, сумма — заработок.
    if re.search(r"\b(?:за\s+вычетом|после(?:\s+(?:вычета|удержания))?|без(?:\s+уч[её]та)?|с\s+уч[её]том)\s+"
                 r"(?:компенсаци\w*\s+)?\Z", before, re.I):
        return False
    if neg[0].lower() == "сумма к оплате" and not re.fullmatch(r"[ :=–—-]*", between):
        # Подпись счёта относится только к значению вплотную за ней.
        return False
    if _AMBIGUOUS.match(neg[0]) and not (_EXPENSE.search(before) or _COST.search(between)):
        return False
    # «Зарплата на время обучения 50 000»: чужое слово уточняет оплату труда, а не заменяет её.
    pay = None
    for pay in _SALARY.finditer(before):
        pass
    return not (pay and not re.search(r"\d", before[pay.end():]))


def _allowed(text: str, span: Span) -> bool:
    if wrong_number_role(text, span.type, span.start, span.end):
        return False
    kind = span.source.split(":", 1)[0]
    # Находку под подписью поля (источник label) форма не снимает; кроме кода после «Sector:».
    if span.type == "ОТРАСЛЬ" and wrong_industry(text, span.start, span.end):
        if kind != "label" or _sector_code(text[span.start:span.end], text[max(0, span.start - 40):span.start]):
            return False
    if span.type == "ЗАРПЛАТА" and kind != "label" and wrong_salary(text, span.start, span.end):
        return False
    context = kind == "context"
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


# Неразрывные и узкие пробелы как обычные, смещения не меняются (как NORMALIZE в pii.rules.core,
# импорт оттуда дал бы цикл).
_SPACES = str.maketrans(dict.fromkeys("\u00a0\u202f\u205f" + "".join(map(chr, range(0x2002, 0x200b))), " "))


# Учётные данные. Пароль-фраза «Слово слово 1234»: значение идёт до числа, а не до первого пробела.
# Подпись — целое слово с учётом кириллицы и латиницы: «Passport», «Boarding pass», «ПропускPASS»,
# «Парламент» не подписи. «_pass» в имени переменной (DB_PASS=) подходит.
_L = r"[^\W\d_]"
# Формы слова «пароль» с правой границей: «Парольная политика» не подпись.
_PASSWORD_FORMS = r"(?:ь|я|ю|е|ем|и|ей|ям|ями|ях)"
_SECRET_WORD = (rf"(?<!{_L})(?:парол{_PASSWORD_FORMS}(?!{_L})|пар(?:л|ль)(?!{_L})|пар\.)|"
                rf"(?:(?<!{_L})(?:password|passwd|pwd|passphrase)|(?<=_)pass(?:word)?)(?!{_L})")
# Пробелы уже приведены к обычным. После числа не идут ещё цифры, звёздочки, «.1»
# («от 120 000 руб.», «4276 **** 1234», «192.168…»), денежная единица или период оплаты.
_PHRASE_VALUE = (r"[A-ZА-ЯЁ][a-zа-яё]{2,} {1,2}[a-zа-яё]{2,12} {1,2}\d{3,5}(?![\w-])"
                 r"(?![ \t]*[\d*]|[.,/:]\d|[ \t]*(?i:руб|р\.|₽|\$|€|тыс|млн|k\b|usd|eur|в мес|/мес|в год))")
# Явная подпись: слово «пароль», до 40 знаков пояснения в том же предложении («пароль от портала»,
# «пароль архива») и разделитель; после двоеточия значение может стоять на следующей строке.
_PASSPHRASE = re.compile(
    rf"(?i:{_SECRET_WORD})[\"']?[^\n.;!?:=«\"—]{{0,40}}?(?:[ \t]*[:=—][ \t]*\r?\n?[ \t]*|[ \t]+)[«\"']?"
    rf"({_PHRASE_VALUE})")
# Без подписи рядом: фраза начинает строку или стоит после двоеточия, тире, кавычки,
# а выше в пределах 120 знаков есть слово «пароль» без другой подписи поля между ними,
# либо прямо перед фразой «вот новый:», «держи доступ:».
_LOOSE_PHRASE = re.compile(rf"(?:^|(?<=[\n:—«\"'])|(?<=[:—«\"'] ))({_PHRASE_VALUE})", re.M)
_PASSWORD_WORD = re.compile(
    rf"(?<!{_L})(?:(?:парол|паорл){_PASSWORD_FORMS}(?!{_L})|прль|п-ль)|(?<!{_L})(?:password|passwd|pwd|passphrase)(?!{_L})", re.I)
_HANDOVER = re.compile(r"(?<![^\W\d_])(?:вот нов(?:ый|ое)|держи(?: ещё один)? доступ)[ \t]*[:—][ \t]*\r?\n?[ \t]*[«\"']?$",
                       re.I)
# Подпись другого поля на следующей строке или в той же строке после «;», «|», табуляции, двойного пробела.
_OTHER_LABEL = re.compile(
    r"\n[^\n:=]{0,40}[:=]"
    r"|(?:[;|]|\t|  )[^\n:=]{1,40}[:=]"
    r"|[ \t](?i:адрес|address|город|city)[ \t]*[:=]"
)
# Второе слово — срок действия или соседний реквизит: «Лето действует 365 дней», «Иванов доб 123».
_NOT_PHRASE_SECOND = {"действует", "expires", "valid", "until", "до", "доб", "тел", "добавочный", "код", "пин"}
_PAY_WORD = re.compile(r"(?<![^\W\d_])(?:оклад|зарплат|заработ|ставк|доход|преми|сумм|цен[аеуы]|стоимост|"
                       r"плат[аеуыи]|выплат)\w*", re.I)
# «Пароль: Смените его 2026» — указание, а не значение; «Ваш пароль 1234» — подпись, а не значение.
_IMPERATIVE = re.compile(r"[^\W\d_]+(?:ите|йте)", re.I)
# Источники-модели. Остальные (label, check, format, правила r4:, tc3: и т. п.) — подтверждённые.
_MODEL_SOURCES = {"context", "nym", "password_nym", "rubert", "gliner", "guard", "fastino", "oeg", "model"}
# Первое слово фразы модель может принять за имя или организацию.
_FIRST_WORD_TYPES = {"ИМЯ", "ФАМИЛИЯ", "ОРГАНИЗАЦИЯ"}


def _model(span: Span) -> bool:
    head, _, tail = span.source.partition(":")
    return head in _MODEL_SOURCES or tail == "nym"


def _phrase_candidates(text: str):
    """(начало, конец, явная подпись) для каждой формы «Слово слово 1234» рядом с паролем."""
    norm = text.translate(_SPACES)
    found = [(*m.span(1), True) for m in _PASSPHRASE.finditer(norm)]
    for m in _LOOSE_PHRASE.finditer(norm):
        a = m.start(1)
        if any(x < m.end(1) and a < y for x, y, _ in found):
            continue
        window = norm[max(0, a - 120):a]
        words = list(_PASSWORD_WORD.finditer(window))
        if _HANDOVER.search(window) or words and not _OTHER_LABEL.search(window[words[-1].end():]):
            found.append((a, m.end(1), False))
    for a, b, labelled in sorted(found):
        words = norm[a:b].split()
        if _IMPERATIVE.fullmatch(words[0]) or _PAY_WORD.search(norm[a:b]) or _PASSWORD_WORD.fullmatch(words[1]):
            continue
        if words[1].casefold() in _NOT_PHRASE_SECOND:
            continue
        yield a, b, labelled, a + len(words[0])


def passphrases(text: str, spans=()) -> list[tuple[tuple[int, int], list[Span]]]:
    """Фразы и находки, которые они заменяют.

    Заменяется только первое слово фразы: пароль, обрезанный на пробеле (любой источник),
    или, при явной подписи, имя или организация от модели. Любое другое пересечение
    оставляет исходные находки, фраза не ставится.
    """
    out = []
    for a, b, labelled, first in _phrase_candidates(text):
        over = [s for s in spans if s.start < b and a < s.end]
        if any(s.type == "ПАРОЛЬ" and (s.start, s.end) == (a, b) for s in over):
            continue
        replace = [s for s in over if s.start == a and s.end == first and (
            s.type == "ПАРОЛЬ" or labelled and s.type in _FIRST_WORD_TYPES and _model(s))]
        if len(replace) == len(over):
            out.append(((a, b), replace))
    return out


def filter_access(text: str, spans: list[Span]) -> list[Span]:
    """Последний шаг для пароля: видна вся строка и все находки источников.

    Вызывается один раз, в самом конце: раньше занятый фразой интервал мешал бы
    следующим правилам (сумма оклада). Удаляет только первое слово найденной фразы.
    """
    found = passphrases(text, spans)
    if not found:
        return spans
    drop = {id(s) for _, replace in found for s in replace}
    return [s for s in spans if id(s) not in drop] + [Span(a, b, "ПАРОЛЬ", .9, "label") for (a, b), _ in found]

"""Проверка роли предложенного Guard фрагмента. Порог модели задает вызывающий код."""

import re

from pii.contracts import Span


# Не заимствуем смысл из предыдущего предложения, ячейки или соседнего поля.
BREAK = re.compile(r"[;|!?\r\n\t]|\.(?=\s)")
NEXT_FIELD = re.compile(r",\s*(?=\w+[ \t]*[:=])")
MENTION = re.compile(
    r"\b(?:книг\w*|учебник\w*|курс(?:а|е|ом|ы)?|лекци\w*|раздел\w*|файл\w*|"
    r"заголов\w*|цитат\w*|термин\w*|слов(?:о|а|ом|осочетани\w*)|вопрос\w*|"
    r"викторин\w*|тест(?:а|е|ом)?|пример\w*|тем[аыеу]|семинар\w*)\b", re.I
)
NEGATIVE = re.compile(r"\b(?:не|ни|вместо|никогда|отрица\w*)\b", re.I)
FILE_END = re.compile(r'^[»”"]?\.\w{1,8}\b')
SEPARATOR = r"""["'«»“”\s:=–—-]*\Z"""

OF_COMPANY = r"(?:компании|предприятия|организации|работодателя)"
INDUSTRY_FIELD = re.compile(
    r"\b(?:(?:отрасль|индустрия|сектор|специализация|сфера|"
    r"(?:сфера|вид|направление)(?: экономической)? деятельности|industry|sector)"
    rf"(?: {OF_COMPANY})?|профиль {OF_COMPANY})" + SEPARATOR, re.I
)
EMPLOYER = r"компани\w*|фирм\w*|организаци\w*|предприяти\w*|работодател\w*|завод\w*|ооо|ао|пао"
# Между организацией и действием допускаем название, но не придаточное с другим субъектом.
INDUSTRY_ACTION = re.compile(
    rf"\b(?:{EMPLOYER})\b"
    r'(?:\s+(?:«[^«»]{1,55}»|"[^"]{1,55}"))?\s+'
    r"(?:работа\w* в (?:сфере|отрасли|секторе)|занима(?:ется|ются|лся|л[аи]сь)|специализиру\w* на|"
    r"относ(?:ится|ятся) к (?:сфере|отрасли|сектору)|вед[её]т деятельность в)\s*[«“\"]?\s*\Z", re.I
)
INDUSTRY_AFTER = re.compile(
    rf"^\s*(?:[-–—]|это)\s*(?:основн\w+ )?(?:отрасль|профиль|сфера деятельности) (?:{EMPLOYER})\b",
    re.I
)

JOB_FIELD = re.compile(
    r"\b(?:должност[ьи]|позици[яию]|профессия|job[ _]title|position)"
    r"(?: (?:сотрудника|работника|в компании))?" + SEPARATOR, re.I
)
JOB_ACTION = re.compile(
    r"\b(?:работа(?:ет|ю|л[аи]?)|назначен[аы]?|назначили|принят[аы]?|"
    r"трудоустроен[аы]?|перевед[её]н[аы]?|устроил(?:ся|ась)|служит)"
    r"(?: (?:как|в качестве|на пост|на работу|штатным))?\s+\Z", re.I
)
JOB_AFTER = re.compile(
    r"^\s+(?:подписал[аи]?|направил[аи]?|сообщил[аи]?|утвердил[аи]?|"
    r"подготовил[аи]?|вед[её]т|назначен[аы]?|работает)\b", re.I
)
# В заголовке штатного документа может быть должность без конкретного сотрудника.
STAFF_HEADER = re.compile(
    r"\b(?:штатное расписание|должностная инструкция|регламент)[.:]\s*"
    r"(?:должность|позиция)\s*[:=–—-]?\s*\Z", re.I
)
VACANCY = re.compile(
    r"\b(?:требовани\w*|ваканси\w*|вакант\w*|желаем\w*|ищем|требуется|нужен|кандидат\w*|"
    r"открыт\w* (?:позици\w*|должност\w*)|набор|подбор|соискател\w*|"
    r"резюме на|предлагаем работу|приглашаем)\b", re.I
)


def _context(text: str, span: Span, kind: str) -> tuple[str, str] | None:
    if span.type != kind or not 0 <= span.start < span.end <= len(text):
        return None
    value = text[span.start:span.end]
    if not any(c.isalpha() for c in value) or BREAK.search(value) or NEXT_FIELD.search(value):
        return None
    before = text[max(0, span.start - 120):span.start]
    after = text[span.end:span.end + 80]
    if FILE_END.match(after):
        return None
    # Сохраняем «Вакансия, должность» и «Вопрос, отрасль» до проверки роли поля.
    lead = BREAK.split(before)[-1]
    tail = NEXT_FIELD.split(after, 1)[0]
    stop = BREAK.search(tail)
    if stop and stop[0] == "?":
        return None
    right = tail[:stop.start()] if stop else tail
    if MENTION.search(lead) or MENTION.search(right):
        return None
    if kind == "ДОЛЖНОСТЬ" and (STAFF_HEADER.search(before) or VACANCY.search(lead + value + right)):
        return None
    left = NEXT_FIELD.split(lead)[-1]
    if NEGATIVE.search(left) or NEGATIVE.search(value) or NEGATIVE.search(right):
        return None
    return left, right


def allow_industry(text: str, span: Span) -> bool:
    """Значение поля или указание, чем занимается организация."""
    context = _context(text, span, "ОТРАСЛЬ")
    if context is None:
        return False
    left, right = context
    # Код из одной буквы и цифр может обозначать участок или место.
    if re.fullmatch(r"[a-zа-яё][-–]?\d+", text[span.start:span.end], re.I):
        return False
    return bool(INDUSTRY_FIELD.search(left) or INDUSTRY_ACTION.search(left) or INDUSTRY_AFTER.match(right))


def allow_job(text: str, span: Span) -> bool:
    """Дополнительная должность сотрудника при понижении порога Guard."""
    context = _context(text, span, "ДОЛЖНОСТЬ")
    if context is None:
        return False
    left, right = context
    if re.search(r"\b(?:кажд\w*|любо[йея]|все)\s+\Z", left, re.I):
        return False
    return bool(JOB_FIELD.search(left) or JOB_ACTION.search(left) or JOB_AFTER.match(right))

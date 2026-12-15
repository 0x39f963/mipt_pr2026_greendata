"""Наименование с правовой формой и поля анкеты работодателя."""

import re

from .core import Matches

# Название в кавычках может занимать несколько строк одной ячейки.
QUOTED = r'(?:«[^«»;|]{1,180}»|"[^";|]{1,180}"|“[^“”;|]{1,180}”)'
FORM = (r"(?:(?:публичное|непубличное|открытое|закрытое)\s+)?акционерное\s+общество|"
        r"общество\s+с\s+ограниченной\s+ответственностью|"
        r"(?:(?:федеральное|государственное|муниципальное|бюджетное|казенное|"
        r"автономное|образовательное|унитарное)\s+){1,5}(?:учреждение|предприятие)|"
        r"ООО|[ПЗО]?АО|АНО|Ф?ГБУЗ?|МБУ|Ф?ГУП|МУП|НКО|АКБ|КБ")
# Между формой и собственным именем бывают профиль и вид предприятия.
PROFILE = (r"(?:(?:[а-яё-]+\s+){0,2}(?:компания|завод|центр|комбинат|фабрика|"
           r"предприятие|агентство|бюро|дом|институт|университет|школа|больница)|АКБ|КБ|банк)")
LEGAL = re.compile(rf'\b(?:{FORM})\b\s*(?:(?:{PROFILE})\s+)?{QUOTED}', re.I)
# При чтении нескольких колонок между двумя строками шапки может попасть
# строка соседней колонки. Отдельные интервалы не захватывают её содержимое.
HEADER = re.compile(r'^(?P<form>(?:(?:публичное|закрытое|открытое) )?акционерное общество|'
                    r'общество с ограниченной ответственностью)[ \t]*\r?\n'
                    r'[^\r\n]{1,120}\r?\n[ \t]*(?P<name>«[^\n«»]{2,120}»)[ \t]*\r?$',
                    re.I | re.M)
# В косвенных падежах форма в договоре согласуется с родовым словом.
INFLECTED = re.compile(rf'\b(?:(?:публичного|закрытого|открытого)\s+)?акционерного\s+общества\s+{QUOTED}|'
                        rf'\bобщества\s+с\s+ограниченной\s+ответственностью\s+{QUOTED}', re.I)
POSTFIX_BANK = re.compile(rf'\b(?:банк|АКБ|КБ)\s+{QUOTED}(?:\s*\((?:ООО|[ОПЗ]?АО)\))?', re.I)
BANK_FIELD = re.compile(r"\b(?:банк(?: получателя)?|bank[ _]name|кредитная организация)\s*[:=]\s*$", re.I)
BANK = re.compile(r'\b(?:[а-яё-]*банк|[а-яё-]*bank|АКБ|КБ)\b', re.I)
# Без кавычек опираемся на регистр и реквизиты либо подпись поля.
NAME = r'[А-ЯЁA-Z][\w-]+(?:[ \t]+[А-ЯЁA-Z][\w-]+){0,5}'
# У строк Windows перед концом строки остается \r. Учитываем его вне значения.
PLAIN = re.compile(rf'\b(?:{FORM})\b\s+({NAME})(?=\s*[,;(]?\s*(?:ИНН|ОГРН|КПП|БИК)\b|[ \t]*(?:\r?$|[;,]))',
                   re.M)
NAME_KEY = r"организация|работодатель|наименование организации|банк(?: получателя)?|bank[ _]name|кредитная организация|partner|counterparty|company[ _]name"
FIELD = re.compile(rf'(?i:\b(?P<key>{NAME_KEY}))'
                   rf'[ \t]*(?:[:=][ \t]*(?:\r?\n[ \t]*)?|\r?\n[ \t]*)(?P<name>{QUOTED}|{NAME})(?=[ \t]*(?:\r?$|[;,|]))', re.M)
NAMED = re.compile(rf"""(?i:\b(?P<key>{NAME_KEY}|issuer))["']?[ \t]*[:=][ \t]*(?:\r?\n[ \t]*)?(["'])"""
                   r"""(?P<name>[А-ЯЁA-Z][^;|\n'"]{1,120})\2""")

# Разделитель обязателен, чтобы не принимать обсуждение профессии за значение поля.
JOB = r"должность(?: сотрудника)?|позиция(?: сотрудника)?|job[ _]title|position|title"
WORK_KEY = (rf"{JOB}|отрасль|индустрия|(?:сфера|вид)(?: экономической)? деятельности"
            r"(?: \(отрасль\))?|industry|sector")
WORK = re.compile(rf'\b(?P<key>{WORK_KEY})'
                  r'(?: (?:компании|организации))?["\x27]?[ \t]*(?:[:=–—][ \t\n]*|\n[ \t]*)'
                  r'["«]?(?P<value>[\w /&+-]{2,90})(?=[ \t]*(?:\r?$|[.,;"»|]))', re.I | re.M)
EMPTY = re.compile(r'нет|не (?:указан[ао]?|заполнен[ао]?|определен[ао]?)|отсутствует|null|none', re.I)
PROFESSION = re.compile(r"\b(?:инженер|директор|менеджер|администратор|аналитик|руководитель|"
                        r"бухгалтер|разработчик|программист|консультант|специалист|юрист|"
                        r"юрисконсульт|начальник|технолог|энергетик|экономист|дизайнер|мастер)\b", re.I)
# В подписях должность предшествует инициалам или названию работодателя.
TITLE = re.compile(r'(?i:\b(?:(?:генеральный|исполнительный|финансовый|коммерческий|технический|'
                   r'главный|старший|ведущий|системный|бизнес|программный|младший|it|hr|pr|web|senior|middle|junior)'
                   r'[ \t-]+)?(?:директор|бухгалтер|инженер|юрист|экономист|менеджер|специалист|'
                   r'аналитик|разработчик|программист|руководитель|начальник|председатель|президент|управляющий|секретарь|заместитель директора)'
                   r'(?: (?:проекта|проектов|отдела|правления|организации|подразделения|по продажам))?)'
                   rf'(?=(?:[ \t]*(?:\r?$|[:,;|/])|[ \t_]+(?:[А-ЯЁ]\.|[А-ЯЁ][а-яё-]+\s+[А-ЯЁ]\.|(?:{FORM})\b)))', re.M)


def detect(out: Matches):
    for m in NAMED.finditer(out.text):
        key, name = m["key"].lower(), m["name"]
        bank = BANK.search(name) or key.startswith(("банк", "bank", "кредитная"))
        if not EMPTY.fullmatch(name) and (bank or key != "issuer"):
            out.add("БАНК" if bank else "ОРГАНИЗАЦИЯ", m.span("name"), 4)
    for m in HEADER.finditer(out.text):
        if LEGAL.match(out.text, m.start()):
            continue
        kind = "БАНК" if BANK.search(m["name"]) else "ОРГАНИЗАЦИЯ"
        for group in ("form", "name"):
            out.add(kind, m.span(group))
    for rx in (LEGAL, INFLECTED, PLAIN, FIELD, POSTFIX_BANK):
        for m in rx.finditer(out.text):
            a, b = m.span("name") if rx is FIELD else m.span()
            name = out.text[a:b]
            if rx is FIELD and name.startswith('"'):
                continue
            if EMPTY.fullmatch(name) or "\n\n" in name:
                continue
            # После «Банк:» юридическая форма входит в название банка.
            bank = (BANK.search(name) or BANK_FIELD.search(out.left(a))
                    or (rx is FIELD and m["key"].lower().startswith(("банк", "bank", "кредитная")))
                    or (name.startswith("НКО ") and re.match(r"[ (,]*БИК\b", out.text[b:b+12], re.I)))
            out.add("БАНК" if bank else "ОРГАНИЗАЦИЯ", (a, b), 4 if rx is FIELD else 2)
    for m in WORK.finditer(out.text):
        value = m["value"].rstrip()
        if EMPTY.fullmatch(value) or not any(c.isalpha() for c in value):
            continue
        if m["key"].lower() in {"позиция", "title", "position"} and not PROFESSION.search(value):
            continue
        kind = "ДОЛЖНОСТЬ" if re.fullmatch(JOB, m["key"], re.I) else "ОТРАСЛЬ"
        out.add(kind, (m.start("value"), m.start("value")+len(value)), 4)
    for m in TITLE.finditer(out.text):
        # В середине фразы нужна подпись или работодатель, одной запятой мало.
        left = out.left(m.start()).split("\n")[-1]
        if left.strip() and re.match(r"[ \t]*(?:\r?$|[:,;|/])", out.text[m.end():], re.M):
            continue
        out.add("ДОЛЖНОСТЬ", m.span())

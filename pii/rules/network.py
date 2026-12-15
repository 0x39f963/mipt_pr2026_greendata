"""Ссылки, электронная почта, сетевые адреса, телефоны и координаты."""

import re
from ipaddress import ip_address

from .core import KEY_SEP, Matches, OTHER, label, pattern

HOST = r"[^\W_](?:[^\W_]|-){0,61}(?<!-)"
DOMAIN = rf"(?:{HOST}\.){{1,12}}(?:[a-zа-яё]{{2,63}}|xn--[a-z0-9-]{{2,59}})"
EMAIL = re.compile(r"(?<![\w.+%-])[\w%+-](?:[\w.%+-]{0,62}[\w%+-])?@" + DOMAIN + r"(?![\w-])", re.I)
# Разбираем обе стороны разделителя отдельно, сохраняя исходные границы.
AT = re.compile(r"@|\[at\]|\(at\)|\bсобака\b", re.I)
MAILBOX = re.compile(r"(?<![\w.+%-])[\w%+]+(?: ?[.-] ?[\w%+]+){0,8} ?\Z")
MAIL_HOST = re.compile(r" ?[a-zа-яё0-9]+(?: ?- ?[a-zа-яё0-9]+){0,5}"
                       r"(?: ?\. ?| +точка +)[a-zа-яё]{2,24}"
                       r"(?:(?: ?\.(?! )| \. | +точка +)[a-zа-яё]{2,24}){0,3}(?![\w-])", re.I)
MAIL_KEY = label(r"почт[ауы]|электронн\w*\s+почт\w*|e-?mail(?: address)?|эл\. почта")
MAIL_TLDS = set("ru su by kz ua com net org edu gov mil info biz pro name io ai dev app me co uk de fr it es "
                "us ca au jp cn in nl ch pl eu br se art online tech site xyz cloud test technology club".split())
MAIL_PROSE = re.compile(r"(?:party|afterparty|meet|meeting|see|you|join|us|at|in|the|package|install|matrix|result)", re.I)
MAIL_CODE = re.compile(r"(?:[=+*/(]|\b(?:return|yield|assert|import|print))\s*$", re.I)


def spaced_mail(out, at):
    text = out.text
    left = MAILBOX.search(text, max(0, at.start()-65), at.start())
    right = MAIL_HOST.match(text, at.end(), at.end()+255)
    if not left or not right:
        return
    prefix = out.left(left.start())
    signed = MAIL_KEY.search(prefix)
    # Сокращение перед адресом не часть имени ящика.
    if not signed:
        short = re.match(r"\w+\. +", left[0])
        if short:
            left = MAILBOX.search(text, left.start()+short.end(), at.start())
            if not left:
                return
            prefix = out.left(left.start())
    end = right.end()
    parts = list(re.finditer(r"(?:\.| +точка +) *([a-zа-яё]+)", right[0], re.I))
    for i, (current, following) in enumerate(zip(parts, parts[1:])):
        separator = right[0][current.end():following.start(1)]
        # При разделении пробелами продолжаем домен до известной зоны.
        if (separator.endswith(". ") and (following[1].lower() not in MAIL_TLDS or following[1].istitle())
                and (current[1].lower() in MAIL_TLDS or following[1][0].isupper()
                     or not any(part[1].lower() in MAIL_TLDS for part in parts[i+2:]))):
            end = right.start() + current.end()
            break
    if at[0] == "@" and " " not in text[left.start():end]:
        return
    if not signed:
        domain = re.sub(r" +точка +", ".", text[at.end():end].lower()).replace(" ", "")
        name, _, zone = domain.rpartition(".")
        prose = left[0].strip().isalpha() and left[0].istitle() and " . " in text[at.end():end] and not prefix.strip()
        if (prose or not left[0].isascii() or not domain.isascii() or zone not in MAIL_TLDS
                or len(name) < 2 or MAIL_PROSE.fullmatch(left[0].strip()) or MAIL_CODE.search(prefix)
                or text[end:end+1] in ("(", "[")):
            return
    out.add("EMAIL", (left.start(), end), 3)


IP4 = r"(?:\d{1,3}\.){3}\d{1,3}"
URL = re.compile(
    r"(?<![\w@.-])(?:(?:https?|wss?|ftp)://(?:[^\s/@]{1,80}@)?"
    rf"(?:{DOMAIN}|(?P<ip>{IP4}|\[[a-f\d:]+\])|localhost)|www\.{DOMAIN}|{DOMAIN}(?=/))"
    r"(?![\w-])(?::(?P<port>\d{1,5}))?(?![:\d])(?:[/?#][^\s\"'<>«»\]}]*)?", re.I)
IP = re.compile(rf"(?<![\w.])(?<!::)(?:{IP4}|(?=[a-f\d:]{{0,4}}:)"
                rf"[a-f\d:]{{1,38}}:{IP4}|[a-f\d:]{{2,39}}(?!:))(?!\w|\.\d)", re.I)
# В «src:…» двоеточие разделяет поле и адрес. После блока из одних
# шестнадцатеричных цифр оно может продолжать IPv6, отрезать начало нельзя.
IP_PREFIX = re.compile(r"(?<!\w)[a-f\d]+:\Z", re.I)
VERSION = re.compile(r"(?:\w[\w.-]*/|(?:version|build|ver|app)[\w.-]{0,15}[=:] *)$", re.I)
# Ссылка на пункт нормативного документа или версия браузера без слеша.
NON_IP = label(r"пп?\.|подп\.|ст\.|разд\.|пункт[ае]?|подпункт[ае]?|chrome|firefox|safari|edge|opera")
# В трассировке имя модуля похоже на домен, но за исходником стоит номер строки.
SOURCE_LINE = re.compile(r"\.(?:py|go|rs|java|kt|cs|js|tsx?|cpp|c|h|php|rb|scala)(?:/|:\d+\b)", re.I)
MAC = pattern(r"[a-f\d]{2}([:-])[a-f\d]{2}(?:\1[a-f\d]{2}){4}|(?<![\da-f]\.)[a-f\d]{4}(?:\.[a-f\d]{4}){2}(?!\.[a-f\d])")
PHONE = re.compile(r"(?<![\w.+-])(?:\+ ?[1-9](?:[ .-]?(?:\( ?\d{2,5} ?\)|\d)){5,14}|"
                   r"[78][ .-]?\( ?\d{3,5} ?\)(?:[ .-]?\d){5,7}|[78](?:[ .-]?\d){10}|"
                   r"1[- .](?:\( ?\d{3} ?\)|\d{3})[- .]\d{3}[- .]\d{4}|"
                   r"00[1-9]\d{1,2}[ -]\d{2,4}[ -]\d{2,4}(?:[ -]\d{2,4}){1,2}|"
                   r"\( ?\d{3} ?\)[ -]?\d{3}[- ]\d{4})(?![\w-])")
LOCAL = re.compile(r"(?<![\w+-])(?:\( ?\d{3} ?\)|\d{3})[ -]?\d{3}[ -]?\d\d[ -]?\d\d(?![\w-])")
TEL = label(r"тел(?:ефон\w*)?|моб\.?|факс|(?:номер|телефон)\s+для\s+смс|"
            rf"(?:telephone|phone|mobile|tel|fax)(?:{KEY_SEP}?(?:number|no\.?))?(?:\s+(?:is|was|of))?|"
            r"(?:contact|emergency)\s+(?:number|us\s+at)|(?:reached|call)(?:\s+us)?(?:\s+at)?|"
            r"звоните(?:\s+по)?|позвоните(?:\s+мне)?")
GEO = pattern(r"(?<![.\d])((?:[NSСЮ] ?)?[+-]?\d{1,2}[.,]\d{3,9})[ ]{0,3}[,; ][ ]{0,3}"
              r"([EWВЗ]? ?[+-]?\d{1,3}[.,]\d{3,9})(?!\.\d)")
ANGLE = r"""(\d{1,3})° ?(\d{1,2})[′'] ?(\d{1,2}(?:\.\d{1,8})?)[″"] ?"""
DMS = pattern(ANGLE + r"[NSСЮ][, ]{1,4}" + ANGLE + "[EWВЗ]")


def valid_ip(value):
    """Шаблон задает границы, а парсер проверяет допустимость IPv4 или IPv6."""
    try:
        ip_address(value)
    except ValueError:
        return False
    return True


def valid_angle(deg, minutes, seconds, limit):
    return (int(minutes) < 60 and float(seconds) < 60
            and int(deg) + int(minutes)/60 + float(seconds)/3600 <= limit)


def detect(out: Matches):
    text = out.text
    for m in URL.finditer(text):
        value = m[0].rstrip(".,;:!?")
        if "://" not in value and not value.lower().startswith("www.") and SOURCE_LINE.search(value):
            continue
        if value.count(")") > value.count("("):
            value = value.rstrip(")")
        if m["port"] and not 0 < int(m["port"]) <= 65535:
            continue
        if m["ip"] and not valid_ip(m["ip"].strip("[]")):
            continue
        out.add("URL", (m.start(), m.start()+len(value)), 4)
    # Не проверяем повторно адреса, которые уже нашли в слитной записи.
    compact = set()
    for m in EMAIL.finditer(text):
        if ".." not in m[0]:
            out.add("EMAIL", m.span(), 3)
            if not text.startswith(" .", m.end()):
                compact.add(text.index("@", m.start(), m.end()))
    for at in AT.finditer(text):
        if at.start() not in compact:
            spaced_mail(out, at)
    for m in MAC.finditer(text):
        out.add("MAC", m.span())
    for m in IP.finditer(text):
        left = out.left(m.start())
        if IP_PREFIX.search(left) or VERSION.search(left) or NON_IP.search(left) or m[0] == "::":
            continue
        if m[0].count(":") < 2 and "." not in m[0]:
            continue
        if valid_ip(m[0]):
            out.add("IP", m.span())
    for m in PHONE.finditer(text):
        value = m[0]
        digits = sum(c.isdecimal() for c in value)
        if value.count("(") > 1 or not 8 <= digits <= 15:
            continue
        if value.replace(" ", "").startswith(("+7", "7", "8")) and digits != 11:
            continue
        if value.startswith(("00", "1", "(")) and OTHER.search(out.left(m.start())):
            continue
        out.add("ТЕЛЕФОН", m.span(), 2 if value.startswith("+") else 1)
    for m in LOCAL.finditer(text):
        if TEL.search(out.left(m.start())):
            out.add("ТЕЛЕФОН", m.span(), 3)
    for m in GEO.finditer(text):
        lat, lon = (float(s.upper().lstrip("NSСЮEWВЗ ").replace(",", ".")) for s in m.groups())
        if abs(lat) <= 90 and abs(lon) <= 180:
            out.add("ГЕОЛОКАЦИЯ", m.span())
    for m in DMS.finditer(text):
        if valid_angle(*m.groups()[:3], 90) and valid_angle(*m.groups()[3:], 180):
            out.add("ГЕОЛОКАЦИЯ", m.span())

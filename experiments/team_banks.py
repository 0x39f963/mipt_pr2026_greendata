"""Роли сторон и банков в платежных документах. Адаптация PR №3."""

import re
from dataclasses import replace

from pii.contracts import Span
from pii.rules.cells import empty
from pii.rules.core import NORMALIZE

_SIDE = r"(?:получателя|плательщика|отправителя|бенефициара)"
_ROLE = re.compile(
    r"(?:^|[\r\n;|\t,]) *(?:(?:полное +)?наименование +)?"
    rf"(?:банка?|кредитная организация)(?: +{_SIDE}(?: */ *{_SIDE})?|"
    rf" *\({_SIDE}\)|[- ](?:эмитент|корреспондент|эквайер))? *(?:[:=—] *|- +)", re.I)
_PARTY = re.compile(
    r"\b(?:получател|плательщик|отправител|бенефициар|покупател|поставщик|"
    r"подрядчик|исполнител|заказчик|работодател|за[её]мщик|продавец)\w*"
    r"(?: +(?:денежных +)?средств)?(?: +\([^()|;\n]{1,32}\))?[ \t]*[:=—|-]?[ \t]*(?:\r?\n[ \t]*)?\Z", re.I)
# После точки с запятой или в другой ячейке БИК может относиться к другому полю.
_BIK = re.compile(r" *,? *\bБИК *[:=]? *[0-9]{9}\b", re.I)
_QUOTE = r'(?:«[^«»;|:\r\n\t]{2,80}»|"[^";|:\r\n\t]{2,80}")'
_FORM = r"(?:ООО|[ОПЗ]?АО|АКБ|КБ)"
_VALUE = re.compile(rf"(?:{_FORM} +)?(?:{_QUOTE}|[А-ЯЁA-Z]{{2,8}}\b)"
                    r"(?= *(?:[,;|\t]|\r?$|\bБИК\b))", re.M)
# Родовое слово в косвенном падеже пишется с прописной в составе имени.
_NAME = re.compile(
    rf"(?<![\w-])(?:Банк(?:а|е|у|ом)? +(?:{_QUOTE}|[А-ЯЁA-Z]{{2,8}}\b)"
    r"|[А-ЯЁA-Z][А-ЯЁа-яёA-Za-z]{1,35}-Банк(?:а|е|у|ом)?"
    r"|[А-ЯЁ][а-яё]{2,30}(?:ого +Банка|ому +Банку|ом +Банке|ым +Банком))"
    r"(?![\w-]| *[:=])")
_RESERVED = re.compile(rf"\b(?:{_FORM}|БИК|КПП|ИНН|ОГРН|SWIFT|IBAN|РФ|НДС|НЕТ|СБП|ЭЦП|ЭП)\b", re.I)


def _valid(value: str) -> bool:
    name = re.sub(rf"^{_FORM} +", "", value).strip(' «»"')
    return not empty(name) and not _RESERVED.search(name)


def apply(text: str, found: list[Span]) -> list[Span]:
    """Сохраняем границы уже найденных сущностей и их оценки."""
    text = text.translate(NORMALIZE)
    defined = re.search(r'\(\s*далее[^()\n]{0,40}\bБанк[»"]?\s*\)', text, re.I)
    roles = {m.end() for m in _ROLE.finditer(text)}
    out = []
    for s in found:
        left = text[max(0, s.start - 100):s.start]
        # Явная подпись другого поля важнее следующего за значением БИК.
        if s.type == "ОРГАНИЗАЦИЯ" and (
            s.start in roles or (
                _BIK.match(text, s.end)
                and not _PARTY.search(left)
                and not re.search(r"[:=—-] *\Z", left)
            )
        ):
            s = replace(s, type="БАНК", source="team:bank-role")
        out.append(s)

    def add(m: re.Match) -> None:
        a, b = m.span()
        for i, s in enumerate(out):
            if s.start == a and s.end == b and s.type == "ОРГАНИЗАЦИЯ":
                out[i] = replace(s, type="БАНК", source="team:bank-name")
                return
            if s.start < b and a < s.end:
                return
        out.append(Span(a, b, "БАНК", 0.9, "team:bank-name"))

    for pos in sorted(roles):
        m = _VALUE.match(text, pos)
        if m and _valid(m[0]) and ("«" in m[0] or '"' in m[0] or _BIK.match(text, m.end())):
            add(m)
    for m in _NAME.finditer(text):
        if not _valid(re.sub(r"^Банк\w* +", "", m[0])):
            continue
        left = text[max(0, m.start() - 60):m.start()]
        if re.search(rf"\b{_FORM} +$", left) or _PARTY.search(left):
            continue
        # Без управляющего слова «Банка» может означать ёмкость.
        if m[0].startswith("Банка ") and not (
            re.search(r"\b(?:из|от|для|у|клиент|отделение|реквизиты|сотрудник) +$", left, re.I)
            or m.start() in roles or _BIK.match(text, m.end())
        ):
            continue
        if defined and defined.end() <= m.start() and re.match(r"Банк\w* +[А-ЯЁA-Z]{2,8}\b", m[0]):
            continue
        # «Нашего Банка» и «Указанного Банка» могут быть ссылкой на сторону договора.
        if " Банк" in m[0] and (
            re.match(r"(?:Наш|Ваш|Эт|Данн|Указанн|Люб|Кажд|Сам|Нов|Стар)", m[0])
            or not re.search(r"\b(?:в|из|от|к|с|через|клиент|сч[её]т) +$", left, re.I)
        ):
            continue
        add(m)
    return sorted(out, key=lambda s: s.start)

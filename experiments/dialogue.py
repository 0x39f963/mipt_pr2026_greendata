"""Н1. Перенос однозначной подписи на короткий ответ собеседника."""

import re

from pii.rules import RuleDetector, finance
from pii.rules.core import NON_BANK_CODE, NORMALIZE
from pii.rules.fields import ISO_CODES


_RULES = RuleDetector()
# Полное совпадение с вопросом отсекает отрицание, SMS и второе поле.
_KEYS = {
    r"инн": ("ИНН", {"ИНН_ФЛ", "ИНН_ЮЛ"}),
    r"инн (?:физлица|фл)": ("ИНН", {"ИНН_ФЛ"}),
    r"инн (?:организации|компании|юл)": ("ИНН", {"ИНН_ЮЛ"}),
    r"огрн": ("ОГРН", {"ОГРН"}),
    r"снилс": ("СНИЛС", {"СНИЛС"}),
    r"бик(?: банка(?: получателя| отправителя)?)?": ("БИК", {"БИК"}),
    r"(?:swift|свифт)(?:[ -]код)?(?: банка(?: получателя| отправителя)?)?": ("SWIFT", {"SWIFT"}),
    r"(?:пин|pin)(?:[ -]?код)?(?: карты)?": ("ПИН-код", {"КАРТА_PIN"}),
    r"(?:cvv|cvc)2?(?:[ -]?код)?(?: с (?:обратной стороны|оборота))?(?: карты)?|код безопасности карты": ("CVV", {"КАРТА_CVV"}),
    r"срок(?: действия)?(?: у)? карты": ("Срок действия карты", {"КАРТА_СРОК"}),
    r"код подразделения": ("Код подразделения", {"ПАСПОРТ_КОД_ПОДРАЗДЕЛЕНИЯ"}),
    r"паспорт|сери[яю] и номер паспорта": ("Паспорт", {"ПАСПОРТ_СЕРИЯ", "ПАСПОРТ_НОМЕР"}),
    r"водительское удостоверение|права": ("Водительское удостоверение", {"ВУ_СЕРИЯ", "ВУ_НОМЕР"}),
    r"номер (?:водительского удостоверения|прав|ву)": ("Водительское удостоверение", {"ВУ_НОМЕР"}),
    r"номер паспорта": ("Паспорт", {"ПАСПОРТ_НОМЕР"}),
    r"сери[яю] паспорта": ("Паспорт", {"ПАСПОРТ_СЕРИЯ"}),
    r"(?:почтовый )?индекс": ("Почтовый индекс", {"ИНДЕКС"}),
    r"дат[ау] рождения|когда (?:вы )?родились": ("Дата рождения", {"ДАТА_РОЖДЕНИЯ"}),
    r"(?:ежемесячн(?:ая|ую) )?зарплат[ау]|(?:ежемесячный )?оклад": ("Зарплата", {"ЗАРПЛАТА"}),
    r"логин(?: (?:от|для) (?:личного кабинета|аккаунта)| для входа)?": ("Логин", {"ЛОГИН"}),
    r"(?:временный )?пароль(?: приш[её]л)?(?: для входа| от личного кабинета)?": ("Пароль", {"ПАРОЛЬ"}),
    r"токен|ключ доступа": ("Токен", {"ТОКЕН"}),
}
_QUESTION = re.compile(
    r"(?:пожалуйста,? )?(?:(?:назовите|скажите|подскажите|сообщите|укажите|продиктуйте|"
    r"пришлите|напишите|введите|како[йе]|какая|каков[ао]?|нуж(?:ен|на))[, ]+)?"
    r"(?:пожалуйста,? )?(?:у вас )?(?:ваш[ауе]? |сво[йюе] )?"
    r"(" + "|".join(_KEYS) + r")(?:,? пожалуйста| у вас)?[?.!:]?", re.I)
_FIELDS = [(re.compile(key, re.I), spec) for key, spec in _KEYS.items()]
_CHECKS = {"ИНН_ЮЛ": finance.inn, "ИНН_ФЛ": finance.inn,
           "ОГРН": finance.ogrn, "СНИЛС": finance.snils}
# Метки одной стороны могут меняться между репликами.
_ROLE = r"(?:(оператор|менеджер|бот|поддержка|вопрос)|(клиент|пользователь|ответ))"
_BREAK = re.compile(rf"\r?\n|(?<=\S)[ \t]+(?={_ROLE}[ \t]*:)|(?<=\?)[ \t]+", re.I)
_SPEAKER = re.compile(rf"\s*(?:[—–-]\s*)?(?:{_ROLE}\s*:\s*)?", re.I)
_PAUSE = re.compile(r"(?:секунду|минутку|сейчас)(?:,? (?:сейчас )?(?:найду|посмотрю|проверю|открываю|ищу))?[.!…]*", re.I)
_INTRO = re.compile(r"(?:(?:да|вот|конечно)[,:]?\s+)?", re.I)


def _answer(value, spec):
    label, allowed = spec
    prefix = label + ": "
    if not value or "?" in value or re.search(r"\b(?:смс|sms|otp|нет|не|отказ)\b", value, re.I):
        return []
    if "SWIFT" in allowed and (not re.fullmatch(r"[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?", value)
                               or value[4:6] not in ISO_CODES):
        return []
    local = prefix + value
    spans = _RULES.detect(local)
    # Весь ответ должен быть значением. Допускаем разрыв между серией и номером.
    cursor = len(prefix)
    for span in spans:
        if span.type not in allowed or span.start < cursor:
            return []
        gap = local[cursor:span.start]
        if gap and (cursor == len(prefix) or gap.strip(" №")):
            return []
        cursor = span.end
        # Прямой подписи main прощает опечатки. У перенесённой требуем контрольную сумму.
        if check := _CHECKS.get(span.type):
            digits = [int(c) for c in value if c.isdecimal()]
            sizes = {"ИНН_ЮЛ": 10, "ИНН_ФЛ": 12, "ОГРН": 13, "СНИЛС": 11}
            if len(spans) != 1 or len(digits) != sizes[span.type] or not check(digits):
                return []
        if span.type in {"ЛОГИН", "ПАРОЛЬ", "ТОКЕН"}:
            if not (re.search("[a-zA-Z]", value) and re.search("[0-9]", value)):
                return []
    if cursor != len(local):
        return []
    return [(s.start - len(prefix), s.end - len(prefix), s.type) for s in spans]


def propose(text, existing):
    """Возвращаем только добавки в координатах Python str, граница справа исключена."""
    text = text.translate(NORMALIZE)
    pending = None
    begin = 0
    result = []
    # Разбиваем и однострочный диалог. Позицию ответа определяет разделитель,
    # поэтому повтор того же значения выше не сдвинет границы.
    for separator in _BREAK.finditer(text + "\n"):
        turn = text[begin:separator.start()]
        offset, begin = begin, separator.end()
        speaker = _SPEAKER.match(turn)
        side = 1 if speaker[1] else -1 if speaker[2] else 0
        body = turn[speaker.end():].rstrip()
        if pending:
            spec, expected, paused = pending
            pending = None
            if not side or not expected or side == expected:
                if not paused and _PAUSE.fullmatch(body):
                    pending = spec, side or expected, True
                    continue
                intro = _INTRO.match(body).end()
                value = body[intro:]
                if not 0 < len(value) <= 96:
                    continue
                spans = _answer(value, spec)
                if not spans and value.endswith("."):
                    spans = _answer(value[:-1], spec)
                if spans:
                    # Не добавляем половину пары, если вторая её часть уже занята.
                    pos = offset + speaker.end() + intro
                    if not any(left < pos + b and pos + a < right
                               for a, b, _ in spans for left, right, _ in existing):
                        result.extend((pos+a, pos+b, kind) for a, b, kind in spans)
                    continue
        if len(body) <= 140 and (question := _QUESTION.fullmatch(" ".join(body.split()))):
            field = next(spec for pattern, spec in _FIELDS if pattern.fullmatch(question[1]))
            if field[1] & {"КАРТА_PIN", "КАРТА_CVV"}:
                # При коротком вопросе устройство или цель кода могут быть названы выше.
                prior = text[max(0, offset-90):offset]
                if NON_BANK_CODE.search(prior) or re.search(r"\b(?:заказ|достав|отмен)\w*", prior, re.I):
                    continue
            pending = field, -side, False
    return result

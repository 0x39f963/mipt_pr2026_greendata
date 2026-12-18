"""Дополнительные поля по контексту суммы, срока карты и по метке PIN модели Nym."""

import re
from bisect import bisect_left
from itertools import islice

from experiments.pay_pass import _EXCLUDE, _MONEY, _PERIOD, _UNIT
from pii.contracts import Span
from pii.rules.core import CONFIDENCE, NON_BANK_CODE, NORMALIZE, pattern
from pii.rules.finance import BANK_CONTEXT, EXPIRY_VALUE, NON_CARD

_EXP, _PAY, _PIN = "КАРТА_СРОК", "ЗАРПЛАТА", "КАРТА_PIN"
_WORD = re.compile(r"з/п|\w+", re.I)
_CARD_WORD = r"(?:карт(?:а|ы|у|е|ой|ам|ами|ах)?|карточк[аиуе])"
_PAY_WORD = r"(?:зарплат[аыеу]|оклад(?:а|у|ом|е|ы|ов)?|заработн\w* плат\w*|з/п|salary)"
_CARD_HINT = pattern(rf"{_CARD_WORD}|card|cvv|cvc|visa|mastercard|мир|"
                     r"valid thru|exp|expiry|expiration")
_PAY_HINT = pattern(rf"{_PAY_WORD}|заработок|получа(?:ю|ет|ют)|плат[яи]т|на руки|доход[ауы]?|"
                    r"ставк[аиуе]|wages?|вознаграждени[ея]|оплат[аы] труда")


def _window(text):
    # Сохраняем исходную пунктуацию, чтобы видеть «з/п» и границы других полей.
    for kind, shape, hint in ((_EXP, EXPIRY_VALUE, _CARD_HINT), (_PAY, _MONEY, _PAY_HINT)):
        for match in shape.finditer(text):
            a, b = match.span()
            left = list(_WORD.finditer(text, max(0, a-400), a))[-20:]
            right = list(islice(_WORD.finditer(text, b, b+400), 20))
            lo = left[0].start() if left else a
            hi = right[-1].end() if right else b
            for cue in hint.finditer(text, lo, hi):
                u, v = cue.span()
                if v == hi and hi < len(text) and text[hi].isalnum():
                    continue
                if (v <= a or u >= b) and _compatible(text, a, b, u, v, kind):
                    yield a, b, kind
                    break


_CUES = {
    _EXP: pattern(rf"срок[аиу]? (?:действия )?(?:(?:банковской|вашей) )?{_CARD_WORD}|"
                  rf"{_CARD_WORD}\b.{{0,18}}(?:годна|действ\w* до|истека\w*)|valid thru|card expiry"),
    _PAY: pattern(rf"{_PAY_WORD}|зарплатн\w* ставк\w*"),
    # Индекс и код подразделения только прерывают связь с предыдущей подписью.
    None: pattern(r"код\w* (?:подразделени\w*|органа выдачи)|подразделени\w* выдачи|"
                  r"(?:почтов\w+ )?индекс\w*|почтов\w* код|zip"),
}
_DATE = r"(?:0?[1-9]|1[012])[/.-](?:20)?\d{2}"
_VALUE = re.compile(
    rf"(?<![\w./-])(?:(?P<expiry>{_DATE})|\d{{3}}-\d{{3}}|"
    r"(?:\d{1,3}(?: \d{3}){1,2}|\d{1,8})(?:[,.]\d{1,2})?)(?!\w|[./-]\d)"
)
_SUFFIX = re.compile(
    rf" *(?:(?:тысяч[иуа]?|миллион(?:а|ов)?|тыс\.?|млн\.?)(?: *{_UNIT})?|{_UNIT}){_PERIOD}(?!\w)", re.I
)
_BARRIER = re.compile(
    r"\b(?:отмен\w*|забуд\w*|не\s+(?:нужно|надо|говорите|сообщайте|называйте|указывайте|верно)|"
    r"нов\w+\s+(?:клиент|обращени|заявк)\w*|друг\w+ (?:клиент|человек|вопрос|тем)\w*|"
    r"смен\w+ тем\w*|перейд\w*|вместо|ошиб\w*|не знаю|передумал\w*)\b|\n\s*[-=]{3,}", re.I
)
_OTHER = re.compile(
    r"\b(?:договор\w*|sms|смс|otp|заказ\w*|заявк\w*|полис\w*|накладн\w*|билет\w*|верси\w*|"
    r"трек\w*|артикул\w*|штраф\w*|плат[её]ж\w*|цен[аыу]|кредит\w*|стоимост\w*|пропуск\w*|"
    r"пример\w*|образец|цитат\w*|пин|pin|cvv|достав\w*|налог\w*|преми\w*|задолж\w*|доб|"
    r"телефон\w*|индекс\w*|паспорт\w*|аренд\w*|инн|бик|номер|бонус\w*|аванс\w*|выручк\w*)\b", re.I
)


def _compatible(text, a, b, u, v, kind):
    between = text[v:a] if v <= a else text[b:u]
    if len(between) > 400 or re.search(r"[;|\t]|\n\s*\n", between):
        return False
    if _BARRIER.search(text[max(0, min(a, u)-28):max(b, v)]):
        return False
    before = re.split(r"[;|\n,.!?]", text[max(0, min(a, u)-60):min(a, u)])[-1]
    after = re.split(r"[;|\n,.!?]", text[max(b, v):max(b, v)+40])[0]
    if _BARRIER.search(after) or any(_OTHER.search(part) for part in (before, between, after)):
        return False
    if re.search(r"\b(?:не|нет|отмена|отменено|неизвестно)\b", before + " " + between, re.I):
        return False
    if kind == _PAY:
        return not (_EXCLUDE.search(text[max(0, u-90):u]) or _CARD_HINT.search(between)
                    or re.search(r"\d *%|\b(?:рост|прибавка|повышение|долг)\b", between, re.I))
    return not NON_CARD.search(text[max(0, a-60):a])


def _speaker(line):
    return line.split(":", 1)[0].strip().casefold() if ":" in line else ""


def _bound(text, existing):
    cues = sorted((m.start(), m.end(), k) for k, rx in _CUES.items() for m in rx.finditer(text))
    if not cues:
        return
    starts = [u for u, _, _ in cues]
    used = set()
    for value in _VALUE.finditer(text):
        a, b = value.span()
        kind = _EXP if value["expiry"] else _PAY
        if kind == _PAY:
            number = value[0].replace(" ", "")
            if not re.fullmatch(r"\d{1,8}(?:[,.]\d\d?)?", number):
                continue
            if suffix := _SUFFIX.match(text, b):
                b = suffix.end()
            elif (not re.fullmatch(r"\d{4,8}", number) or 1900 <= int(number) <= 2099
                  or re.match(r" *(?:%|год\w*|г\.|дн\w*|мес\w*|шт\w*|цифр\w*|\d)", text[b:b+30], re.I)):
                continue
        if _overlap(a, b, existing):
            continue
        near = text[text.rfind("\n", 0, a)+1:a]
        # Переносить значение через другую подпись нельзя. Достаточно двух соседних.
        i = bisect_left(starts, a)
        options = []
        for u, v, field in cues[max(0, i-1):i+1]:
            if field != kind or u in used or (u < b and a < v):
                continue
            forward = v <= a
            between = text[v:a] if forward else text[b:u]
            if not _compatible(text, a, b, u, v, kind) or _VALUE.search(between):
                continue
            # Считаем слова вместо подслов конкретной модели.
            distance = len(_WORD.findall(between))
            if distance > 20:
                continue
            if not forward and not re.search(r"[-—=:]|это|явля|относ|означ", between, re.I):
                continue
            if forward and "\n" in between:
                speaker = _speaker(text[text.rfind("\n", 0, u)+1:u])
                if speaker and speaker == _speaker(near):
                    continue
            options.append((distance, not forward, u))
        if options:
            used.add(min(options)[2])
            yield a, b, kind


def _overlap(a, b, spans):
    return any(a < s.end and s.start < b for s in spans)


def propose(text: str, existing: list[Span], mode="window") -> list[Span]:
    """Вернуть лишь новые поля на свободных местах, сохраняя индексы исходного текста."""
    if mode == "window":
        candidates = _window(text.translate(NORMALIZE))
    elif mode == "bound":
        candidates = _bound(text.translate(NORMALIZE), existing)
    else:
        raise ValueError("Ожидается режим window или bound")
    result = []
    for a, b, kind in candidates:
        if not _overlap(a, b, existing) and not _overlap(a, b, result):
            result.append(Span(a, b, kind, CONFIDENCE[2], f"check:role-{mode}"))
    return sorted(result, key=lambda s: s.start)


_PIN_WINDOW_LIMIT = 4
_PIN_LABEL = re.compile(r"(?<!\w)(?:pin|пин)(?![a-zа-яё])", re.I)
_PIN_DIRECT = re.compile(r"(?<!\w)(?:пин|pin)(?:[ -]?(?:код|code))?(?: +(?:is|это))?[ :=—-]+\Z", re.I)
_PIN_OTHER = pattern(r"otp|sms|смс|одноразов\w*|sim|esim|домофон\w*|подъезд\w*|роутер\w*|замок|сейф\w*")


def pin_votes(texts: list[str], nym, *, strict: bool = True) -> list[list[Span]]:
    """Проверить предложения Nym. Пересечения с основным ответом решает вызывающий код."""
    if nym is None:
        raise ValueError("Для подтверждения PIN нужна модель Nym")
    result = [[] for _ in texts]
    eligible = []
    for i, text in enumerate(texts):
        # Даже повторяющаяся подпись не должна создавать неограниченную очередь запросов.
        labels = islice(_PIN_LABEL.finditer(text), _PIN_WINDOW_LIMIT)
        cuts = [(max(0, m.start()-96), min(len(text), m.end()+96)) for m in labels]
        if cuts:
            eligible.append((i, cuts))
    for first in range(0, len(eligible), 64):
        batch = eligible[first:first+64]
        rows = nym.detect([texts[i] for i, _ in batch], [cuts for _, cuts in batch], {"PIN": _PIN})
        for (i, _), votes in zip(batch, rows, strict=True):
            text = texts[i].translate(NORMALIZE) if strict else texts[i]
            for s in sorted(votes, key=lambda span: -span.confidence):
                a, b = s.start, s.end
                local = text[max(0, a-50):b+50]
                if s.type != _PIN or not 0 <= a < b <= len(text) or _PIN_OTHER.search(local) or not _PIN_LABEL.search(local):
                    continue
                # В строгом режиме дополнительно исключаем коды устройств и входа.
                if strict:
                    line = text[max(text.rfind("\n", 0, a)+1, a-50):b] + text[b:b+50].split("\n", 1)[0]
                    if (NON_BANK_CODE.search(local) or _BARRIER.search(line) or not _PIN_LABEL.search(line)
                            or not (BANK_CONTEXT.search(line) or _PIN_DIRECT.search(text[max(0, a-50):a]))
                            or re.search(r"\b(?:достав\w*|заказ\w*|год[ауе]?|cvv|cvc)\b", line, re.I)
                            or re.search(r"[\d*•][ -]?\Z", text[max(0, a-2):a])
                            or re.match(r"[ -]?\d", text[b:b+2])):
                        continue
                if re.fullmatch(r"\d(?:[ -]?\d){3,5}", text[a:b]) and not _overlap(a, b, result[i]):
                    result[i].append(s)
    return result

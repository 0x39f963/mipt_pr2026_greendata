"""Дополнительные поля по контексту суммы, срока карты и по метке PIN модели Nym."""

import re
from bisect import bisect_left

from experiments.pay_pass import _MONEY
from pii.contracts import Span
from pii.rules.core import CONFIDENCE, NON_BANK_CODE, NORMALIZE, pattern
from pii.rules.finance import EXPIRY_VALUE

_EXP, _PAY, _PIN = "КАРТА_СРОК", "ЗАРПЛАТА", "КАРТА_PIN"
_WORD = re.compile(r"\w+")
_CARD_HINT = re.compile(r"карт|card|cvv|cvc|visa|mastercard|мир\b|срок|действ|valid|exp")
_PAY_HINT = re.compile(
    r"зарплат|оклад|заработ|з/п|получа[юеть]|плат[яи]т|на руки|доход|ставк|salary|wage|вознагражд|оплат[аы] труда"
)


def _window(text):
    # Как в исходном опыте, проверяем стороны отдельно, до 20 слов и 400 символов с каждой.
    for kind, shape, hint in ((_EXP, EXPIRY_VALUE, _CARD_HINT), (_PAY, _MONEY, _PAY_HINT)):
        for match in shape.finditer(text):
            a, b = match.span()
            left = _WORD.findall(text[max(0, a-400):a])[-20:]
            right = _WORD.findall(text[b:b+400])[:20]
            if hint.search(" ".join(left).lower()) or hint.search(" ".join(right).lower()):
                yield a, b, kind


_CUES = {
    _EXP: pattern(r"срок\w* (?:действия )?(?:(?:банковской|вашей) )?карт\w*|"
                  r"карт\w*.{0,18}(?:годна|действ\w* до|истека\w*)|valid thru|card expiry"),
    _PAY: pattern(r"оклад\w*|зарплат\w*|заработн\w* плат\w*|зарплатн\w* ставк\w*|salary"),
    # Индекс и код подразделения только прерывают связь с предыдущей подписью.
    None: pattern(r"код\w* (?:подразделени\w*|органа выдачи)|подразделени\w* выдачи|"
                  r"(?:почтов\w+ )?индекс\w*|почтов\w* код|zip"),
}
_DATE = r"(?:0?[1-9]|1[012])[/.-](?:20)?\d{2}"
_VALUE = re.compile(
    rf"(?<![\w./-])(?:(?P<expiry>{_DATE})|\d{{3}}-\d{{3}}|"
    r"\d{1,3}(?:[ \u00a0\u202f]\d{3}){1,2}|\d{3,8})(?!\w|[./-]\d)"
)
_SUFFIX = re.compile(r"\s*(?:руб(?:\.|лей|ля)?|₽)(?: */ *мес\.?)?", re.I)
_BARRIER = re.compile(
    r"\b(?:отмен\w*|забуд\w*|не\s+(?:нужно|надо|говорите|сообщайте|называйте|указывайте|верно)|"
    r"нов\w+\s+(?:клиент|обращени|заявк)\w*|друг\w+ (?:клиент|человек|вопрос|тем)\w*|"
    r"смен\w+ тем\w*|перейд\w*|вместо|ошиб\w*|не знаю|передумал\w*)\b|\n\s*[-=]{3,}", re.I
)
_OTHER = re.compile(
    r"\b(?:договор\w*|sms|смс|otp|заказ\w*|заявк\w*|полис\w*|накладн\w*|билет\w*|верси\w*|"
    r"трек\w*|артикул\w*|штраф\w*|плат[её]ж\w*|цен[аыу]|кредит\w*|стоимост\w*|пропуск\w*|"
    r"пример\w*|образец|цитат\w*|пин|pin|cvv)\b", re.I
)


def _speaker(line):
    return line.split(":", 1)[0].strip().casefold() if ":" in line else ""


def _bound(text):
    cues = sorted((m.start(), m.end(), k) for k, rx in _CUES.items() for m in rx.finditer(text))
    if not cues:
        return
    starts = [u for u, _, _ in cues]
    used = set()
    for value in _VALUE.finditer(text):
        a, b = value.span()
        kind = _EXP if value["expiry"] else _PAY
        if kind == _PAY and not re.fullmatch(r"\d{3,8}", re.sub(r"\s", "", value[0])):
            continue
        near = text[text.rfind("\n", 0, a)+1:a]
        if _OTHER.search(near[-55:]):
            continue
        # Переносить значение через другую подпись нельзя. Достаточно двух соседних.
        i = bisect_left(starts, a)
        options = []
        for u, v, field in cues[max(0, i-1):i+1]:
            if field != kind or u in used or (u < b and a < v):
                continue
            forward = v <= a
            between = text[v:a] if forward else text[b:u]
            if len(between) > 5000 or _OTHER.search(between) or _VALUE.search(between):
                continue
            # Считаем слова вместо подслов конкретной модели.
            distance = len(_WORD.findall(between))
            if distance > 20 or _BARRIER.search(text[max(0, min(a, u)-28):max(b, v)]):
                continue
            if re.search(r"\b(?:не|нет|пример)\s*$", text[max(0, u-20):u], re.I):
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
            if kind == _PAY and (suffix := _SUFFIX.match(text, b)):
                b = suffix.end()
            yield a, b, kind


def _overlap(a, b, spans):
    return any(a < s.end and s.start < b for s in spans)


def propose(text: str, existing: list[Span], mode="window") -> list[Span]:
    """Вернуть лишь новые поля на свободных местах, сохраняя индексы исходного текста."""
    if mode == "window":
        candidates = _window(text.translate(NORMALIZE))
    elif mode == "bound":
        candidates = _bound(text)
    else:
        raise ValueError("Ожидается режим window или bound")
    result = []
    for a, b, kind in candidates:
        if not _overlap(a, b, existing) and not _overlap(a, b, result):
            result.append(Span(a, b, kind, CONFIDENCE[2], f"check:role-{mode}"))
    return sorted(result, key=lambda s: s.start)


_PIN_LABEL = re.compile(r"(?<!\w)(?:pin|пин)(?![a-zа-яё])", re.I)
_PIN_OTHER = pattern(r"otp|sms|смс|одноразов\w*|sim|esim|домофон\w*|подъезд\w*|роутер\w*|замок|сейф\w*")


def pin_votes(texts: list[str], nym, *, strict: bool = False) -> list[list[Span]]:
    """Проверить предложения Nym. Пересечения с основным ответом решает вызывающий код."""
    if nym is None:
        raise ValueError("Для подтверждения PIN нужна модель Nym")
    result = [[] for _ in texts]
    eligible = []
    for i, text in enumerate(texts):
        cuts = [(max(0, m.start()-96), min(len(text), m.end()+96)) for m in _PIN_LABEL.finditer(text)]
        if cuts:
            eligible.append((i, cuts))
    for first in range(0, len(eligible), 64):
        batch = eligible[first:first+64]
        rows = nym.detect([texts[i] for i, _ in batch], [cuts for _, cuts in batch], {"PIN": _PIN})
        for (i, _), votes in zip(batch, rows, strict=True):
            text = texts[i]
            for s in sorted(votes, key=lambda span: -span.confidence):
                a, b = s.start, s.end
                local = text[max(0, a-50):b+50]
                if s.type != _PIN or not 0 <= a < b <= len(text) or _PIN_OTHER.search(local) or not _PIN_LABEL.search(local):
                    continue
                # В строгом режиме дополнительно исключаем коды устройств и входа.
                if strict and NON_BANK_CODE.search(local):
                    continue
                if re.fullmatch(r"\d(?:[ -]?\d){3,5}", text[a:b]) and not _overlap(a, b, result[i]):
                    result[i].append(s)
    return result

"""Диагностика SWIFT и IBAN поверх замороженных ответов детектора."""

import re
from collections.abc import Iterable

from pii.contracts import Span
from pii.rules.fields import ISO_CODES
from pii.rules.finance import LENGTHS, PRINTED_IBAN, iban

# Сопоставимость с первым опытом. В разделах 1.2 и 4.3 политики Swift
# допускается буквенно-цифровой префикс. Здесь только четыре буквы.
# Дополнительных запретов на 0, 1 и O в суффиксе не вводим.
_SWIFT = re.compile(r"(?<!\w)[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?(?!\w)")
_IBAN = re.compile(r"(?<!\w)" + PRINTED_IBAN.pattern)
_SEPARATOR = r"""[ "'«(№:=#-]*"""
_LABELS = {
    "SWIFT": re.compile(
        r"\b(?:swift(?:[ /_-]*bic)?|bic|свифт)(?:[ _-]+(?:code|код|number|is))?"
        + _SEPARATOR + "$", re.I),
    "IBAN": re.compile(
        r"\b(?:iban|ибан|international bank account number)(?:[ _-]+(?:number|no|is))?"
        + _SEPARATOR + "$", re.I),
}
_BANK = re.compile(r"\b(?:bank|банка?|банку|банке|банком)\b", re.I)
_DIRECT_BANK = re.compile(
    r"\b(?:bank|банк|банка)(?: +(?:identifier|code|код))?" + _SEPARATOR + "$", re.I)
_OTHER = re.compile(
    r"\b(?:sku|product|item|order|reference|invoice|tracking|serial|status|password|"
    r"артикул\w*|товар\w*|заказ\w*|референс\w*|статус\w*|пароль)\b", re.I)
_BOUNDARY = re.compile(r"[\r\n\t|;,!?]|\.\s| {3,}")
_LIMIT = 4
_MIN_CONFIDENCE = 0.5
_MODES = {"format", "country", "checksum", "label", "rule", "combined"}


def _left(text, start):
    # Продолжать подпись на следующей строке можно только после явного
    # разделителя ключа и значения. Заголовок таблицы так не переносим.
    prefix = text[max(0, start - 100):start]
    if re.search(r"[:=] *\r?\n *\Z", prefix):
        before = prefix.rstrip(" \r\n")
        if not re.search(r"[|\t]", before.split("\n")[-1]):
            prefix = before
    return _BOUNDARY.split(prefix)[-1]


def _decision(kind, value, left, mode):
    """Страна ограничивает множество кандидатов, но не подтверждает банк."""
    if mode == "format":
        return "format"
    country = value[4:6] if kind == "SWIFT" else value[:2]
    if country not in ISO_CODES:
        return None
    if mode == "country":
        return "country"
    if kind == "IBAN":
        if LENGTHS.get(country) != len(value) or not 2 <= int(value[2:4]) <= 98 or not iban(value):
            return None
    if mode == "checksum":
        return "checksum" if kind == "IBAN" else "country"
    if _LABELS[kind].search(left):
        return "label"
    if mode == "label" or _OTHER.search(left):
        return None
    if _BANK.search(left):
        if kind == "IBAN" or (_DIRECT_BANK.search(left) and any(c.isdigit() for c in value)):
            return "bank"
        return "ambiguous"
    return None


def _candidates(text, existing, mode):
    for kind, pattern in (("IBAN", _IBAN), ("SWIFT", _SWIFT)):
        for match in pattern.finditer(text):
            start, end = match.span()
            value = re.sub("[ -]", "", match[0]).upper()
            if kind == "IBAN":
                # PRINTED_IBAN допускает короткую запись и фрагмент
                # слишком длинной серии групп. Не принимаем такие префиксы.
                if not 15 <= len(value) <= 34:
                    continue
                if len(value) == 32 and len(match[0]) > 32 and re.match(
                    r"[ -][A-Za-z0-9]{4}\b", text[end:end+6]
                ):
                    continue
                if mode not in {"format", "country"}:
                    # Отделяем только отдельное слово или год после полной
                    # национальной группы. Контрольную сумму проверит _decision.
                    size = LENGTHS.get(value[:2])
                    if size and len(value) > size:
                        cut = [i+1 for i, c in enumerate(match[0]) if c.isalnum()][size-1]
                        if re.fullmatch(r"[ -][A-Za-z]+| (?:19|20)[0-9]{2}", match[0][cut:]):
                            end = start + cut
                            value = value[:size]
            if any(s.start < end and start < s.end for s in existing):
                continue
            reason = _decision(kind, value, _left(text, start), mode)
            if reason:
                yield start, end, kind, reason


def windows(text: str, existing: list[Span]) -> list[tuple[int, int]]:
    """До четырёх коротких окон только для неоднозначной связи с банком."""
    result = []
    for start, end, _, reason in _candidates(text, existing, "combined"):
        if reason != "ambiguous":
            continue
        bounds = max(0, start - 100), min(len(text), end + 100)
        if bounds not in result:
            result.append(bounds)
            if len(result) == _LIMIT:
                break
    return result


def supplement(text: str, existing: list[Span], proposals: Iterable[Span] = (),
               *, mode="combined") -> list[Span]:
    """Возвращаем только добавки. Модель должна подтвердить весь код в оригинале."""
    if mode not in _MODES:
        raise ValueError(f"Неизвестный режим {mode}")
    proposed = {}
    if mode == "combined":
        for proposal in proposals:
            key = proposal.start, proposal.end, proposal.type
            if proposal.confidence >= _MIN_CONFIDENCE:
                proposed[key] = max(proposal.confidence, proposed.get(key, 0.0))
    regions = windows(text, existing) if proposed else []
    additions = []
    for start, end, kind, reason in _candidates(text, existing, mode):
        confidence = 1.0
        if reason == "ambiguous":
            if (start, end, kind) not in proposed or not any(a <= start and end <= b for a, b in regions):
                continue
            confidence = proposed[start, end, kind]
            reason = "nym"
        additions.append(Span(start, end, kind, confidence, "international_" + reason))
    # Оба регулярных выражения ищут непересекающиеся токены. Группы
    # печатного IBAN короче SWIFT, а слитный IBAN длиннее него.
    return sorted(additions, key=lambda span: span.start)

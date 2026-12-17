"""Отключаемые опыты по зарплате. Вызываются явно после сведения находок."""

import re
from collections.abc import Callable

from pii.contracts import Span
from pii.rules.core import CONFIDENCE, NORMALIZE
from pii.rules.fields import AMOUNT

_PAY = r"(?:оклад(?:а|ом|у)?|зарплат[аыу]|заработн(?:ая плата|ой платы|ую плату)|з/?п|salary|wages?)"
_UNIT = r"(?:(?:тыс\.?|млн\.?) *)?(?:руб(?:лей|ля|ль|\.)?|т\. *р\.|р\.|₽|rub|usd|eur|[$€])"
# В «руб. В год компания...» заглавная буква после точки открывает новую фразу.
_PERIOD = r"(?:(?!(?<=\.) +(?-i:[А-ЯЁA-Z])) *(?:/|в |за ) *(?:месяц|мес\.?|год|час|month|year))?"
_MONEY = re.compile(rf"(?<![\w.,]){AMOUNT} *{_UNIT}{_PERIOD}(?!\w)", re.I)
_NUMBER = re.compile(AMOUNT)
_MONTH = r"(?:январь|февраль|март|апрель|май|июнь|июль|август|сентябрь|октябрь|ноябрь|декабрь|месяц)"
# Связку ищем вплотную к сумме. Вторая сумма, цена, отрицание и разрыв поля
# между подписью и числом не проходят через этот список допустимых слов.
_LEFT = re.compile(
    rf"(?<![\w-]){_PAY}(?: +сотрудника)?(?: +за +{_MONTH})?"
    rf"(?: +(?:составляет|составил[аи]?|установлена?|установили|равен|равна|is|was))?"
    rf"(?: +в +размере)?[ :=—-]{{1,10}}\Z", re.I,
)
# Надбавка к окладу и рост оклада выражены в рублях, но это другие суммы.
_EXCLUDE = re.compile(
    r"\b(?:не(?: +\w+){0,3}|без(?: +уч[её]та)?|отсутстви[ие]|кроме|вместо|сверх|к|из|"
    r"(?:штраф|задержк|задолженност|долг|налог|преми|бонус)\w*(?: +\w+){0,2}|"
    r"рост|(?:сниж|повыш|увелич|уменьш)ени[ея]|неизвест(?:ен|на)|отмен[её]н[а]?) +\Z", re.I,
)
_PAY_HEADER = re.compile(rf"(?:(?:должностной|ежемесячный|базовый) +)?{_PAY}", re.I)
_PRICE_HEADER = re.compile(r"(?:цена|стоимость|price|cost)(?: +товара)?", re.I)
_SUFFIX = re.compile(rf"(?:(?: *, *| +){_UNIT}{_PERIOD}| *\( *{_UNIT}{_PERIOD} *\))\Z", re.I)


def _merge(text, existing, additions):
    if any(not 0 <= s.start < s.end <= len(text) for s in existing):
        raise ValueError("Границы исходной находки не соответствуют тексту")
    # Оставляем приоритет за исходной находкой даже при частичном перекрытии.
    result = list(existing)
    if not additions:
        return result
    used = bytearray(len(text))
    for s in existing:
        used[s.start:s.end] = b"\1" * (s.end - s.start)
    for s in additions:
        if not any(used[s.start:s.end]):
            result.append(s)
            used[s.start:s.end] = b"\1" * (s.end - s.start)
    return sorted(result, key=lambda s: s.start)


def _linked(text: str, start: int, end: int) -> bool:
    left = text[max(0, start - 144):start].translate(NORMALIZE)
    m = _LEFT.search(left)
    return bool(m and len(left) - m.start() <= 96 and not _EXCLUDE.search(left[:m.start()]))


def apply_text(text: str, existing: list[Span], *,
               accept: Callable[[str, int, int], bool] = _linked) -> list[Span]:
    """Для своего опыта передайте accept(исходный_текст, начало_суммы, конец_суммы)."""
    additions = []
    for m in _MONEY.finditer(text.translate(NORMALIZE)):
        a, b = m.span()
        if accept(text, a, b):
            additions.append(Span(a, b, "ЗАРПЛАТА", CONFIDENCE[3], "check:pay-text"))
    return _merge(text, existing, additions)


def _role(header: str) -> str | None:
    title = _SUFFIX.sub("", header)
    if _PAY_HEADER.fullmatch(title):
        return "salary"
    if _PRICE_HEADER.fullmatch(title):
        return "price"
    return None


def apply_table(text: str, existing: list[Span], *,
                role: Callable[[str], str | None] = _role) -> list[Span]:
    """role(заголовок) возвращает salary, salary_unit, price или None.

    salary_unit подтверждает единицу в шапке для сумм без валюты в ячейках.
    """
    additions, rows = [], []
    headers = None
    offset = 0
    for line in text.translate(NORMALIZE).splitlines(keepends=True):
        start = offset
        offset += len(line)
        sep = next((s for s in ("|", "\t", ";") if s in line), None)
        if sep is None:
            headers = None
            continue
        # Сохраняем пустые ячейки и исходные позиции, включая CRLF и пробелы.
        cells = line.rstrip("\r\n").split(sep)
        # Год в названии колонки еще не делает новую шапку строкой данных.
        if not any(_NUMBER.fullmatch(c.strip()) or _MONEY.fullmatch(c.strip()) for c in cells):
            # Пропуск в колонке оклада не отменяет шапку для следующих строк.
            if headers is not None and sep == delimiter and len(cells) == len(headers):
                if "-" in line and all(not c.strip() or re.fullmatch(r":?-+:?", c.strip()) for c in cells):
                    continue
                if any(h == "salary" and c.strip().lower() in {"уточняется", "нет", "не указан", "н/д"}
                       for h, c in zip(headers, cells)):
                    continue
            if any(len(c) > 120 for c in cells):
                headers = None
                continue
            roles = [role(c.strip()) for c in cells]
            headers = ["salary" if h == "salary_unit" else h for h in roles]
            units = [h == "salary_unit" or bool(_SUFFIX.search(c.strip())) for h, c in zip(roles, cells)]
            delimiter = sep
            continue
        if headers is None or sep != delimiter or len(cells) != len(headers):
            headers = None
            continue
        if "salary" not in headers:
            continue

        row_prices, row_salaries = set(), set()
        for j, raw in enumerate(cells):
            value = raw.strip()
            a = start + len(raw) - len(raw.lstrip())
            b = a + len(value)
            start += len(raw) + 1
            money = _MONEY.fullmatch(value)
            number = _NUMBER.fullmatch(value)
            if headers[j] == "salary" and (money or (units[j] and number)):
                additions.append(Span(a, b, "ЗАРПЛАТА", CONFIDENCE[4], "label:pay-column"))
                row_salaries.add((a, b))
            elif headers[j] == "price" and (money or number):
                row_prices.add((a, b))
        if row_prices and row_salaries:
            rows.append((row_prices, row_salaries))

    # Снимать метку с цены можно, только если оклад той же строки пережил
    # проверку пересечений. Занятые соседним полем суммы этого не подтверждают.
    merged = _merge(text, existing, additions)
    accepted = {(s.start, s.end) for s in merged if s.type == "ЗАРПЛАТА"}
    prices = set()
    for row_prices, row_salaries in rows:
        if row_salaries <= accepted:
            prices.update(row_prices)
    return [s for s in merged if s.type != "ЗАРПЛАТА" or (s.start, s.end) not in prices]

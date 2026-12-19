"""Отключаемое правило зарплаты K.

Работает поверх готовых находок конвейера после combined -> PAN_GUARD2 -> audit_r18,
добавляя ЗАРПЛАТА только на свободные (неперекрывающиеся) интервалы.

Правило K для признаков (pos, per, neg):
    (pos and (per or not neg)) or (per and not neg)
При отсутствии чужого слова во фразе (not neg) достаточно слова об оплате или периода;
при наличии чужого слова (neg) требуются одновременно и слово об оплате, и период.
"""

from __future__ import annotations

import re

from experiments import pay_pass
from pii.contracts import Span
from pii.rules.core import CONFIDENCE

# Шаблоны денежной суммы, в них учтены две ошибки ранней версии правила:
# (1) «множитель + валюта» идет раньше голого множителя, чтобы не обрезать границу на «тыс.»/«млн»;
# (2) ведущая граница слова \b перед «ч» в PERIOD, чтобы «тысяч» не давало ложный период.
_NUM = r"\d{1,3}(?:[ \u00a0\u202f]\d{3})+(?:[.,]\d{1,2})?|\d+(?:[.,]\d{1,2})?"
_PER = r"(?: ?(?:/ ?(?:мес\.?|месяц|час|год|ч\.?)|в (?:месяц|час|год)|ежемесячно|за (?:месяц|час)))"
AMOUNT = re.compile(
    rf"(?<![\w.,/-])(?:от )?(?:{_NUM}) ?"
    rf"(?:(?:тыс(?:яч[аи]?)?\.?|млн\.?) ?(?:руб(?:лей|ля|ль|\.)?|₽|р\.?)|"
    rf"(?:тыс(?:яч[аи]?)?\.?|млн\.?|т\. ?р\.?|[кk])|"
    rf"руб(?:лей|ля|ль|\.)?|₽|р\.?|т\. ?р\.?)"
    rf"(?:{_PER})?"
    rf"(?: ?(?:до|-|–) ?(?:{_NUM}) ?(?:тыс(?:яч[аи]?)?\.?|млн\.?|[кk])?"
    rf"(?: ?(?:руб(?:лей|ля|ль|\.)?|₽|р\.?))?(?:{_PER}))?(?!\w)",
    re.I,
)

PERIOD = re.compile(r"мес|час|год|\bч\b|ежемесячн", re.I)
CURR = re.compile(r"руб|₽|р\.|р\b|тыс|млн|[кk]\b", re.I)
POS = re.compile(
    r"оклад|зарплат|заработн|з/п|\bзп\b|salary|вознагражден|оплат\w* труд|"
    r"получа(?:ет|ю|ть|ла|л)\b|зарабатыва|плат(?:ят|им|ит)\b|\bдоход|ставк|"
    r"на руки|заработ|выплачива|жаловань",
    re.I,
)
NEG_GROUPS: dict[str, str] = {
    "цена и покупка": r"цен[аыуе]|стоим|стоит|куп|прода|заказ|товар|тариф|подписк|абонент|скидк|чек\b|прайс|артикул|услуг",
    "сделка и договор": r"договор|контракт|сделк|поставк|аванс|предоплат|смет|бюджет|закупк|тендер",
    "аренда и жилье": r"аренд|квартплат|коммунал|съ[её]м|ипотек|жкх",
    "кредит и долг": r"кредит|за[йе]м|долг|задолж|процент|взнос|рассроч|пен[ия]\b",
    "налог и штраф": r"налог|ндфл|ндс|штраф|госпошлин|сбор\b",
    "страховка": r"страхов|полис|осаго|каско",
    "перевод и счет": r"перевод|перев[её]л|списан|зачислен|остат|баланс|лимит|плат[её]ж|оплат\w*\s+(?!труд)|сч[её]т",
    "выручка и оборот": r"выручк|оборот|прибыл|убыт|фонд оплаты|фот\b|расход|затрат|инвест",
    "другие выплаты": r"преми|бонус|алимент|пенси|пособи|стипенд|компенсац|командиров|суточн|отпускн|больничн|надбавк|материальн",
}
NEG_ANY = re.compile("|".join(NEG_GROUPS.values()), re.I)

_SENT_LEFT_SPLIT = re.compile(r"(?<=[.!?])\s|\n")
_SENT_RIGHT_SPLIT = re.compile(r"[.!?](?=\s|$)|\n")


def sentence_context(
    text: str, start: int, end: int, *, left_window: int = 140, right_window: int = 60
) -> tuple[str, str]:
    """Возвращает левую и правую части текущей фразы вокруг суммы."""
    left = _SENT_LEFT_SPLIT.split(text[max(0, start - left_window):start])[-1]
    right = _SENT_RIGHT_SPLIT.split(text[end:end + right_window])[0]
    return left, right


def features(text: str, start: int, end: int) -> dict[str, bool]:
    """Признаки денежной суммы: период в самом фрагменте, оплата и чужие слова во фразе."""
    value = text[start:end]
    left, right = sentence_context(text, start, end)
    around = left + " " + right
    return {
        "per": bool(PERIOD.search(value)),
        "pos": bool(POS.search(around)),
        "neg": bool(NEG_ANY.search(around)),
    }


def rule_k(feat: dict[str, bool]) -> bool:
    """Правило K: при чужом слове во фразе требуются одновременно и оплата, и период."""
    return (feat["pos"] and (feat["per"] or not feat["neg"])) or (feat["per"] and not feat["neg"])


def propose(text: str) -> list[Span]:
    """Находит денежные суммы в тексте, удовлетворяющие правилу K."""
    spans = []
    for match in AMOUNT.finditer(text):
        if not CURR.search(match.group(0)):
            continue
        start, end = match.span()
        if rule_k(features(text, start, end)):
            spans.append(Span(start, end, "ЗАРПЛАТА", CONFIDENCE[3], "check:salary-k"))
    return spans


def apply(text: str, found: list[Span]) -> list[Span]:
    """Добавляет ЗАРПЛАТА по правилу K только на свободные интервалы."""
    return pay_pass._merge(text, list(found), propose(text))

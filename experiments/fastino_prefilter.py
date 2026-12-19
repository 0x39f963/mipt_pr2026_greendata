"""Дешёвый предфильтр окон/документов для ступени Fastino (КАРТА_СРОК).

Пропускает окно, если в нём нет ни явной формы срока карты (MM/YY, MM/YYYY, «до MM.YY»),
ни широкого кандидата срока рядом с признаками карты/платежа/срока действия (радиус 250 знаков).
Только стандартная библиотека, линейные регулярные выражения, без логирования текстов.
"""

from __future__ import annotations

import re
from typing import Final

DEFAULT_RADIUS: Final[int] = 250

# Признаки банковской карты, платёжной системы, оплаты или срока действия (RU + EN).
# Граница слова не включает '_', чтобы срабатывать на полях вида банк_карта, действует_до, card_exp.
RE_CARD_CONTEXT: Final[re.Pattern[str]] = re.compile(
    r"(?<![а-яёa-z0-9])(?:"
    r"карт[аыеуой](?:ми|х|м)?|карточк\w*|пластик\w*|"
    r"дебетов\w*|кредитн\w*|зарплатн\w*|перевыпуск\w*|"
    r"card(?:s|holder|no|num|number)?|credit\s+card|debit\s+card|pan|cv[vc]2?|цв[вц]2?|свв2?|"
    r"visa|виза|master\s*card|мастер\s*кард|maestro|маэстро|union\s*pay|amex|"
    r"срок(?:\w*[\s_]+(?:действ\w*|карт\w*|до|по)|(?=\s*[:=\-]|\s+\d))|"
    r"действ\w*[\s_]+(?:до|по)|год(?:ен|на)[\s_]+(?:до|по)|"
    r"valid[\s_]*(?:thru|through|until|to)|good[\s_]*thru|expir\w*|exp\.?(?=[\s_]*[:=\-]|[\s_]+\d)|"
    r"mm\s*/\s*yy(?:yy)?|мм\s*/\s*гг(?:гг)?|"
    r"оплат\w*|платеж\w*|платёж\w*|списан\w*|банкомат\w*|эквайр\w*"
    r")(?![а-яёa-z0-9])"
    r"|(?<!\d)(?:\d{4}[ \t\u00a0\-]){3}\d{4}(?!\d)"
    r"|(?<!\d)(?:\d{4,6}[ \t\u00a0\-]?)?[*Xx\u2022\u00b7]{2,12}[ \t\u00a0\-]?\d{4}(?!\d)",
    re.I,
)

# Широкий набор форм кандидата срока карты: MM/YY(YY), MM.YY(YY), MM-YY(YY), MM YY(YY),
# YYYY-MM, MMYY (4 цифры), полные даты DD.MM.YY(YY), месяцы словом RU/EN и прописные годы.
RE_EXPIRY_CANDIDATE: Final[re.Pattern[str]] = re.compile(
    r"(?<!\d)(?:"
    r"(?:0?[1-9]|1[0-2])[ \t\u00a0]*[/.\-\u2010\u2011\u2012\u2013\u2014][ \t\u00a0]*(?:19\d{2}|20\d{2}|\d{2})(?![\d/\-])"
    r"|(?:0[1-9]|1[0-2])[ \t\u00a0]+(?:20\d{2}|[1-4]\d)(?!\d)"
    r"|(?:20\d{2})[/.\-](?:0[1-9]|1[0-2])(?![\d/\-])"
    r"|(?:0[1-9]|1[0-2])[1-4]\d(?!\d)"
    r"|(?:0?[1-9]|[12]\d|3[01])[./\-](?:0?[1-9]|1[0-2])[./\-](?:19\d{2}|20\d{2}|\d{2})(?!\d)"
    r")"
    r"|(?<![а-яёa-z0-9_])(?:"
    r"янв(?:ар[яьею]|а)?\.?|фев(?:рал[яьею]|р)?\.?|мар(?:т[аеу]?)?\.?|апр(?:ел[яьею])?\.?|"
    r"ма[йяею]\.?|июн[яьею]?\.?|июл[яьею]?\.?|авг(?:уст[аеу]?)?\.?|"
    r"сен(?:тябр[яьею]|т)?\.?|окт(?:ябр[яьею])?\.?|ноя(?:бр[яьею])?\.?|дек(?:абр[яьею])?\.?|"
    r"jan(?:uary)?\.?|feb(?:ruary)?\.?|mar(?:ch)?\.?|apr(?:il)?\.?|may\.?|"
    r"jun(?:e)?\.?|jul(?:y)?\.?|aug(?:ust)?\.?|sep(?:t(?:ember)?)?\.?|"
    r"oct(?:ober)?\.?|nov(?:ember)?\.?|dec(?:ember)?\.?"
    r")(?![а-яёa-z0-9_])"
    r"|(?<![а-яёa-z0-9_])(?:двадцат\w*|тридцат\w*|две\s+тысяч\w*)(?![а-яёa-z0-9_])",
    re.I,
)

# Явные формы срока карты MM/YY, MM/YYYY (вне URL/путей/3-компонентных дат) и «до/по MM.YY».
RE_STANDALONE_MM_SLASH_YY: Final[re.Pattern[str]] = re.compile(
    r"(?<![\w/.\-])(?:0[1-9]|1[0-2])[ \t\u00a0]*/[ \t\u00a0]*(?:20[1-4]\d|[1-4]\d)(?![\w/.\-])"
)
RE_STANDALONE_DO_EXP: Final[re.Pattern[str]] = re.compile(
    r"(?<![а-яёa-z0-9])(?:до|по|until|thru)[ \t\u00a0]+(?:0[1-9]|1[0-2])[ \t\u00a0]*[/.\- ][ \t\u00a0]*(?:20[1-4]\d|[1-4]\d)(?![\d/.\-])",
    re.I,
)


def has_expiry_candidate(text: str, radius: int = DEFAULT_RADIUS) -> bool:
    """Возвращает True, если в фрагменте есть явный срок карты или кандидат срока рядом с контекстом карты."""
    if not text:
        return False
    if RE_STANDALONE_MM_SLASH_YY.search(text) or RE_STANDALONE_DO_EXP.search(text):
        return True
    if not RE_CARD_CONTEXT.search(text):
        return False
    if radius <= 0:
        return bool(RE_EXPIRY_CANDIDATE.search(text))
    n = len(text)
    for match in RE_EXPIRY_CANDIDATE.finditer(text):
        left = match.start() - radius
        if left < 0:
            left = 0
        right = match.end() + radius
        if right > n:
            right = n
        if RE_CARD_CONTEXT.search(text, left, right):
            return True
    return False

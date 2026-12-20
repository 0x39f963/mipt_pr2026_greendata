"""Правило для ЗАРПЛАТА группы b34: уточняет границы, снимает ложные ответы
и добирает пропущенные суммы зарплаты.

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети.
"""
from __future__ import annotations

from collections import defaultdict as _defaultdict, deque as _deque
from dataclasses import dataclass as _dataclass
from typing import Sequence

try:
    from pii.contracts import Span
except ImportError:  # pragma: no cover - запасной класс, если пакета pii нет
    @_dataclass(frozen=True, slots=True)
    class Span:  # type: ignore[no-redef]
        start: int
        end: int
        type: str
        confidence: float
        source: str = ""

        def __post_init__(self) -> None:
            if type(self.start) is not int or type(self.end) is not int:
                raise ValueError("границы должны быть целыми")
            if not 0 <= self.start < self.end:
                raise ValueError("пустой или отрицательный интервал")
            if isinstance(self.confidence, bool) or not 0.0 <= self.confidence <= 1.0:
                raise ValueError("уверенность вне [0, 1]")

# --- Встроенный код исходного правила ---
"""Правило постобработки ЗАРПЛАТА: уточнение границ, снятие ложных ответов, добор пропусков.

Только стандартная библиотека Python (`re`), детерминированно, идемпотентно, без побочных эффектов.
Гарантии:
- никогда не меняет, не снимает и не сдвигает ответы с типом, отличным от 'ЗАРПЛАТА';
- никогда не добавляет и не расширяет ответ 'ЗАРПЛАТА' так, чтобы он пересек ответ другого типа.
"""

import re

TARGET = 'ЗАРПЛАТА'

# ---------------------------------------------------------------------------
# 1. Деление на предложения и части предложений (с учетом русских сокращений)
# ---------------------------------------------------------------------------
_SENT_BOUND_RE = re.compile(
    r'[\n\r;!?]|'
    r'(?<!руб)(?<!тыс)(?<!млн)(?<!мес)(?<!т\.р)(?<!коп)(?<!ст)(?<!гг)(?<!\b[а-яёa-z])(?<!\d)\.(?:\s|$)',
    re.I,
)
_SUBCLAUSE_BOUND_RE = re.compile(
    r'[\n\r;!?()\[\]]|,\s+|'
    r'(?<!руб)(?<!тыс)(?<!млн)(?<!мес)(?<!т\.р)(?<!коп)(?<!ст)(?<!гг)(?<!\b[а-яёa-z])(?<!\d)\.(?:\s|$)',
    re.I,
)


def _split_context(
    text: str,
    s: int,
    e: int,
    bound_re: re.Pattern,
    win_l: int,
    win_r: int,
) -> tuple[str, str, int, int]:
    """Возвращает (левый контекст, правый контекст, смещение начала, смещение конца)."""
    l_base = max(0, s - win_l)
    r_lim = min(len(text), e + win_r)
    l_raw = text[l_base:s]
    r_raw = text[e:r_lim]
    b_l = 0
    for m in bound_re.finditer(l_raw):
        b_l = m.end()
    m_r = bound_re.search(r_raw)
    b_r = m_r.start() if m_r else len(r_raw)
    return l_raw[b_l:], r_raw[:b_r], l_base + b_l, e + b_r


def _last_dist(rx: re.Pattern, s: str) -> int | None:
    best = None
    for m in rx.finditer(s):
        best = len(s) - m.end()
    return best


def _first_dist(rx: re.Pattern, s: str) -> int | None:
    m = rx.search(s)
    return m.start() if m else None


# ---------------------------------------------------------------------------
# 2. Общие русские и английские шаблоны: что указывает на зарплату, а что нет
# ---------------------------------------------------------------------------

# Уровень 1A: однозначные слова о личной зарплате (годятся и для сумм за период, и для разовых;
# без нормативных и сводных понятий вроде МРОТ и ФОТ: это не персональные данные).
_POS_EXPLICIT_STRICT_RE = re.compile(
    r'(?i)(?:'
    r'зарплат\w*|заработн\w*\s+плат\w*|(?<![а-яёa-z0-9_])з/?п(?![а-яёa-z0-9_])|'
    r'оклад\w*|должностн\w*\s+оклад\w*|'
    r'оплат\w*\s+труд\w*|услови\w*\s+оплат\w*\s+труд\w*|'
    r'заработ(?:ок|ка|ку|ком|ке|к\w*)|зарабатыва\w*|'
    r'уров(?:ень|ня|ню|нем|не)\s+(?:оплат\w*\s+труд|доход|вознагражден|оклад|зарплат|з/?п|заработ)\w*|'
    r'размер\w*\s+(?:оплат\w*\s+труд|оклад|зарплат|з/?п|заработ)\w*|'
    r'сумм\w*\s+(?:оклад|зарплат|з/?п|заработ)\w*|'
    r'тарифн\w*\s+ставк\w*|часов\w*\s+ставк\w*|ставк\w*\s+(?:в\s+час|за\s+час|в\s+смену|за\s+смену|в\s+день|оплат\w*\s+труд)|'
    r'среднемесячн\w*\s+(?:доход|заработ|з/?п|оплат|выплат)\w*|'
    r'ежемесячн\w*\s+(?:доход|заработ|оклад|вознагражден)\w*|'
    r'зарплатн\w*\s+вилк\w*|вилк\w*\s+(?:з/?п|зарплат|оклад|доход)\w*|'
    r'получк\w*|жалован\w*|денежн\w*\s+(?:довольств|содержан)\w*|'
    r'расчетн\w*\s+лист\w*|зарплатн\w*\s+ведомост\w*|2-?ндфл|справк\w*\s+о\s+доход\w*|'
    r'\b(?:salary|salaries|wage|wages|payroll|base\s+pay|pay\s+rate)\b'
    r')'
)

# Уровень 1B: кадровые и бухгалтерские слова, однозначные для сумм за период
# или сразу после суммы (например, "120 000 руб. - к выдаче / начислено / вилка")
_POS_EXPLICIT_PER_OR_POST_RE = re.compile(
    r'(?i)(?:'
    r'вилк\w*(?!\s+цен)|грейд\w*|оффер\w*|'
    r'к\s+выдач\w*|по\s+ведомост\w*|ведомост\w*|начислен\w*|'
    r'оплат\w*\s+работ\w*|услови\w*\s+оплат\w*'
    r')'
)

# Уточнения справа: налог, «на руки», «до вычета» (для "до/после вычета" нужен НДФЛ/налог)
_POS_RIGHT_TAX_RU_RE = re.compile(
    r'(?i)(?:'
    r'на\s+руки|до\s+вычет\w*\s+(?:ндфл|налог\w*)|после\s+вычет\w*\s+(?:ндфл|налог\w*)|'
    r'гросс\w*|нетто|чистыми|грязными|бел\w*\s+(?:з/?п|зарплат\w*)'
    r')'
)
# Английские gross/net допускаются только у сумм с валютой или масштабом (голые числа в журналах никогда)
_POS_RIGHT_TAX_EN_RE = re.compile(r'(?i)\b(?:gross|net)\b(?![.\w/])')

# Уровень 2A: слова о вознаграждении, доходе, оплате (только суммы за период)
_POS_INCOME_PER_RE = re.compile(
    r'(?i)(?:'
    r'(?<!процентн\w\s)(?<!пассивн\w\s)(?<!арендн\w\s)доход\w*(?!\s*(?:от\s+(?:аренд|сдач|инвестиц|вклад|депозит|продаж|акци)|ност))|'
    r'вознагражден\w*(?!\s*(?:агент|брокер|посредник|банк|за\s+сделк|за\s+привлеч))|'
    r'гонорар\w*|'
    r'компенсац\w*(?!\s*(?:ущерб|вред|расход|затрат|стоимост|проезд|питани|связ|жиль|аренд|убыт|моральн))|'
    r'(?<![а-яёa-z0-9_])выплат\w*(?!\s*(?:дивиденд|кредит|ипотек|долг|страхов|алимент|ущерб|вред|штраф|процент|купон|вклад|пенси|пособи|стипенди|компенсац\w*\s+ущерб|налог))'
    r')'
)
_POS_OPLATA_PER_RE = re.compile(
    r'(?i)(?<![а-яёa-z0-9_])оплат\w*(?!\s*(?:заказ|товар|услуг|счет|сч[её]т|подписк|тариф|доставк|обучен|курс|лечен|ремонт|аренд|жкх|коммунал|связ|интернет|проезд|парков|жиль|квартир|кредит|ипотек|долг|штраф|налог|пошлин|билет|путевк|покупк|договор|контракт|хостинг|лицензи|полис|страхов|взнос|питани|проживани|отел|гостиниц))'
)

# Уровень 2B: подсказки о найме, работе, профессии (суммы за период и ни одной отрицательной подсказки в предложении)
_POS_HR_SENT_RE = re.compile(
    r'(?i)(?:'
    r'ваканси\w*|резюме|кандидат\w*|соискател\w*|'
    r'трудов\w*\s+(?:договор|книжк|отношени|стаж|деятельност)\w*|'
    r'прием\w*\s+на\s+работ\w*|принят\w*\s+на\s+(?:работ|должност)\w*|устроен\w*\s+(?:на|в)\b|'
    r'штатн\w*\s+расписани\w*|испытательн\w*\s+срок\w*|работодател\w*|'
    r'собеседовани\w*|трудоустройств\w*|'
    r'индексац\w*|пересмотр\w*\s+(?:з/?п|оклад|зарплат|доход|ставк)\w*|повышени\w*\s+(?:з/?п|оклад|зарплат|доход)\w*|'
    r'(?<![а-яёa-z0-9_])гпх(?![а-яёa-z0-9_])|тк\s+рф|самозанят\w*|'
    r'подработк\w*|фриланс\w*|вахт\w*|стажировк\w*|'
    r'должност\w*|сотрудник\w*|работник\w*|'
    r'график\w*\s+работ\w*|опыт\w*\s+работ\w*|полн\w*\s+занятост\w*|'
    r'(?<![а-яёa-z0-9_])работ[аеуыо]\w*'
    r')'
)

_POS_PROF_SENT_RE = re.compile(
    r'(?i)(?<![а-яёa-z0-9_])(?:'
    r'разработчик\w*|инженер\w*|менеджер\w*|аналитик\w*|бухгалтер\w*|программист\w*|'
    r'директор\w*|руководител\w*|специалист\w*|консультант\w*|водител\w*|курьер\w*|'
    r'врач\w*|учител\w*|преподавател\w*|юрист\w*|продав(?:ец|ц\w*)|кассир\w*|'
    r'администратор\w*|оператор\w*|маркетолог\w*|дизайнер\w*|тестировщик\w*|секретар\w*|'
    r'повар\w*|официант\w*|кладовщик\w*|грузчик\w*|строител\w*|мастер\w*|техник\w*|экономист\w*|'
    r'стажер\w*|архитектор\w*|логист\w*|аудитор\w*|финансист\w*|копирайтер\w*|редактор\w*|'
    r'переводчик\w*|механик\w*|электрик\w*|слесар\w*|сварщик\w*|монтажник\w*|прораб\w*|'
    r'медсестр\w*|фельдшер\w*|фармацевт\w*|воспитател\w*|охранник\w*|супервайзер\w*|'
    r'тимлид\w*|техлид\w*|джуниор\w*|мидл\w*|сеньор\w*'
    r')'
)

_POS_PAY_VERB_RE = re.compile(
    r'(?i)(?:'
    r'платят|платим|выплачива\w*|предлага[юе]\w*|предложил\w*|обеща[юе]\w*|'
    r'получа[юе]\w*|получил\w*|поднял\w*|повысил\w*|урезал\w*|снизил\w*'
    r')'
)

# Отрицательные финансовые подсказки не о зарплате (запрещают добор)
_NEG_FINANCIAL_RE = re.compile(
    r'(?i)(?:'
    # Аренда, жилье, коммунальные услуги
    r'аренд\w*|снять|сдам|сдается|сдач\w*|наем|найм\w*\s+жиль\w*|съем\w*\s+(?:жиль|квартир|комнат|офис)\w*|'
    r'коммунал\w*|(?<![а-яёa-z0-9_])жкх(?![а-яёa-z0-9_])|квартплат\w*|лизинг\w*|прокат\w*|'
    r'квартир\w*|комнат\w*|жиль[еяю]|помещени\w*|парковк\w*|паркинг\w*|коворкинг\w*|'
    # Кредиты, ипотека, долги, банковские операции
    r'кредит\w*|ипотек\w*|займ\w*|заем\w*|ссуд\w*|долг\w*|задолженност\w*|рассрочк\w*|'
    r'ежемесячн\w*\s+платеж\w*|платеж\w*\s+по\s+(?:кредит|ипотек|договор|счет|займ|лизинг|аренд|страхов|рассрочк)\w*|'
    r'взнос\w*|просрочк\w*|'
    r'баланс\w*|остат\w*\s+(?:на|по|средств|долг|счет)\w*|депозит\w*|вклад\w*|накоплен\w*|сбережен\w*|'
    r'лимит\w*|кэшбэк\w*|кешбэк\w*|комисси\w*|пополнен\w*|списан\w*|сняти\w*\s+налич\w*|'
    r'перевод\w*(?!\s+(?:на\s+должност|сотрудник|работник|з/?п|зарплат|оклад))|'
    # Цены, покупки, тарифы, подписки, заказы
    r'цен[ауеы](?![а-яёa-z])|стоимост\w*|стоит|стоил\w*|прайс\w*|'
    r'тариф\w*(?!н\w*\s+ставк)|подписк\w*|абонемент\w*|абонентск\w*|'
    r'покупк\w*|купить|купил\w*|продать|продал\w*|продаж\w*|скидк\w*|доставк\w*|билет\w*|путевк\w*|'
    r'заказ\w*|чек\w*|итого|к\s+оплат\w*|оплатит\w*|оплатил\w*|плата\s+за|оплата\s+за|'
    r'оплат\w*\s+(?:заказ|товар|услуг|счет|сч[её]т|подписк|тариф|доставк|обучен|курс|лечен|ремонт|аренд|жкх|коммунал|связ|интернет|проезд|парков|жиль|квартир|кредит|ипотек|долг|штраф|налог|пошлин|билет|путевк|покупк|хостинг|лицензи|полис|страхов|взнос)\w*|'
    # Услуги, потребительские траты
    r'обслуживани\w*|хостинг\w*|сервер\w*|лицензи\w*|домен\w*|интернет\w*|связ[иью]\b|мобильн\w*|'
    r'обучени\w*|курс\w*|репетитор\w*|секци\w*|кружк\w*|садик\w*|детск\w*\s+сад\w*|лечени\w*|ремонт\w*|'
    r'фитнес\w*|спортзал\w*|бассейн\w*|клининг\w*|реклам\w*|продвижени\w*|'
    r'расход\w*|затрат\w*|издержк\w*|трат[ия]\w*|трачу|уходит\s+на|уходят\s+на|'
    r'питани\w*|продукт\w*|бензин\w*|топлив\w*|проезд\w*|лекарств\w*|'
    # Штрафы, налоги, алименты, страховка, ущерб
    r'штраф\w*|пен[яию](?![а-яёa-z])|неустойк\w*|госпошлин\w*|пошлин\w*|алимент\w*|'
    r'убыт\w*|ущерб\w*|возмещени\w*|залог\w*|страхов\w*|осаго|каско|полис\w*|'
    r'налог\w*\s+(?:на|к\s+уплат|состав|в\s+размере)|'
    # Социальные выплаты (не зарплата)
    r'стипенди\w*|пенси\w*|пособи\w*|субсиди\w*|грант\w*|пожертвовани\w*|'
    # Финансы компании и бизнеса
    r'бюджет\w*(?!\s+(?:на\s+найм|позици|ваканси|должност))|выручк\w*|оборот\w*|прибыл\w*|капитал\w*|'
    r'инвестиц\w*|тендер\w*|закупк\w*|смет\w*|дивиденд\w*|купон\w*|доходност\w*|марж\w*|средн\w*\s+чек\w*|'
    # Английские отрицательные подсказки
    r'\b(?:rent|lease|loan|mortgage|credit|debt|balance|deposit|price|cost|total|order|invoice|'
    r'tariff|subscription|fine|penalty|alimony|insurance|budget|revenue|profit|expense|fee|refund|discount|hosting|license)\b'
    r')'
)

# Строгие существительные не о зарплате для снятия уже найденных ответов (без двусмысленных "стоит"/"к оплате", чтобы не терять верные)
_NEG_PRUNE_STRICT_RE = re.compile(
    r'(?i)(?:'
    r'аренд\w*|съем\w*\s+(?:жиль|квартир|комнат|офис)\w*|коммунал\w*|(?<![а-яёa-z0-9_])жкх(?![а-яёa-z0-9_])|квартплат\w*|лизинг\w*|'
    r'кредит\w*|ипотек\w*|займ\w*|заем\w*|долг\w*|задолженност\w*|рассрочк\w*|ежемесячн\w*\s+платеж\w*|платеж\w*\s+по\s+(?:кредит|ипотек|займ|лизинг|аренд|страхов)\w*|взнос\w*|'
    r'баланс\w*|остат\w*\s+(?:на|по|средств|долг|счет)\w*|депозит\w*|вклад\w*|лимит\w*|кэшбэк\w*|кешбэк\w*|комисси\w*|пополнен\w*|списан\w*|'
    r'перевод\w*(?!\s+(?:на\s+должност|сотрудник|работник|з/?п|зарплат|оклад))|'
    r'цен[ауеы](?![а-яёa-z])|стоимост\w*|прайс\w*|тариф\w*(?!н\w*\s+ставк)|подписк\w*|абонемент\w*|скидк\w*|доставк\w*|билет\w*|заказ\w*|чек\w*|итого|'
    r'штраф\w*|пен[яию](?![а-яёa-z])|неустойк\w*|госпошлин\w*|алимент\w*|убыт\w*|ущерб\w*|залог\w*|страхов\w*|осаго|каско|'
    r'стипенди\w*|пенси\w*|пособи\w*|субсиди\w*|грант\w*|'
    r'выручк\w*|оборот\w*|прибыл\w*|капитал\w*|инвестиц\w*|тендер\w*|смет\w*|дивиденд\w*|'
    r'хостинг\w*|ремонт\w*|обучени\w*|лечени\w*|расход\w*|затрат\w*|'
    r'\b(?:rent|lease|loan|mortgage|credit|debt|balance|deposit|price|cost|total|order|invoice|tariff|subscription|fine|penalty|alimony|insurance|revenue|profit|fee|refund)\b'
    r')'
)


# ---------------------------------------------------------------------------
# 3. Шаблоны сумм (числом, диапазоном, за период, прописью)
# ---------------------------------------------------------------------------
_NUM = r'(?:\d{1,3}(?:[\s\u00a0]\d{3})+(?:[.,]\d{1,2})?|\d{1,3}(?:,\d{3})+(?:\.\d{1,2})?|\d{1,7}(?:[.,]\d{1,2})?)'
_SCALE = r'(?:тыс(?:\.|яч[аи]?)?|млн\.?|т\.?\s*р\.?|[кk](?=[\s/,.;:)!?]|$))'
_CURR_PREFIX = r'(?:\$|€|£)'
_CURR = r'(?:руб(?:лей|ля|ль|\.)?|₽|р\.(?!\s*ф\.)|р(?=\s*/)|rur|rub|usd|\$|eur|€|долл(?:аров|ара|\.)?|евро|тенге|kzt|byn|uah|грн\.?|gbp|£)'
_PERIOD = r'(?:в\s+мес(?:яц|\.)?|/\s*мес\.?|в\s+год|/\s*год|в\s+час|/\s*час|в\s+смену|/\s*смен\w*|в\s+день|/\s*день|в\s+неделю|/\s*нед\.?|ежемесячно|/\s*(?:mo|yr|hr)\b)'

_MONEY_NUM_RE = re.compile(
    rf'(?i)(?<![\d.,/])'
    rf'(?:'
    rf'(?:от\s+{_CURR_PREFIX}?{_NUM}(?:\s*{_SCALE})?(?:\s*{_CURR})?\s*(?:до|[-–—])\s*|до\s+|от\s+)?'
    rf'{_CURR_PREFIX}?{_NUM}'
    rf'(?:\s*(?:[-–—]|до)\s*{_CURR_PREFIX}?{_NUM})?'
    rf'(?:\s*{_SCALE})?'
    rf'(?:\s*{_CURR})?'
    rf'(?:\s*{_PERIOD})?'
    rf')'
    rf'(?![\d])'
)

_RU_NUM_WORD = (
    r'(?:сто|двести|триста|четыреста|пятьсот|шестьсот|семьсот|восемьсот|девятьсот|'
    r'двадцать|тридцать|сорок|пятьдесят|шестьдесят|семьдесят|восемьдесят|девяносто|'
    r'десять|одиннадцать|двенадцать|тринадцать|четырнадцать|пятнадцать|шестнадцать|семнадцать|восемнадцать|девятнадцать|'
    r'один|одна|два|две|три|четыре|пять|шесть|семь|восемь|девять|полтора|полторы)'
)
_MONEY_WORDS_RE = re.compile(
    rf'(?i)(?<![а-яё])'
    rf'(?:от\s+{_RU_NUM_WORD}(?:\s+{_RU_NUM_WORD}){{0,2}}\s+(?:до\s+)?|до\s+|от\s+)?'
    rf'{_RU_NUM_WORD}(?:\s+{_RU_NUM_WORD}){{0,2}}\s+'
    rf'(?:тысяч[аи]?|миллион(?:а|ов)?)'
    rf'(?:\s+{_CURR})?'
    rf'(?:\s+{_PERIOD})?'
    rf'(?![а-яё])'
)

_HAS_CURR_RE = re.compile(rf'(?i){_CURR}|т\.?\s*р\.?')
_HAS_SCALE_RE = re.compile(rf'(?i){_SCALE}|миллион(?:а|ов)?')
_HAS_PERIOD_RE = re.compile(rf'(?i){_PERIOD}')
_HAS_DIGIT_OR_WORD_RE = re.compile(rf'(?i)\d|{_RU_NUM_WORD}')
_BARE_YEAR_RE = re.compile(r'^(?:19\d\d|20[0-4]\d)$')
_NON_MONEY_SHAPE_RE = re.compile(r'(?:%|°|\d{2}\.\d{2}\.\d{2,4}|\d{1,2}:\d{2}|\+\d|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})')

_LEFT_RANGE_RE = re.compile(
    rf'(?i)(?:от\s+{_NUM}(?:\s*{_SCALE})?(?:\s*{_CURR})?\s*(?:до|[-–—])\s*|от\s+)$'
)
_RIGHT_EXT_RE = re.compile(
    rf'(?i)^(?:'
    rf'(?:\s*(?:до|[-–—])\s*{_NUM}(?:\s*{_SCALE})?)?'
    rf'(?:\s*{_CURR})?'
    rf'(?:\s*{_PERIOD})?'
    rf')'
)


def _overlaps(a_s: int, a_e: int, b_s: int, b_e: int) -> bool:
    return a_s < b_e and b_s < a_e


def _overlaps_any(s: int, e: int, spans: list[tuple[int, int]]) -> bool:
    return any(_overlaps(s, e, os_, oe_) for os_, oe_ in spans)


def _parse_base_number(span_text: str) -> float | None:
    m = re.search(
        r'\d{1,3}(?:[\s\u00a0]\d{3})+(?:[.,]\d{1,2})?|\d{1,3}(?:,\d{3})+(?:\.\d{1,2})?|\d+(?:[.,]\d{1,2})?',
        span_text,
    )
    if not m:
        return None
    raw = re.sub(r'[\s\u00a0]', '', m.group(0))
    if re.fullmatch(r'\d{1,3}(?:,\d{3})+(?:\.\d{1,2})?', raw):
        raw = raw.replace(',', '')
    else:
        raw = raw.replace(',', '.')
    try:
        val = float(raw)
    except ValueError:
        return None
    low = span_text.lower()
    if re.search(r'млн|миллион', low):
        val *= 1_000_000.0
    elif re.search(r'тыс|т\.?\s*р|\d[кk](?:[\s/,.;:)!?]|$)', low):
        val *= 1_000.0
    return val


def _clean_match_bounds(text: str, s: int, e: int) -> tuple[int, int]:
    while s < e and text[s].isspace():
        s += 1
    while e > s and text[e - 1].isspace():
        e -= 1
    if e > s and text[e - 1] == '.':
        sub = text[s:e].lower()
        if not re.search(r'(?:руб|тыс|млн|мес|долл|грн|нед|т\.?\s*р|(?<=[\d\s])р)\.$', sub):
            e -= 1
    return s, e


def _expand_existing(
    text: str,
    s: int,
    e: int,
    other_spans: list[tuple[int, int]],
) -> tuple[int, int]:
    """Расширяет найденный ответ ЗАРПЛАТА: добирает пропущенное начало 'от X до' и хвост с валютой или периодом."""
    ns, ne = s, e
    left_chunk = text[max(0, ns - 40):ns]
    ml = _LEFT_RANGE_RE.search(left_chunk)
    if ml:
        cand_s = ns - (len(left_chunk) - ml.start())
        if not _overlaps_any(cand_s, ne, other_spans):
            ns = cand_s

    right_chunk = text[ne:min(len(text), ne + 50)]
    mr = _RIGHT_EXT_RE.match(right_chunk)
    if mr and mr.end() > 0:
        cand_e = ne + mr.end()
        cand_s, cand_e = _clean_match_bounds(text, ns, cand_e)
        if cand_e > ne and not _overlaps_any(cand_s, cand_e, other_spans):
            ns, ne = cand_s, cand_e

    return ns, ne


def _should_prune_existing(text: str, s: int, e: int) -> bool:
    """Высокоточный фильтр ложных ответов ЗАРПЛАТА (рассчитан на то, чтобы не терять верные)."""
    sub = text[s:e].strip()
    if not sub or not _HAS_DIGIT_OR_WORD_RE.search(sub):
        return True
    if _NON_MONEY_SHAPE_RE.search(sub):
        return True

    has_curr = bool(_HAS_CURR_RE.search(sub))
    has_scale = bool(_HAS_SCALE_RE.search(sub))
    has_per = bool(_HAS_PERIOD_RE.search(sub))

    cl, cr, _, _ = _split_context(text, s, e, _SUBCLAUSE_BOUND_RE, 160, 120)
    pl_exp = _last_dist(_POS_EXPLICIT_STRICT_RE, cl)
    pl_exp2 = _last_dist(_POS_EXPLICIT_PER_OR_POST_RE, cl)
    pl_inc = _last_dist(_POS_INCOME_PER_RE, cl)
    pr_exp = _first_dist(_POS_EXPLICIT_STRICT_RE, cr)
    pr_exp2 = _first_dist(_POS_EXPLICIT_PER_OR_POST_RE, cr)
    pr_tax = _first_dist(_POS_RIGHT_TAX_RU_RE, cr)
    nl = _last_dist(_NEG_PRUNE_STRICT_RE, cl)
    nr = _first_dist(_NEG_PRUNE_STRICT_RE, cr)

    # Правило P1: голое число (без валюты, масштаба и периода), похожее на год или не длиннее 4 цифр, без подписи зарплаты прямо слева
    if not has_curr and not has_scale and not has_per:
        compact = re.sub(r'[\s\u00a0]', '', sub)
        if _BARE_YEAR_RE.fullmatch(compact):
            return True
        n_dig = len(re.findall(r'\d', sub))
        if n_dig <= 4 and pl_exp is None and pl_exp2 is None and pl_inc is None and pr_tax is None:
            return True

    # Правило P2: в той же части предложения есть строгое финансовое слово не о зарплате и нет ни одной положительной подсказки
    has_any_pos_sub = (
        pl_exp is not None
        or pl_exp2 is not None
        or pl_inc is not None
        or pr_exp is not None
        or pr_exp2 is not None
        or pr_tax is not None
    )
    if not has_any_pos_sub:
        if nl is not None and nl <= 25:
            return True
        if nr is not None and nr <= 18:
            return True

    return False


def _is_valid_candidate_amount(sub: str, *, allow_bare: bool) -> bool:
    if not sub or _NON_MONEY_SHAPE_RE.search(sub):
        return False
    has_curr = bool(_HAS_CURR_RE.search(sub))
    has_scale = bool(_HAS_SCALE_RE.search(sub))
    has_per = bool(_HAS_PERIOD_RE.search(sub))

    if not (has_curr or has_scale or has_per):
        if not allow_bare:
            return False
        compact = re.sub(r'[\s\u00a0]', '', sub)
        if _BARE_YEAR_RE.fullmatch(compact):
            return False
        val = _parse_base_number(sub)
        if val is None or val < 10_000 or val > 10_000_000:
            return False
        if re.search(r'\d{8,}', sub):
            return False
        return True

    if has_per and not has_curr and not has_scale:
        return False

    val = _parse_base_number(sub)
    if val is not None:
        if re.search(r'(?i)(?:час|день|смен)', sub):
            if val < 100 or val > 100_000:
                return False
        else:
            if val < 1_000 or val > 50_000_000:
                return False
        if re.search(r'\d{8,}', sub):
            return False
    return True


def _context_accepts_candidate(
    text: str,
    s: int,
    e: int,
    pos_spans: list[tuple[int, int]],
    *,
    enable_tier2: bool = True,
    enable_tier2_hr: bool = True,
    enable_tier2_pos_span: bool = True,
) -> bool:
    sub = text[s:e]
    has_curr = bool(_HAS_CURR_RE.search(sub))
    has_scale = bool(_HAS_SCALE_RE.search(sub))
    has_per = bool(_HAS_PERIOD_RE.search(sub))
    is_bare = not (has_curr or has_scale or has_per)

    cl, cr, _, _ = _split_context(text, s, e, _SUBCLAUSE_BOUND_RE, 140, 90)
    sl, sr, sent_s, sent_e = _split_context(text, s, e, _SENT_BOUND_RE, 220, 140)

    nl_sub = _last_dist(_NEG_FINANCIAL_RE, cl)
    nr_sub = _first_dist(_NEG_FINANCIAL_RE, cr)
    nl_sent = _last_dist(_NEG_FINANCIAL_RE, sl)
    nr_sent = _first_dist(_NEG_FINANCIAL_RE, sr)
    has_neg_sent = (nl_sent is not None) or (nr_sent is not None)

    pl_exp_sub = _last_dist(_POS_EXPLICIT_STRICT_RE, cl)
    pr_exp_sub = _first_dist(_POS_EXPLICIT_STRICT_RE, cr)
    pr_post_sub = _first_dist(_POS_EXPLICIT_PER_OR_POST_RE, cr)
    pr_tax_ru = _first_dist(_POS_RIGHT_TAX_RU_RE, cr)
    pr_tax_en = _first_dist(_POS_RIGHT_TAX_EN_RE, cr) if (has_curr or has_scale) else None

    # Жесткий запрет по отрицательной подсказке в части предложения
    if nl_sub is not None and (pl_exp_sub is None or nl_sub < pl_exp_sub):
        return False
    if nr_sub is not None and nr_sub <= 22:
        if pl_exp_sub is None and (pr_tax_ru is None or nr_sub < pr_tax_ru) and (pr_exp_sub is None or nr_sub < pr_exp_sub):
            return False

    # --- Уровень 1: явное слово о зарплате в той же части предложения ---
    if pl_exp_sub is not None:
        if is_bare:
            if pl_exp_sub <= 25 and not has_neg_sent:
                return True
        else:
            if pl_exp_sub <= 80:
                return True

    # Явное слово о зарплате или налоговое уточнение сразу справа
    if not is_bare and nl_sub is None:
        if pr_exp_sub is not None and pr_exp_sub <= 22:
            return True
        if pr_post_sub is not None and pr_post_sub <= 18 and not has_neg_sent:
            return True
        if pr_tax_ru is not None and pr_tax_ru <= 18:
            if has_per or not has_neg_sent:
                return True
        if pr_tax_en is not None and pr_tax_en <= 15 and not has_neg_sent:
            return True

    # Голые числа (без валюты, масштаба и периода) вне уровня 1 не принимаются никогда
    if is_bare:
        return False

    if not enable_tier2:
        return False

    # --- Уровень 2: суммы за период (в месяц / /мес / в год / /час / ежемесячно) ---
    if has_per:
        # 2A: слово о зарплате, доходе или вознаграждении в части предложения слева
        pl_per_exp = _last_dist(_POS_EXPLICIT_PER_OR_POST_RE, cl)
        if pl_per_exp is not None and pl_per_exp <= 60:
            return True
        pl_inc_sub = _last_dist(_POS_INCOME_PER_RE, cl)
        if pl_inc_sub is not None and pl_inc_sub <= 75:
            return True
        pl_opl_sub = _last_dist(_POS_OPLATA_PER_RE, cl)
        if pl_opl_sub is not None and pl_opl_sub <= 10 and not has_neg_sent:
            return True

        # 2B: явная подпись зарплаты в том же предложении (можно через запятую, ближе любой отрицательной подсказки)
        pl_exp_sent = _last_dist(_POS_EXPLICIT_STRICT_RE, sl)
        if pl_exp_sent is not None and pl_exp_sent <= 120:
            if nl_sent is None or pl_exp_sent < nl_sent:
                return True

        # 2C: найм, работа, профессия, глагол оплаты рядом или ДОЛЖНОСТЬ в том же предложении (без отрицательных подсказок)
        if enable_tier2_hr and not has_neg_sent:
            pl_verb_sub = _last_dist(_POS_PAY_VERB_RE, cl)
            if pl_verb_sub is not None and pl_verb_sub <= 10:
                return True
            if _POS_HR_SENT_RE.search(sl):
                return True
            if _POS_PROF_SENT_RE.search(sl) or _POS_PROF_SENT_RE.search(sr):
                return True
            if enable_tier2_pos_span and pos_spans:
                if any(sent_s <= ps and pe <= sent_e for ps, pe in pos_spans):
                    return True

    return False


def _find_candidates(
    text: str,
    other_spans: list[tuple[int, int]],
    pos_spans: list[tuple[int, int]],
    *,
    enable_tier2: bool = True,
    enable_tier2_hr: bool = True,
    enable_tier2_pos_span: bool = True,
) -> list[tuple[int, int]]:
    raw: list[tuple[int, int]] = []
    for rx in (_MONEY_NUM_RE, _MONEY_WORDS_RE):
        for m in rx.finditer(text):
            s, e = _clean_match_bounds(text, m.start(), m.end())
            if s >= e:
                continue
            if _overlaps_any(s, e, other_spans):
                continue
            sub = text[s:e]
            if not _is_valid_candidate_amount(sub, allow_bare=True):
                continue
            if _context_accepts_candidate(
                text,
                s,
                e,
                pos_spans,
                enable_tier2=enable_tier2,
                enable_tier2_hr=enable_tier2_hr,
                enable_tier2_pos_span=enable_tier2_pos_span,
            ):
                raw.append((s, e))
    return raw


def _dedup_salary_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Детерминированно разрешает пересечения ответов ЗАРПЛАТА (сначала длиннее, потом раньше)."""
    if len(spans) <= 1:
        return list(spans)
    ordered = sorted(set(spans), key=lambda x: (-(x[1] - x[0]), x[0], x[1]))
    kept: list[tuple[int, int]] = []
    for s, e in ordered:
        if not any(_overlaps(s, e, ks, ke) for ks, ke in kept):
            kept.append((s, e))
    kept.sort()
    return kept


def _apply_impl(
    text: str,
    spans: list[tuple[int, int, str]],
    *,
    enable_expand: bool = True,
    enable_prune: bool = True,
    enable_recover: bool = True,
    enable_tier2: bool = True,
    enable_tier2_hr: bool = True,
    enable_tier2_pos_span: bool = True,
) -> list[tuple[int, int, str]]:
    if not text:
        return list(spans)

    other_full: list[tuple[int, int, str]] = []
    other_iv: list[tuple[int, int]] = []
    pos_iv: list[tuple[int, int]] = []
    sal_iv: list[tuple[int, int]] = []

    for s, e, t in spans:
        if t == TARGET:
            sal_iv.append((s, e))
        else:
            other_full.append((s, e, t))
            other_iv.append((s, e))
            if t == 'ДОЛЖНОСТЬ':
                pos_iv.append((s, e))

    # Этап 1: уточнение границ найденных ответов ЗАРПЛАТА
    refined_sal: list[tuple[int, int]] = []
    for s, e in sal_iv:
        if enable_expand:
            s, e = _expand_existing(text, s, e, other_iv)
        refined_sal.append((s, e))

    # Этап 2: высокоточное снятие ложных ответов ЗАРПЛАТА
    kept_sal: list[tuple[int, int]] = []
    for s, e in refined_sal:
        if enable_prune and _should_prune_existing(text, s, e):
            continue
        kept_sal.append((s, e))
    kept_sal = _dedup_salary_spans(kept_sal)

    # Этап 3: высокоточный добор пропусков
    if enable_recover:
        cands = _find_candidates(
            text,
            other_iv,
            pos_iv,
            enable_tier2=enable_tier2,
            enable_tier2_hr=enable_tier2_hr,
            enable_tier2_pos_span=enable_tier2_pos_span,
        )
        for cs, ce in cands:
            if not any(_overlaps(cs, ce, ks, ke) for ks, ke in kept_sal):
                kept_sal.append((cs, ce))
        kept_sal = _dedup_salary_spans(kept_sal)

    out = list(other_full) + [(s, e, TARGET) for s, e in kept_sal]
    out.sort(key=lambda x: (x[0], x[1], x[2]))
    return out


def apply(text: str, spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """Применяет постобработку ЗАРПЛАТА: уточнение границ, снятие ложных, добор пропусков."""
    return _apply_impl(text, spans)


# --- Паспорт правила для реестра группы b34 ---
RULE_ID: str = 'b34_clean_salary'
GROUP: str = "b34"
STAGE: str = "B34"
STAGE_STEP: int = 2
ORDER_IDX: int = 67
ENV_FLAG: str = 'PII_B34_CLEAN_SALARY'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '0b38713a01eb0cda47ce742fd62c457adb9b74e9f6f816ccc1c81ecbc65e7fc0'
AFFECTED_TYPES: tuple[str, ...] = ('ЗАРПЛАТА',)
VENDORED_DEPS: tuple[tuple[str, str], ...] = ()
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b34:b34_clean_salary'


def apply_spans(text: str, spans: Sequence[Span | tuple[int, int, str]]) -> list[Span]:
    """Применяет правило к списку Span или 3-кортежей с сохранением confidence/source."""
    text_len = len(text)
    in_spans = list(spans)
    span_cls = next(
        (type(s) for s in in_spans if hasattr(s, "start") and hasattr(s, "confidence")),
        Span,
    )
    triplets: list[tuple[int, int, str]] = []
    by_key: dict[tuple[int, int, str], _deque[Span]] = _defaultdict(_deque)
    for sp in in_spans:
        if hasattr(sp, "start") and hasattr(sp, "end") and hasattr(sp, "type"):
            a_in, b_in, typ_in = int(sp.start), int(sp.end), str(sp.type)
            is_span_obj = hasattr(sp, "confidence")
        else:
            a_in, b_in, typ_in = int(sp[0]), int(sp[1]), str(sp[2])
            is_span_obj = False
        if not (0 <= a_in < b_in <= text_len):
            continue
        key = (a_in, b_in, typ_in)
        triplets.append(key)
        if is_span_obj:
            by_key[key].append(sp)  # type: ignore[arg-type]

    raw_out = apply(text, triplets)

    result: list[Span] = []
    for item in raw_out:
        if hasattr(item, "start") and hasattr(item, "end") and hasattr(item, "type"):
            a, b, typ = int(item.start), int(item.end), str(item.type)
        else:
            a, b, typ = int(item[0]), int(item[1]), str(item[2])
        if not (0 <= a < b <= text_len):
            continue
        key = (a, b, typ)
        bucket = by_key.get(key)
        if bucket:
            result.append(bucket.popleft())
        else:
            result.append(span_cls(a, b, typ, DEFAULT_CONFIDENCE, DEFAULT_SOURCE))
    return result

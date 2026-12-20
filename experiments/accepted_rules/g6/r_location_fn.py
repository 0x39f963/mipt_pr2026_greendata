"""Правило добора пропущенных ответов для поля МЕСТОПОЛОЖЕНИЕ.

Автономная копия исходного правила без внешних зависимостей, чтобы его можно было
подключить в образе без сети. Ниже встроен код правила и обертка apply_spans,
через которую правило вызывается из реестра группы.
"""
from __future__ import annotations

from collections import defaultdict as _defaultdict, deque as _deque
from dataclasses import dataclass as _dataclass
from typing import Sequence

try:
    from pii.contracts import Span
except ImportError:  # pragma: no cover - запасной вариант для запуска вне репозитория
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
"""МЕСТОПОЛОЖЕНИЕ-FN: детерминированные правила добора и правки МЕСТОПОЛОЖЕНИЕ.

Работает поверх базового пайплайна и основного правила МЕСТОПОЛОЖЕНИЕ, не дублируя их;
только стандартная библиотека Python (re).

Жесткие инварианты:
- спаны остальных 50 типов не меняются (не удаляются, не сдвигаются, не перетипизируются
  и не перекрываются);
- по правилу разметки вложенные и пересекающиеся спаны запрещены: каждый добавленный
  спан МЕСТОПОЛОЖЕНИЕ стоит на свободном участке и не пересекается ни с одним
  существующим спаном любого типа;
- идемпотентность: apply(text, apply(text, spans)) == apply(text, spans).

Четыре правила общего вида; основа: описание разметки, Конституция РФ (ст. 65),
справочная география ОКТМО и русская орфография (без запоминания набора данных):
1. Незакрытую скобку '(' в существующем спане МЕСТОПОЛОЖЕНИЕ закрываем следующей
   сразу за ним ')' (внутренние скобки по разметке входят в спан).
2. Отдельный хвостовой фрагмент 'АО' присоединяем к предыдущему спану МЕСТОПОЛОЖЕНИЕ;
   неполные спаны расширяем (или добавляем на свободных участках) до названий автономных
   округов РФ (Конституция, ст. 65, а также упраздненные при слиянии и Еврейская АО),
   вне контекстов «кем выдан паспорт» и «место рождения», без пересечения с другими типами.
3. Добавляем республики РФ (Конституция, ст. 65) с явной подписью 'респ.' / 'Республика'
   на свободных участках вне контекстов выдачи паспорта, места рождения, кавычек
   и названий юрлиц.
4. Добавляем однозначные крупные города России, СНГ и мира (справочники Росстата и ОКТМО
   без имен, фамилий, нарицательных слов, прилагательных и городов-государств) на свободных
   участках вне адреса, подписи типа населенного пункта, выдачи паспорта, места рождения,
   кавычек, названий учреждений и часовых поясов (по разметке город вне адреса
   относится к МЕСТОПОЛОЖЕНИЕ).
"""

import re
from typing import Any, Sequence

TARGET_TYPE = 'МЕСТОПОЛОЖЕНИЕ'

# ---------------------------------------------------------------------------
# Справочная география (Конституция РФ, ст. 65; ОКТМО; Росстат)
# ---------------------------------------------------------------------------

# Автономные округа РФ (Конституция, ст. 65), включая упраздненные при слиянии и Еврейскую АО.
_RE_AO_OFFICIAL = re.compile(
    r'(?<![А-ЯЁа-яёA-Za-z0-9-])'
    r'(?:'
    r'(?:Ямало-Ненецк|Ханты-Мансийск|Ненецк|Чукотск|Корякск|Таймырск|Эвенкийск|'
    r'Коми-Пермяцк|Агинск\w*\s+Бурятск|Усть-Ордынск\w*\s+Бурятск|Долгано-Ненецк)'
    r'(?:ий|ого|ому|им|ом|ая|ой|ую)'
    r'(?:\s+(?:автономн\w*\s+округ\w*|авт\.?\s*округ\w*|АО(?![А-ЯЁа-яё])))'
    r'(?:\s*[-–—]\s*Югр[аыеуой])?'
    r'|Еврейск(?:ая|ой|ую)\s+(?:автономн\w*\s+област\w*|авт\.?\s*обл\.?|АО(?![А-ЯЁа-яё]))'
    r')',
    re.IGNORECASE,
)

# Республики РФ (Конституция, ст. 65); берутся только при явной подписи «респ.» / «Республика».
_RF_REPUBLIC_NAMES = (
    r'Адыге[яиюей]|Алта[йяюем]|Башкортостан[ауеом]?|Буряти[яиюей]|Дагестан[ауеом]?|'
    r'Ингушети[яиюей]|Кабардино-Балкар\w*|Калмыки[яиюей]|Карачаево-Черкес\w*|'
    r'Карели[яиюей]|Коми|Крым[ауеом]?|Марий\s+Эл|Мордови[яиюей]|'
    r'Саха\s*\(Якути[яиюей]\)|Саха|Якути[яиюей]|Северн\w*\s+Осети\w*(?:\s*[-–—]\s*Алани\w*)?|'
    r'Татарстан[ауеом]?|Тыв[аыеуой]|Тув[аыеуой]|Удмурт\w*|Хакаси[яиюей]|Чечен\w*|Чуваш\w*'
)
_RE_RF_REPUBLIC = re.compile(
    r'(?<![А-ЯЁа-яёA-Za-z0-9-])'
    r'(?:(?:респ\.|республик[аиуеой])\s+(?:' + _RF_REPUBLIC_NAMES + r')'
    r'|(?:' + _RF_REPUBLIC_NAMES + r')\s+(?:респ\.|республик[аиуеой]))'
    r'(?![А-ЯЁа-яёA-Za-z0-9-])',
    re.IGNORECASE,
)


def _build_unambiguous_city_forms() -> frozenset[str]:
    """Падежные формы с заглавной буквы для однозначных крупных городов России, СНГ и мира.

    Не включает имена (Владимир, Артем, Салават), фамилии
    (Иванов/Иванова, Киров, Орлов, Королев, Пушкин, Жуковский, Энгельс),
    нарицательные слова (Чита, Шахты, Находка, Орел, Курган, Грозный,
    Вена, Бор, Зима) и города-государства, совпадающие со страной (Сингапур, Гонконг,
    Монако, Люксембург, Ватикан).
    """
    forms: set[str] = set()

    # Мужской род, твердая основа: -∅, -а, -у, -ом, -е
    masc_hard = (
        'Санкт-Петербург', 'Петербург', 'Новосибирск', 'Екатеринбург', 'Красноярск',
        'Челябинск', 'Краснодар', 'Омск', 'Воронеж', 'Волгоград', 'Саратов',
        'Ижевск', 'Барнаул', 'Ульяновск', 'Иркутск', 'Хабаровск', 'Владивосток',
        'Оренбург', 'Томск', 'Новокузнецк', 'Липецк', 'Калининград', 'Курск',
        'Магнитогорск', 'Брянск', 'Белгород', 'Сургут', 'Архангельск', 'Смоленск',
        'Якутск', 'Саранск', 'Череповец', 'Владикавказ', 'Подольск',
        'Мурманск', 'Тамбов', 'Петрозаводск', 'Нижневартовск', 'Новороссийск',
        'Таганрог', 'Сыктывкар', 'Нальчик', 'Дзержинск', 'Братск', 'Орск',
        'Ангарск', 'Благовещенск', 'Псков', 'Бийск', 'Прокопьевск',
        'Южно-Сахалинск', 'Армавир', 'Рыбинск', 'Северодвинск', 'Абакан',
        'Норильск', 'Волгодонск', 'Уссурийск', 'Новочеркасск', 'Златоуст',
        'Альметьевск', 'Красногорск', 'Миасс', 'Копейск', 'Пятигорск',
        'Рубцовск', 'Майкоп', 'Хасавюрт', 'Ковров', 'Кисловодск', 'Нефтеюганск',
        'Нефтекамск', 'Новочебоксарск', 'Серпухов', 'Новомосковск', 'Батайск',
        'Первоуральск', 'Дербент', 'Черкесск', 'Невинномысск', 'Димитровград',
        'Кызыл', 'Обнинск', 'Каспийск', 'Камышин', 'Муром', 'Новошахтинск',
        'Северск', 'Ноябрьск', 'Ачинск', 'Арзамас', 'Бердск', 'Новокуйбышевск',
        'Ногинск', 'Магадан', 'Зеленоград', 'Геленджик', 'Выборг', 'Тобольск',
        'Ханты-Мансийск', 'Салехард', 'Нарьян-Мар', 'Биробиджан', 'Горно-Алтайск',
        'Железногорск',
        'Минск', 'Ташкент', 'Ереван', 'Лондон', 'Париж', 'Берлин', 'Нью-Йорк',
        'Стамбул', 'Мадрид', 'Пекин', 'Шанхай', 'Сеул', 'Амстердам', 'Цюрих', 'Дубай',
    )
    for city in masc_hard:
        for suf in ('', 'а', 'у', 'ом', 'е'):
            forms.add(city + suf)

    # Мужской род, мягкая основа на -ль / -рь
    for stem in ('Ярославл', 'Ставропол', 'Севастопол', 'Симферопол', 'Анадыр'):
        for suf in ('ь', 'я', 'ю', 'ем', 'е'):
            forms.add(stem + suf)

    # Женский род на -а, твердая основа
    for stem in (
        'Москв', 'Самар', 'Уф', 'Махачкал', 'Пенз', 'Тул', 'Вологд', 'Костром',
        'Коломн', 'Анап', 'Гатчин', 'Элист', 'Йошкар-Ол', 'Варшав', 'Астан',
    ):
        for suf in ('а', 'ы', 'е', 'у', 'ой', 'ою'):
            forms.add(stem + suf)

    # Женский род на -а после г/к/х (-и вместо -ы)
    for stem in ('Калуг', 'Балаших', 'Праг'):
        for suf in ('а', 'и', 'е', 'у', 'ой'):
            forms.add(stem + suf)

    # Женский род на -ия
    for suf in ('я', 'и', 'ю', 'ей'):
        forms.add('Евпатори' + suf)

    # Женский род, 3-е склонение на -ь
    for stem in ('Казан', 'Перм', 'Тюмен', 'Рязан', 'Астрахан', 'Твер', 'Сызран', 'Электростал', 'Назран'):
        for suf in ('ь', 'и', 'ью'):
            forms.add(stem + suf)

    # Средний род на -о
    for stem in ('Кемеров', 'Балаков', 'Одинцов', 'Щелков', 'Щёлков', 'Домодедов', 'Орехово-Зуев'):
        for suf in ('о', 'а', 'у', 'ом', 'е'):
            forms.add(stem + suf)
    # Иваново: без форм Иванов/Иванова/Иванову/Ивановым, совпадающих с фамилией
    forms.update(('Иваново', 'Иванове'))

    # Названия только во множественном числе
    for group in (
        ('Чебоксары', 'Чебоксар', 'Чебоксарам', 'Чебоксарами', 'Чебоксарах'),
        ('Химки', 'Химок', 'Химкам', 'Химками', 'Химках'),
        ('Мытищи', 'Мытищ', 'Мытищам', 'Мытищами', 'Мытищах'),
        ('Люберцы', 'Люберец', 'Люберцам', 'Люберцами', 'Люберцах'),
        ('Березники', 'Березников', 'Березникам', 'Березниками', 'Березниках'),
        ('Ессентуки', 'Ессентуков', 'Ессентукам', 'Ессентуками', 'Ессентуках'),
    ):
        forms.update(group)

    # Названия-прилагательные
    for stem in ('Каменск-Уральск', 'Петропавловск-Камчатск', 'Долгопрудн'):
        for suf in ('ый', 'ого', 'ому', 'ым', 'ом', 'ий', 'им'):
            forms.add(stem + suf)
    for suf in ('ое', 'ого', 'ому', 'им', 'ом'):
        forms.add('Раменск' + suf)

    # Несклоняемые и особые случаи
    forms.update((
        'Сочи', 'Тольятти', 'Тбилиси', 'Баку', 'Токио', 'Торонто', 'Чикаго',
        'Алматы', 'Алма-Ата', 'Алма-Ате', 'Алма-Аты',
        'Елец', 'Ельца', 'Ельцу', 'Ельцом', 'Ельце',
    ))

    # Названия городов России из нескольких слов
    forms.update((
        'Нижний Новгород', 'Нижнего Новгорода', 'Нижнему Новгороду', 'Нижним Новгородом', 'Нижнем Новгороде',
        'Ростов-на-Дону', 'Ростова-на-Дону', 'Ростову-на-Дону', 'Ростовом-на-Дону', 'Ростове-на-Дону',
        'Набережные Челны', 'Набережных Челнов', 'Набережным Челнам', 'Набережными Челнами', 'Набережных Челнах',
        'Великий Новгород', 'Великого Новгорода', 'Великому Новгороду', 'Великим Новгородом', 'Великом Новгороде',
        'Старый Оскол', 'Старого Оскола', 'Старому Осколу', 'Старым Осколом', 'Старом Осколе',
        'Новый Уренгой', 'Нового Уренгоя', 'Новому Уренгою', 'Новым Уренгоем', 'Новом Уренгое',
        'Сергиев Посад', 'Сергиева Посада', 'Сергиеву Посаду', 'Сергиевым Посадом', 'Сергиевом Посаде',
    ))

    return frozenset(forms)


_UNAMBIGUOUS_CITY_FORMS: frozenset[str] = _build_unambiguous_city_forms()
_RE_CLEAN_CITY = re.compile(
    r'(?<![А-ЯЁа-яёA-Za-z0-9_/-])(?:'
    + '|'.join(sorted((re.escape(f) for f in _UNAMBIGUOUS_CITY_FORMS), key=len, reverse=True))
    + r')(?![А-ЯЁа-яёA-Za-z0-9_/-])'
)

# ---------------------------------------------------------------------------
# Контекстные запреты (кем выдан паспорт, место рождения, адрес, тип населенного пункта, организация)
# ---------------------------------------------------------------------------

_RE_PASSPORT_TRIGGER = re.compile(
    r'(?i)(?:кем\s+выдан[ао]?|выдан[ао]?|уфмс|оуфмс|умвд|оумс|овд|ровд|'
    r'гувд|увд|гу\s+мвд|мвд\s+россии|тп\s+№?\s*\d|'
    r'отделом\s+внутренних|отделением\s+внутренних|'
    r'паспортным\s+столом|подразделением\s+уфмс)'
)
_RE_PASSPORT_BREAK = re.compile(
    r'(?i)(?:[;\n]|адрес|прожив|зарегистр|регистрац|прописк|'
    r'место\s+жительств|место\s+рожд|телефон|email|инн|снилс)'
)
_RE_SENT_DOT = re.compile(r'\.\s+[А-ЯA-Z]')

_RE_BIRTH_TRIGGER = re.compile(
    r'(?i)(?:место\s+рожд(?:ения)?|родил(?:ся|ась)|урожен(?:ец|ка)|'
    r'place\s+of\s+birth|birth\s*place)'
)
_RE_BIRTH_BREAK = re.compile(
    r'(?i)(?:[;.\n]|адрес|прожив|зарегистр|регистрац|прописк|'
    r'место\s+жительств|паспорт|выдан|телефон|email|инн|снилс)'
)

_RE_SETTLEMENT_PFX_LEFT = re.compile(
    r'(?i)(?:^|[\s,(;:])(?:г\.|гор\.|город|пос\.|п\.|с\.|д\.|ст\.|ст-ца|пгт\.?|дер\.|сел[оа]|хутор)\s*$'
)

_RE_ADDR_NEAR = re.compile(
    r'(?i)(?:ул\.|улица|пр-т|проспект|пер\.|переулок|бул\.|бульвар|шоссе|наб\.|набережная|'
    r'д\.\s*\d|дом\s+\d|кв\.\s*\d|квартира|корп\.|стр\.|оф\.\s*\d|\b\d{6}\b|индекс|'
    r'адрес\s+регистрац|прописк|зарегистр)'
)

_RE_NON_LOC_HEAD_LEFT = re.compile(
    r'(?i)(?:^|[\s,(;:])(?:банк\w*|ооо|пао|оао|зао|ао|фк|хк|бк|пфк|мфк|аэропорт\w*|вокзал\w*|'
    r'метро|ст\.\s*м\.|станци\w*|отел\w*|гостиниц\w*|ресторан\w*|кафе|театр\w*|кинотеатр\w*|'
    r'музе\w*|университет\w*|институт\w*|завод\w*|фабрик\w*|правительств\w*|мэри\w*|'
    r'департамент\w*|министерств\w*|суд\w*|прокуратур\w*|бирж\w*|улиц\w*|проспект\w*|'
    r'шоссе|площад\w*|бульвар\w*|переул\w*|набережн\w*|тракт\w*|рек[аиеуой]|мор[еяю]|озер[аое]|'
    r'авиакомпани\w*|газет\w*|журнал\w*|телеканал\w*|радио)\s+$'
)
_RE_NON_LOC_HEAD_RIGHT = re.compile(
    r'(?i)^\s+(?:банк\w*|аэропорт\w*|вокзал\w*|сити|река|море|област\w*|обл\.|кра[йяю]|район\w*|р-н\.?)\b'
)
_RE_TIMEZONE_MSK = re.compile(r'(?i)(?:\d{1,2}[:.]\d{2}|врем\w*|час\w*)\s+по\s+$')
_RE_LEGAL_PFX_LEFT = re.compile(r'(?i)(?:^|[\s,(;:])(?:ооо|пао|оао|зао|ао|банк\w*)\s+$')

_ADDR_SPAN_TYPES = frozenset({'УЛИЦА', 'ДОМ_КВАРТИРА', 'ИНДЕКС'})
_QUOTES = frozenset('«»"\'„“”')


def _overlaps(a: int, b: int, spans: Sequence[Sequence[Any]], skip: frozenset[int] = frozenset()) -> bool:
    for i, sp in enumerate(spans):
        if i in skip:
            continue
        if min(b, sp[1]) > max(a, sp[0]):
            return True
    return False


def _in_passport_context(text: str, start: int, max_dist: int = 60) -> bool:
    left = text[max(0, start - 140):start].rsplit('\n', 1)[-1]
    matches = list(_RE_PASSPORT_TRIGGER.finditer(left))
    if not matches:
        return False
    between = left[matches[-1].end():]
    if len(between) > max_dist:
        return False
    if _RE_PASSPORT_BREAK.search(between) or _RE_SENT_DOT.search(between):
        return False
    return True


def _in_birth_context(text: str, start: int, max_dist: int = 45) -> bool:
    left = text[max(0, start - 120):start].rsplit('\n', 1)[-1]
    matches = list(_RE_BIRTH_TRIGGER.finditer(left))
    if not matches:
        return False
    between = left[matches[-1].end():]
    if len(between) > max_dist:
        return False
    if _RE_BIRTH_BREAK.search(between):
        return False
    return True


def _city_context_ok(text: str, s: int, e: int, spans: Sequence[Sequence[Any]]) -> bool:
    if (s > 0 and text[s - 1] in _QUOTES) or (e < len(text) and text[e] in _QUOTES):
        return False
    left_line = text[max(0, s - 80):s].rsplit('\n', 1)[-1]
    right_line = text[e:min(len(text), e + 80)].split('\n', 1)[0]
    if _RE_SETTLEMENT_PFX_LEFT.search(left_line):
        return False
    if _in_passport_context(text, s, max_dist=60):
        return False
    if _in_birth_context(text, s, max_dist=45):
        return False
    if _RE_ADDR_NEAR.search(left_line + ' ' + right_line):
        return False
    if _RE_NON_LOC_HEAD_LEFT.search(left_line) or _RE_NON_LOC_HEAD_RIGHT.search(right_line):
        return False
    if _RE_TIMEZONE_MSK.search(left_line):
        return False
    for sp in spans:
        pt = sp[2]
        if pt in _ADDR_SPAN_TYPES:
            if (sp[1] <= s and s - sp[1] <= 50) or (sp[0] >= e and sp[0] - e <= 50):
                return False
        elif pt == 'МЕСТО_РОЖДЕНИЯ':
            if sp[1] <= s and s - sp[1] <= 30 and '\n' not in text[sp[1]:s]:
                return False
    return True


def apply(text: str, spans: Sequence[Sequence[Any]]) -> list:
    """Применяет детерминированные правила добора и правки МЕСТОПОЛОЖЕНИЕ (только стандартная библиотека).

    Спаны остальных 50 типов не меняются; добавленный или исправленный спан
    МЕСТОПОЛОЖЕНИЕ никогда не пересекается ни с одним другим спаном.
    """
    n_text = len(text)
    if n_text == 0:
        return [tuple(s) if isinstance(s, tuple) else list(s) for s in spans]

    is_tuple = (not spans) or isinstance(spans[0], tuple)
    out: list[list[Any]] = [list(s) for s in spans]

    # Шаг 1: незакрытую скобку '(' в существующем спане МЕСТОПОЛОЖЕНИЕ закрываем следующей сразу за ним ')'
    # (без пересечения с другими спанами).
    for idx, sp in enumerate(out):
        if sp[2] != TARGET_TYPE:
            continue
        a, b = sp[0], sp[1]
        if 0 <= a < b < n_text and text[b] == ')':
            val = text[a:b]
            if val.count('(') > val.count(')') and not _overlaps(a, b + 1, out, frozenset({idx})):
                sp[1] = b + 1

    # Шаг 2a: отдельный спан МЕСТОПОЛОЖЕНИЕ 'АО' присоединяем к стоящему
    # прямо перед ним спану МЕСТОПОЛОЖЕНИЕ на той же строке.
    changed = True
    while changed:
        changed = False
        m_idxs = sorted(
            (i for i, s in enumerate(out) if s[2] == TARGET_TYPE),
            key=lambda i: (out[i][0], out[i][1]),
        )
        for k in range(len(m_idxs) - 1):
            i1, i2 = m_idxs[k], m_idxs[k + 1]
            s1, e1 = out[i1][0], out[i1][1]
            s2, e2 = out[i2][0], out[i2][1]
            if s2 < e1 or s2 - e1 > 2:
                continue
            gap = text[e1:s2]
            if '\n' in gap or gap.strip() != '':
                continue
            w2 = text[s2:e2].strip()
            if w2 not in ('АО', 'АО.'):
                continue
            new_e = e2 - 1 if text[e2 - 1] == '.' else e2
            if _overlaps(s1, new_e, out, frozenset({i1, i2})):
                continue
            out[i1][1] = new_e
            out.pop(i2)
            changed = True
            break

    # Шаг 2b: автономные округа РФ (расширяем неполный спан МЕСТОПОЛОЖЕНИЕ
    # или добавляем на свободный участок; спаны других типов не пересекаем).
    for m in _RE_AO_OFFICIAL.finditer(text):
        ms, me = m.start(), m.end()
        if _in_passport_context(text, ms, max_dist=60) or _in_birth_context(text, ms, max_dist=45):
            continue
        other_ov = any(
            sp[2] != TARGET_TYPE and min(me, sp[1]) > max(ms, sp[0])
            for sp in out
        )
        if other_ov:
            continue
        ov_m = [
            i for i, sp in enumerate(out)
            if sp[2] == TARGET_TYPE and min(me, sp[1]) > max(ms, sp[0])
        ]
        if not ov_m:
            out.append([ms, me, TARGET_TYPE])
        else:
            # Пропускаем, если округ уже целиком покрыт одним спаном МЕСТОПОЛОЖЕНИЕ.
            if len(ov_m) == 1 and out[ov_m[0]][0] <= ms and out[ov_m[0]][1] >= me:
                continue
            new_s = min(ms, *(out[i][0] for i in ov_m))
            new_e = max(me, *(out[i][1] for i in ov_m))
            ov_set = frozenset(ov_m)
            if _overlaps(new_s, new_e, out, ov_set):
                continue
            keep_i = ov_m[0]
            out[keep_i][0] = new_s
            out[keep_i][1] = new_e
            for i in reversed(ov_m[1:]):
                out.pop(i)

    # Шаг 3: республики РФ с явной подписью 'респ.' / 'Республика', только на свободных участках.
    for m in _RE_RF_REPUBLIC.finditer(text):
        ms, me = m.start(), m.end()
        if _overlaps(ms, me, out):
            continue
        if (ms > 0 and text[ms - 1] in _QUOTES) or (me < n_text and text[me] in _QUOTES):
            continue
        if _in_passport_context(text, ms, max_dist=60) or _in_birth_context(text, ms, max_dist=45):
            continue
        left_line = text[max(0, ms - 40):ms].rsplit('\n', 1)[-1]
        if _RE_LEGAL_PFX_LEFT.search(left_line):
            continue
        out.append([ms, me, TARGET_TYPE])

    # Шаг 4: однозначные крупные города России, СНГ и мира вне адресного контекста, только на свободных участках.
    for m in _RE_CLEAN_CITY.finditer(text):
        ms, me = m.start(), m.end()
        if _overlaps(ms, me, out):
            continue
        if not _city_context_ok(text, ms, me, out):
            continue
        out.append([ms, me, TARGET_TYPE])

    return [tuple(s) if is_tuple else s for s in out]

# --- Параметры правила для реестра группы g6 ---
RULE_ID: str = 'location_fn'
GROUP: str = "g6"
STAGE: str = 'B29'
STAGE_STEP: int = 1
ORDER_IDX: int = 54
ENV_FLAG: str = 'PII_B23_LOCATION_FN'
# SHA-256 исходного файла правила, с которого снята эта копия.
SOURCE_SHA256: str = '2758513c7d6e1c1f019e6c6546c437575415867ab2584c74772f501f03288e52'
AFFECTED_TYPES: tuple[str, ...] = ('МЕСТОПОЛОЖЕНИЕ',)
DEFAULT_CONFIDENCE: float = 0.9
DEFAULT_SOURCE: str = 'b29:location_fn'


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

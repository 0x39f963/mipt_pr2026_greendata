"""Именованные поля: страна, учетные данные, cookie и суммы оплаты труда."""

import re

from .core import API_KEY, KEY_SEP, Matches, label, pattern

# Для произвольного префикса нужен знак присваивания и значение на той же строке.
ENV_PREFIX = r"[a-z][a-z0-9_]{0,62}_"
ENV_ASSIGN = r"(?=[ \t]{0,6}=[ \t]{0,6}[^\s=;$])"

# Порядок ключей задает номера групп в KEY. Следующая группа хранит открывающую кавычку.
KEYS = {
    "ЛОГИН": (r"логин(?:ом|а|у)?|login|user[_-]?name|(?:db_|remote_|auth_|os_)?user|имя пользователя|"
              rf"{ENV_PREFIX}(?:user|login){ENV_ASSIGN}|"
              r"уч[её]тн(?:ая запись|ой записью|ой записи|ую запись)|аккаунт(?:а|ом)?|уч[её]тк(?:а|и|ой)"),
    "ПАРОЛЬ": rf"пароль|(?:db_|user_)?password|passwd|pwd|{ENV_PREFIX}pass(?:word)?{ENV_ASSIGN}",
    "ТОКЕН": r"bearer|токен|token|(?:access|refresh|session)[ _-]?token|session[ _-]?key|api[ _-]?key|api[ _-]?ключ|ключ доступа(?: к \w+)?",
}
KEY = re.compile(r"""(?<!\w)(?:""" + "|".join(f"({v})" for v in KEYS.values()) +
                 r""")(?!\w)["']?(?:\s{0,6}[:=—-]\s{0,6}|\s{1,5})(["'«]?)""", re.I)
BARE = re.compile(r"""[^\s"'«»,;<>]{1,1024}""")
QUOTED = {q: re.compile(rf"(?:\\[^\r\n]|[^{q}\\\r\n])*{q}") for q in ('"', "'", "»")}
LOGIN = re.compile(r"[\w\\.-]{2,64}")
# В журналах аутентификации после имени часто стоит источник подключения.
AUTH = re.compile(r"\b(?:user|login)\s+[\w.-]+(?:[ \t]+[\w=-]+){0,3}[ \t]+from\b", re.I)
# В свободной фразе «под ...» требуем структуру идентификатора, а не просто слово.
AS_USER = re.compile(r"(?i:\bпод\s+)([a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)*)(?![\w@-]|\.\w)")
HANDLE = re.compile(r"[._0-9-]")
TOKEN = re.compile(r"[a-zA-Z0-9_+./~=-]{6,1024}")
TOKEN_LABEL = label(rf"bearer|{API_KEY}|(?:api{KEY_SEP}?)?токен(?:\s+(?:интеграции|доступа|авторизации|"
                    rf"аутентификации|восстановления(?:\s+доступа)?))?|(?:(?:access|refresh|session|auth|api){KEY_SEP}?)?token|"
                    rf"api{KEY_SEP}?ключ|ключ\s+(?:доступа|интеграции|api)(?:\s+к\s+\w+)?"
                    r"|код\s+(?:для\s+)?(?:восстановления(?:\s+доступа)?|сброса\s+пароля)")
TOKEN_VALUE = re.compile(r"(?<!\w)[a-zA-Z0-9_+./~=-]{16,1024}(?!\w)")
KNOWN = pattern(r"eyJ[\w-]{6,512}\.eyJ[\w-]{6,512}\.[\w-]{8,512}|gh[pousr]_\w{36}|(?:AKIA|ASIA)[A-Z2-7]{16}|glpat-[\w-]{20}|"
                r"SG\.[a-z0-9_-]{20,30}\.[a-z0-9_-]{30,64}|xox[baprs]-\d{8,14}-\d{8,14}-[a-z0-9]{16,40}|"
                r"(?:sk|pk|rk)_(?:live|test)_[a-z0-9]{16,64}|(?:api|srv)_(?:live|test|dev|prod)[_.][a-z0-9_-]{16,64}")
EMPTY = re.compile(r"null|none|empty|true|false|redacted|changeme|placeholder|[*•хx.-]+", re.I)
COOKIE = re.compile(r"""(?<![\w.-])([\w.-]{1,64})=([^\s"';,<>«»]{1,1024})""")
SESSION = re.compile(r"(?:session_?id|session|sessid|sid|jsessionid|phpsessid|asp\.net_sessionid|"
                     r"csrf_?token|auth_token|remember_token|connect\.sid|_ga|_gid|_ym_uid|_fbp|__(?:Host|Secure)-.+)", re.I)
ATTRIBUTES = {"path", "domain", "expires", "max-age", "samesite", "secure", "httponly"}
# Идентификатор сессии в журнале — COOKIE (решение владельца). Имя сессии — по частям имени
# (sid, sess, session, sessid, sessionid: auth.sid, laravel_session) или семейству PHPSESSID/JSESSIONID/ASPSESSIONID…
SESSION_PARTS = frozenset("sid sess session sessid sessionid".split())
SESSION_FAMILY = re.compile(r"[a-z]{0,8}sess(?:ion)?id[a-z]{0,12}", re.I)
# Части, с которыми имя описывает не идентификатор сессии: токен, ключ, срок, счетчик.
NOT_SESSION_PARTS = frozenset((
    "token key secret cookie timeout ttl duration expires expiry lifetime length count state status start end "
    "time name store").split())
# Имена других типов ПДн: слово cookie рядом не делает их COOKIE. Токен с атрибутами RFC или в явном
# заголовке Cookie остается cookie (так размечен Д1: «HTTP Cookie: jwt_token=…; Path=/»).
OTHER_NAME_PARTS = frozenset((
    "salary oklad zarplata wage wages pay password passwd pwd pass passphrase login username "
    "email mail phone tel card pan cvv cvc pin inn snils passport iban bic swift").split())
TOKEN_NAME_PARTS = frozenset("token secret apikey jwt".split())
# Прежнее правило fb70381: имя из словаря или «Cookie:»/«Set-Cookie:» на строке. Его находки сохраняются.
OLD_HEADER = re.compile(r"\b(?:set-)?cookie\s*[:=]", re.I)
OTHER_NAME = re.compile(r"оклад|зарплат|парол|логин|токен|почт|телефон", re.I)
# uid в cookie и журналах веба — идентификатор пользователя; uid=1000 — учетная запись ОС.
USER_ID = re.compile(r"uid|yandexuid|_ym_uid", re.I)
# Явный заголовок: «Cookie:», «Set-Cookie=», ("Set-Cookie", "…"), {"Cookie": "…"}; запятая — только после кавычки.
# Дальше до пары идут только пары через «;».
HEADER = re.compile(r"""(?:set-)?cookies?(?:\s*[:=]|["'`]\s*[:,])\s*["'`«\[]?""", re.I)
HEADER_LIST = re.compile(r"""(?:[^\s;=,"'`|«»\[\]]+=[^\s;,"'`|«»\[\]]*\s*;\s*)*""")
# Слабое упоминание cookie или «куки» действует только в пределах своей фразы и поля.
COOKIE_WORD = re.compile(r"cookie|кук(?:и|ис)", re.I)
CLAUSE_END = re.compile(r"[.!?]\s|[|;:\t]|\s[—–-]\s")
RFC_TAIL = re.compile(r"[ \t]*;[ \t]*(?:(?:path|domain|expires|max-age|samesite)[ \t]*=|(?:secure|httponly)(?![\w-]))",
                      re.I)
# Части имени, которые не идентифицируют человека или сессию: настройки интерфейса и ID запросов.
# Применяются и к имени с частью session (session_trace_id, session_theme), но не к словарю SESSION.
NOT_ID_PART = frozenset((
    "lang language locale theme ui view sort layout mode currency tz timezone density promo slot ab "
    "banner font color scheme rounding unit ref trace traceid request req rid requestid correlation span txn "
    "transaction etag version build").split())
# Подпись другого поля в имени пары: login, user, db_user, password, api_key, bearer, token, compensation…
SIGNED = re.compile("(?:" + "|".join(KEYS.values()) + ")(?==x$)", re.I)
INNER = re.compile(r"([^\W\d][\w.-]{0,63})=([^=].*)", re.S)
PLACEHOLDER = re.compile(r"[$<{]|%(?![0-9A-Fa-f]{2})")

AMOUNT = r"(?:\d{1,3}(?:[ \u00a0\u202f,]\d{3}){1,3}|\d{1,10})(?:[.,]\d{1,2})?"
PAY = r"(?:оклад\w*|зарплат\w*|заработн\w* плат\w*|з/п|salary|wages?|compensation)(?: сотрудника)?"
PAY_NAME = re.compile(rf"{PAY}|\w*(?:salary|oklad|zarplat|compensation|wage)\w*", re.I)
SALARY = re.compile(
    rf"""\b{PAY}["' :=–—\r\n-]{{1,10}}"""
    rf"((?:от )?(?:[$€₽] ?)?{AMOUNT}(?: ?(?:до|[-–—]) ?{AMOUNT})?"
    r"(?: ?(?:тыс\.?|млн\.?|k))?(?: ?(?:руб(?:лей|ля|ль|\.)?|р\.|₽|rub|usd|eur|[$€]))?"
    r"(?: ?(?:/|в |за ) ?(?:месяц|мес\.?|год|неделю|день|час|month|year))?)(?!\w)", re.I)


# ISO 3166-1 (iso-codes, названия на русском и английском) и обиходные варианты.
# Словарь применяется только к значению подписанного поля.
ISO_CODES = frozenset((
    "ABW AD AE AF AFG AG AGO AI AIA AL ALA ALB AM AND AO AQ AR ARE ARG ARM AS ASM AT ATA ATF ATG AU AUS AUT AW AX "
    "AZ AZE BA BB BD BDI BE BEL BEN BES BF BFA BG BGD BGR BH BHR BHS BI BIH BJ BL BLM BLR BLZ BM BMU BN BO BOL BQ "
    "BR BRA BRB BRN BS BT BTN BV BVT BW BWA BY BZ CA CAF CAN CC CCK CD CF CG CH CHE CHL CHN CI CIV CK CL CM CMR "
    "CN CO COD COG COK COL COM CPV CR CRI CU CUB CUW CV CW CX CXR CY CYM CYP CZ CZE DE DEU DJ DJI DK DM DMA DNK "
    "DO DOM DZ DZA EC ECU EE EG EGY EH ER ERI ES ESH ESP EST ET ETH FI FIN FJ FJI FK FLK FM FO FR FRA FRO FSM GA "
    "GAB GB GBR GD GE GEO GF GG GGY GH GHA GI GIB GIN GL GLP GM GMB GN GNB GNQ GP GQ GR GRC GRD GRL GS GT GTM GU "
    "GUF GUM GUY GW GY HK HKG HM HMD HN HND HR HRV HT HTI HU HUN ID IDN IE IL IM IMN IN IND IO IOT IQ IR IRL IRN "
    "IRQ IS ISL ISR IT ITA JAM JE JEY JM JO JOR JP JPN KAZ KE KEN KG KGZ KH KHM KI KIR KM KN KNA KOR KP KR KW KWT "
    "KY KZ LA LAO LB LBN LBR LBY LC LCA LI LIE LK LKA LR LS LSO LT LTU LU LUX LV LVA LY MA MAC MAF MAR MC MCO MD "
    "MDA MDG MDV ME MEX MF MG MH MHL MK MKD ML MLI MLT MM MMR MN MNE MNG MNP MO MOZ MP MQ MR MRT MS MSR MT MTQ MU "
    "MUS MV MW MWI MX MY MYS MYT MZ NA NAM NC NCL NE NER NF NFK NG NGA NI NIC NIU NL NLD NO NOR NP NPL NR NRU NU "
    "NZ NZL OM OMN PA PAK PAN PCN PE PER PF PG PH PHL PK PL PLW PM PN PNG POL PR PRI PRK PRT PRY PS PSE PT PW PY "
    "PYF QA QAT RE REU RO ROU RS RU RUS RW RWA SA SAU SB SC SD SDN SE SEN SG SGP SGS SH SHN SI SJ SJM SK SL SLB "
    "SLE SLV SM SMR SN SO SOM SPM SR SRB SS SSD ST STP SUR SV SVK SVN SWE SWZ SX SXM SY SYC SYR SZ TC TCA TCD TD "
    "TF TG TGO TH THA TJ TJK TK TKL TKM TL TLS TM TN TO TON TR TT TTO TUN TUR TUV TV TW TWN TZ TZA UA UG UGA UKR "
    "UM UMI URY US USA UY UZ UZB VA VAT VC VCT VE VEN VG VGB VI VIR VN VNM VU VUT WF WLF WS WSM YE YEM YT ZA ZAF "
    "ZM ZMB ZW ZWE "
).split())
COUNTRY_NAMES = (
    "Afghanistan|Albania|Algeria|American Samoa|Andorra|Angola|Anguilla|Antarctica|Antigua and Barbuda|Argentina|"
    "Armenia|Aruba|Australia|Austria|Azerbaijan|Bahamas|Bahrain|Bangladesh|Barbados|Belarus|Belgium|Belize|Benin|"
    "Bermuda|Bhutan|Bolivia|Bolivia, Plurinational State of|Bonaire, Sint Eustatius and Saba|"
    "Bosnia and Herzegovina|Botswana|Bouvet Island|Brazil|British Indian Ocean Territory|Brunei Darussalam|"
    "Bulgaria|Burkina Faso|Burundi|Cabo Verde|Cambodia|Cameroon|Canada|Cayman Islands|Central African Republic|"
    "Chad|Chile|China|Christmas Island|Cocos (Keeling) Islands|Colombia|Comoros|Congo|"
    "Congo, The Democratic Republic of the|Cook Islands|Costa Rica|Croatia|Cuba|Curaçao|Cyprus|Czechia|"
    "Côte d'Ivoire|Denmark|Djibouti|Dominica|Dominican Republic|Ecuador|Egypt|El Salvador|Equatorial Guinea|"
    "Eritrea|Estonia|Eswatini|Ethiopia|Falkland Islands (Malvinas)|Faroe Islands|Fiji|Finland|France|"
    "French Guiana|French Polynesia|French Southern Territories|Gabon|Gambia|Georgia|Germany|Ghana|Gibraltar|"
    "Greece|Greenland|Grenada|Guadeloupe|Guam|Guatemala|Guernsey|Guinea|Guinea-Bissau|Guyana|Haiti|"
    "Heard Island and McDonald Islands|Holy See (Vatican City State)|Honduras|Hong Kong|Hungary|Iceland|India|"
    "Indonesia|Iran|Iran, Islamic Republic of|Iraq|Ireland|Isle of Man|Israel|Italy|Jamaica|Japan|Jersey|Jordan|"
    "Kazakhstan|Kenya|Kiribati|Korea, Democratic People's Republic of|Korea, Republic of|Kuwait|Kyrgyzstan|"
    "Lao People's Democratic Republic|Latvia|Lebanon|Lesotho|Liberia|Libya|Liechtenstein|Lithuania|Luxembourg|"
    "Macao|Madagascar|Malawi|Malaysia|Maldives|Mali|Malta|Marshall Islands|Martinique|Mauritania|Mauritius|"
    "Mayotte|Mexico|Micronesia, Federated States of|Moldova|Moldova, Republic of|Monaco|Mongolia|Montenegro|"
    "Montserrat|Morocco|Mozambique|Myanmar|Namibia|Nauru|Nepal|Netherlands|New Caledonia|New Zealand|Nicaragua|"
    "Niger|Nigeria|Niue|Norfolk Island|North Korea|North Macedonia|Northern Mariana Islands|Norway|Oman|Pakistan|"
    "Palau|Palestine, State of|Panama|Papua New Guinea|Paraguay|Peru|Philippines|Pitcairn|Poland|Portugal|"
    "Puerto Rico|Qatar|Republic of Kazakhstan|Romania|Russia|Russian Federation|Rwanda|Réunion|Saint Barthélemy|"
    "Saint Helena, Ascension and Tristan da Cunha|Saint Kitts and Nevis|Saint Lucia|Saint Martin (French part)|"
    "Saint Pierre and Miquelon|Saint Vincent and the Grenadines|Samoa|San Marino|Sao Tome and Principe|"
    "Saudi Arabia|Senegal|Serbia|Seychelles|Sierra Leone|Singapore|Sint Maarten (Dutch part)|Slovakia|Slovenia|"
    "Solomon Islands|Somalia|South Africa|South Georgia and the South Sandwich Islands|South Korea|South Sudan|"
    "Spain|Sri Lanka|Sudan|Suriname|Svalbard and Jan Mayen|Sweden|Switzerland|Syria|Syrian Arab Republic|Taiwan|"
    "Taiwan, Province of China|Tajikistan|Tanzania, United Republic of|Thailand|Timor-Leste|Togo|Tokelau|Tonga|"
    "Trinidad and Tobago|Tunisia|Turkey|Turkmenistan|Turks and Caicos Islands|Tuvalu|Türkiye|UK|USA|Uganda|"
    "Ukraine|United Arab Emirates|United Kingdom|United States|United States Minor Outlying Islands|"
    "United States of America|Uruguay|Uzbekistan|Vanuatu|Venezuela|Venezuela, Bolivarian Republic of|Viet Nam|"
    "Vietnam|Virgin Islands, British|Virgin Islands, U.S.|Wallis and Futuna|Western Sahara|Yemen|Zambia|Zimbabwe|"
    "Åland Islands|Австралия|Австрия|Азербайджан|Аландские острова|Албания|Алжир|Американские Самоа|Ангвилла|"
    "Ангола|Андорра|Антарктика|Антигуа и Барбуда|Аргентина|Армения|Аруба|Афганистан|Багамы|Бангладеш|Барбадос|"
    "Бахрейн|Беларусь|Белиз|Белоруссия|Бельгия|Бенин|Бермуды|Болгария|Боливарианская Республика Венесуэла|Боливия|"
    "Бонайре, Синт-Эстатиус и Саба|Босния и Герцеговина|Ботсвана|Бразилия|Британская территория Индийского океана|"
    "Бруней Даруссалам|Буркина-Фасо|Бурунди|Бутан|Вануату|Великобритания|Венгрия|Венесуэла|"
    "Виргинские острова (Британия)|Виргинские острова (США)|Восточный Тимор|Вьетнам|Габон|Гаити|Гайана|Гамбия|"
    "Гана|Гваделупа|Гватемала|Гвинея|Гвинея-Бисау|Германия|Гернси|Гибралтар|Гондурас|Гонконг|"
    "Государство-город Ватикан|Гренада|Гренландия|Греция|Грузия|Гуам|Дания|Демократическая Республика Конго|"
    "Джерси|Джибути|Доминика|Доминиканская республика|Египет|Замбия|Западная Сахара|Зимбабве|Израиль|Индия|"
    "Индонезия|Иордания|Ирак|Иран|Ирландия|Исландия|Испания|Италия|Йемен|КНР|Кабо-Верде|Казахстан|"
    "Каймановы острова|Камбоджа|Камерун|Канада|Катар|Кения|Кипр|Киргизия|Кирибати|Китай|"
    "Китайская провинция Тайвань|Кокосовые острова|Колумбия|Коморы|Конго|"
    "Корейская Народно-Демократическая Республика|Коста-Рика|Кот-д'Ивуар|Куба|Кувейт|Кыргызская Республика|"
    "Кыргызстан|Кюрасао|Лаосская Народно-Демократическая Республика|Латвия|Лесото|Либерия|Ливан|Ливия|Литва|"
    "Лихтенштейн|Люксембург|Маврикий|Мавритания|Мадагаскар|Майот|Макао|Малави|Малайзия|Мали|Мальдивы|Мальта|"
    "Марокко|Мартиника|Маршалловы острова|Мексика|Мозамбик|Молдова|Монако|Монголия|Монтсеррат|Мьянма|Намибия|"
    "Науру|Непал|Нигер|Нигерия|Нидерланды|Никарагуа|Ниуэ|Новая Зеландия|Новая Каледония|Норвегия|ОАЭ|"
    "Объединённые Арабские Эмираты|Оман|Остров Буве|Остров Мэн|Остров Норфолк|Остров Рождества|"
    "Остров Святой Елены, Остров Вознесения и Тристан-да-Кунья|Остров Херд и острова МакДональд|Острова Кука|"
    "Острова Туркс и Каикос|Острова северной Марианы|Пакистан|Палау|Палестина|Панама|Папуа — Новая Гвинея|"
    "Парагвай|Перу|Питкэрн|Польша|Португалия|Пуэрто-Рико|РБ|РФ|Республика Азербайджан|Республика Армения|"
    "Республика Беларусь|Республика Казахстан|Республика Корея|Республика Молдова|Республика Таджикистан|"
    "Республика Узбекистан|Реюньон|Российская Федерация|Россия|Руанда|Румыния|США|Сальвадор|Самоа|Сан-Марино|"
    "Сан-Томе и Принсипи|Саудовская Аравия|Северная Корея|Северная Македония|Сейшелы|Сен-Бартельми|"
    "Сен-Мартен (Франция)|Сен-Пьер и Микелон|Сенегал|Сент-Винсент и Гренадины|Сент-Китс и Невис|Сент-Люсия|Сербия|"
    "Сингапур|Синт-Мартен (голландская часть)|Сирийская Арабская Республика|Сирия|Словакия|Словения|"
    "Соединенные Штаты Америки|Соединенные штаты Малых Удаленных островов|Соединённое Королевство|"
    "Соединённые штаты|Соломоновы Острова|Сомали|Судан|Суринам|Сьерра-Леоне|Таджикистан|Таиланд|Тайвань|Танзания|"
    "Того|Токелау|Тонга|Тринидад и Тобаго|Тувалу|Тунис|Туркменистан|Турция|Уганда|Узбекистан|Украина|"
    "Уоллес и Футана|Уругвай|Фарерские острова|Федеративные Штаты Микронезии|Фиджи|Филиппины|Финляндия|"
    "Фолклендские (Мальвинские) острова|Франция|Французская Гвиана|Французская Полинезия|"
    "Французские южные территории|Хорватия|Центрально-африканская республика|Чад|Черногория|Чехия|Чили|Швейцария|"
    "Швеция|Шпицберген и Ян-Майен|Шри-Ланка|Эквадор|Экваториальная Гвинея|Эритрея|Эсватини|Эстония|Эфиопия|"
    "Южная Африка|Южная Джорджия и Южные Сандвичевы острова|Южная Корея|Южный Судан|Ямайка|Япония|"
).rstrip("|").split("|")

COUNTRY_KEY = re.compile(
    r"""\b(?:гражданств[оа]|стран[аы](?:[ _]+(?:рождения|выдачи(?: паспорта)?|регистрации|проживания))?|"""
    r"""citizenship|nationality|country(?:[ _]+of[ _]+(?:birth|issue|registration|residence))?)\b"""
    r"""(?: +is\b)?["'«»\s:=–—-]{1,10}""", re.I)
COUNTRY_VALUE = re.compile(
    "(?:" + "|".join(re.escape(n).replace("ё", "е").replace("е", "[её]")
                      for n in sorted(COUNTRY_NAMES, key=len, reverse=True)) +
    r"|[a-z]{2,3})(?![\w@-]|[./]\w)", re.I)
NON_COUNTRY = label(r"(?:валюта|язык(?: интерфейса)?|домен)(?: страны)?|телефонный код страны|код страны телефона|"
                    r"код страны для телефона|language|locale|currency|domain|country calling code|phone country code")


def countries(out):
    for key in COUNTRY_KEY.finditer(out.text):
        if key[0].count("\n") > 1 or NON_COUNTRY.search(out.left(key.end())):
            continue
        value = COUNTRY_VALUE.match(out.text, key.end())
        if not value:
            continue
        if value[0].isascii() and len(value[0]) <= 3 and value[0].upper() not in ISO_CODES and value[0].upper() != "UK":
            continue
        out.add("СТРАНА", value.span(), 4)


def name_parts(name):
    return [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+|[^\W\d_]+", name)]


def session_name(name):
    parts = name_parts(name)
    if NOT_SESSION_PARTS.intersection(parts):
        return False
    return bool(SESSION_PARTS.intersection(parts)) or bool(SESSION_FAMILY.fullmatch(name))


def other_type_name(name):
    """Имя пары — подпись другого типа ПДн: зарплаты, логина, пароля, токена, контакта, документа."""
    parts = name_parts(name)
    return bool(OTHER_NAME_PARTS.intersection(parts) or TOKEN_NAME_PARTS.intersection(parts)
                or OTHER_NAME.search(name) or PAY_NAME.fullmatch(name) or SIGNED.match(name + "=x"))


def known_cookie(name):
    return session_name(name) or bool(SESSION.fullmatch(name)) or bool(USER_ID.fullmatch(name))


def stop_name(name):
    return not SESSION.fullmatch(name) and bool(NOT_ID_PART.intersection(name_parts(name)))


def cookie_context(text, start, end, line):
    """'header' — пара в явном заголовке Cookie или с атрибутами RFC, 'word' — в одной фразе со словом cookie."""
    if RFC_TAIL.match(text, end):
        return "header"
    for h in reversed(list(HEADER.finditer(line))):
        if HEADER_LIST.fullmatch(line[h.end():]):
            return "header"
    w = list(COOKIE_WORD.finditer(line))
    if w and not CLAUSE_END.search(line[w[-1].end():]) and len(line) - w[-1].end() <= 60:
        return "word"
    return None


def cookie_pair(text, m, line):
    """Границы пары COOKIE для совпадения m или None. Пара целиком — имя=значение, как в определении.

    Находки прежнего правила (словарь SESSION или «Cookie:» на строке) сохраняются, снимаются только служебные
    имена и заглушки. Новые находки — только для пар без признаков другого типа."""
    a, name, value = m.start(), m[1], m[2]
    old = OLD_HEADER.search(line) or SESSION.fullmatch(name)
    # «Cookie=uid=…», «portal_sid=JSESSIONID=…»: внешнее имя держит известную cookie, она и есть пара.
    # Служебный держатель (view_mode=, request_id=) допускается только в явном заголовке Cookie.
    inner = INNER.fullmatch(value)
    if inner and known_cookie(inner[1]):
        b = a + len(name) + 1 + len(inner[1]) + 1 + len(inner[2].rstrip(".)]}"))
        if not stop_name(name) or cookie_context(text, a, b, line) == "header":
            a, name, value = a + len(name) + 1, inner[1], inner[2]
    if stop_name(name):
        return None
    value = value.rstrip(".)]}")
    if (len(value) < 6 or EMPTY.fullmatch(value) or name.lower() in ATTRIBUTES
            or not any(c.isalpha() for c in name) or PLACEHOLDER.match(value)):
        return None
    end = a + len(name) + 1 + len(value)
    if old or SESSION.fullmatch(name):
        return a, end
    if other_type_name(name):
        return None
    context = cookie_context(text, a, end, line)
    digits = any(c.isdigit() for c in value)
    if context == "header":
        return a, end
    # uid вне явного заголовка часто уже найден как ЛОГИН (g4) — не перетипизируем.
    if USER_ID.fullmatch(name):
        return None
    if context == "word" and (session_name(name) or digits):
        return a, end
    if session_name(name) and not (value.isalpha() and value.islower()):
        return a, end
    return None


def detect(out: Matches):
    countries(out)
    text = out.text
    for m in KEY.finditer(text):
        kind = next(k for i, k in enumerate(KEYS, 1) if m[i])
        a = m.end()
        assigned = ":" in m[0] or "=" in m[0]
        # В журнале login может быть названием события.
        event = (m[1] and m[1].lower() in {"login", "user"}
                 and not assigned and not m[4] and not AUTH.match(text, m.start()))
        if kind == "ТОКЕН" and m[3].lower() != "bearer":
            bearer = re.match(r"(?i)bearer +", text[a:a+16])
            if bearer:
                a += bearer.end()
        # Парные кавычки задают конец значения даже при пробелах внутри.
        if m[4]:
            quoted = QUOTED["»" if m[4] == "«" else m[4]].match(text, a, a+1025)
            if not quoted:
                continue
            b = quoted.end()-1
        else:
            part = BARE.match(text, a)
            if not part:
                continue
            b = a + len(part[0].rstrip(".)]}"))
        value = text[a:b]
        if not value or EMPTY.fullmatch(value):
            continue
        if kind == "ЛОГИН":
            if not LOGIN.fullmatch(value) or value.startswith((".", "-")):
                continue
            if (not assigned and not m[4] and m[1].lower().startswith("уч")
                    and not HANDLE.search(value)):
                continue
            if not m[4] and not assigned and value.isalpha() and not value.isascii():
                continue
            if event and not HANDLE.search(value):
                continue
            if not any(c.isalpha() for c in value) and not value.isdecimal():
                continue
        if kind == "ТОКЕН" and not TOKEN.fullmatch(value):
            continue
        # «session_key=JSESSIONID=…»: значение — сама пара cookie, ее размечает правило COOKIE.
        if kind == "ТОКЕН" and (inner := INNER.fullmatch(value)) and known_cookie(inner[1]):
            continue
        if kind == "ПАРОЛЬ" and len(value) < 4:
            continue
        if kind != "ЛОГИН" and not m[4] and not assigned:
            if value.isalpha() and value.islower() and m[0].lower().strip() != "bearer":
                continue
        out.add(kind, (a, b), 4)
    for m in TOKEN_VALUE.finditer(text):
        value = m[0].rstrip(".")
        if (TOKEN_LABEL.search(out.left(m.start())) and len(value) >= 16
                and any(c.isdigit() for c in value) and any(c.isalpha() for c in value)
                and not value.startswith("www.")):
            out.add("ТОКЕН", (m.start(), m.start()+len(value)), 4)
    for m in KNOWN.finditer(text):
        out.add("ТОКЕН", m.span(), 3)
    # Пара ключ=значение может принадлежать строке запроса в URL. Проверяем контекст.
    for m in COOKIE.finditer(text):
        if text[max(0, m.start()-1):m.start()] in ("?", "&"):
            continue
        line = out.left(m.start()).split("\n")[-1]
        if bounds := cookie_pair(text, m, line):
            out.add("COOKIE", bounds, 4)
    for m in AS_USER.finditer(text):
        if re.search(r"[._]", m[1]) and not EMPTY.fullmatch(m[1]):
            out.add("ЛОГИН", m.span(1), 4)
    for m in SALARY.finditer(text):
        # Сумма с единицей измерения, а не год, код или число в заголовке.
        if re.search(r"тыс|млн|руб|р\.|₽|[$€]|rub|usd|eur|k|мес|month|year", m[1], re.I):
            out.add("ЗАРПЛАТА", m.span(1), 3)

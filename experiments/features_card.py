"""Независимый модуль извлечения числовых признаков для кандидатов данных банковских карт.

Поддерживает три типа кандидатов:
- ``КАРТА_PAN`` (номер банковской карты, полный или маскированный);
- ``КАРТА_СРОК`` (срок действия карты);
- ``КАРТА_CVV`` (код безопасности CVV/CVC).

Модуль использует только стандартную библиотеку Python 3.12, не хранит
и не хэширует конкретные токены и гарантирует фиксированный словарь
конечных ``float`` признаков на любом входе.
"""

from __future__ import annotations

import math
import re
from typing import Final

KIND_PAN: Final[str] = "КАРТА_PAN"
KIND_EXP: Final[str] = "КАРТА_СРОК"
KIND_CVV: Final[str] = "КАРТА_CVV"

# Фиксированный порядок ключей выходного вектора признаков (63 признака).
FEATURE_NAMES: Final[tuple[str, ...]] = (
    # 1. Тип кандидата и валидность границ (4)
    "kind_pan",
    "kind_exp",
    "kind_cvv",
    "span_valid",
    # 2. Форма и структурные валидаторы кандидата (23)
    "form_len_norm",
    "form_digit_count_norm",
    "form_digit_ratio",
    "form_mask_count_norm",
    "form_sep_ratio",
    "form_sep_space",
    "form_sep_dash",
    "form_sep_slash",
    "form_sep_dot",
    "form_digit_groups_norm",
    "form_card_grouping_ok",
    "form_pan_len_ok",
    "form_luhn_ok",
    "form_known_bin",
    "form_masked_pan_ok",
    "form_all_same_digit",
    "form_sequential_digits",
    "form_exp_pattern_ok",
    "form_month_valid",
    "form_year_plausible",
    "form_has_4digit_year",
    "form_digits_3",
    "form_digits_4",
    # 2b. Граничные признаки (7)
    "bound_alnum_left",
    "bound_alnum_right",
    "bound_digit_left",
    "bound_digit_right",
    "bound_part_of_3part_date",
    "bound_phone_prefix_left",
    "bound_kv_sep_left",
    # 3. Позитивный контекст (RU + EN) и совместная встречаемость (14)
    "ctx_pan_left60",
    "ctx_exp_left60",
    "ctx_cvv_left60",
    "ctx_paysys_line",
    "ctx_pan_prox",
    "ctx_exp_prox",
    "ctx_cvv_prox",
    "ctx_pan_neighbor_lines",
    "ctx_exp_neighbor_lines",
    "ctx_cvv_neighbor_lines",
    "ctx_en_card",
    "cooc_pan_nearby",
    "cooc_exp_nearby",
    "cooc_cvv_nearby",
    # 4. Антиконтекст и отрицания (8)
    "neg_negation",
    "neg_phone",
    "neg_requisites",
    "neg_noncard_date",
    "neg_units_addr_money",
    "neg_noncard_code",
    "neg_sample_template",
    "neg_nearest_prox",
    # 5. Табличные заголовки и позиция в строке (7)
    "tbl_is_delimited_row",
    "tbl_col_index_norm",
    "tbl_header_pos_pan",
    "tbl_header_pos_exp",
    "tbl_header_pos_cvv",
    "tbl_header_neg",
    "pos_line_rel",
)

# Ограничения локальных окон для константного времени работы на больших текстах.
_MAX_SPAN_INSPECT: Final[int] = 128
_LINE_SCAN_RADIUS: Final[int] = 2000
_LEFT60_WINDOW: Final[int] = 60
_PROX_WINDOW: Final[int] = 120
_COOC_WINDOW: Final[int] = 160
_NEG_NEAR_WINDOW: Final[int] = 48
_TABLE_LOOKBACK_LINES: Final[int] = 5

_MASK_CHARS: Final[frozenset[str]] = frozenset("*Xx\u2022\u00b7\u0425\u0445")
_DASH_CHARS: Final[frozenset[str]] = frozenset("-\u2010\u2011\u2012\u2013\u2014\u2212")
_SPACE_CHARS: Final[frozenset[str]] = frozenset(" \t\u00a0")
_CARD_GROUPINGS: Final[frozenset[tuple[int, ...]]] = frozenset(
    {
        (4, 4, 4, 4),
        (4, 6, 5),
        (4, 4, 4, 4, 3),
        (4, 4, 4, 4, 2),
        (4, 6, 4),
        (4, 4, 4, 3),
        (4, 4, 4, 1),
    }
)

# Прекомпилированные регулярные выражения формы и границ.
_RE_DIGIT_GROUPS: Final[re.Pattern[str]] = re.compile(r"[0-9]+")
_RE_SPLIT_SPACE: Final[re.Pattern[str]] = re.compile(r"[ \t\u00a0]+")
_RE_SPLIT_DASH: Final[re.Pattern[str]] = re.compile(r"[\-\u2010\u2011\u2012\u2013\u2014\u2212]+")
_RE_PAN_ALLOWED: Final[re.Pattern[str]] = re.compile(r"^[0-9 \t\u00a0\-\u2010\u2011\u2012\u2013\u2014\u2212]+$")
_RE_MASKED_ALLOWED: Final[re.Pattern[str]] = re.compile(
    r"^[0-9*Xx\u2022\u00b7\u0425\u0445 \t\u00a0\-\u2010\u2011\u2012\u2013\u2014\u2212]+$"
)
_RE_EXP_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^(\d{2})[ \t\u00a0]*([/.\-\u2010\u2011\u2012\u2013\u2014]|[ \t\u00a0])[ \t\u00a0]*(\d{2}|\d{4})$"
)
_RE_DIGITS_3: Final[re.Pattern[str]] = re.compile(r"^\d{3}$")
_RE_DIGITS_4: Final[re.Pattern[str]] = re.compile(r"^\d{4}$")

_RE_DATE3_LEFT: Final[re.Pattern[str]] = re.compile(r"(?<!\d)\d{1,4}[./\-]$")
_RE_DATE3_RIGHT: Final[re.Pattern[str]] = re.compile(r"^[./\-]\d{2,4}(?!\d)")
_RE_PHONE_PREFIX_LEFT: Final[re.Pattern[str]] = re.compile(
    r"(?:\+(?:\d{1,3}[ \t\u00a0\-\(]*(?:\d{3,4}\)[ \t\u00a0\-]*)?)?|(?<!\d)8[ \t\u00a0]*(?:\(\d{0,4}\)?[ \t\u00a0\-]*|-[ \t\u00a0]*))$"
)
_RE_KV_SEP_LEFT: Final[re.Pattern[str]] = re.compile(r"(?:[:=\u2116#]|(?<=\s)[\-\u2013\u2014])\s*$")

# Позитивный контекст (текст приводится к нижнему регистру, буква с точками заменяется на "е").
_RE_CTX_PAN: Final[re.Pattern[str]] = re.compile(
    r"(?<![а-яa-z0-9_])(?:"
    r"карт[аыеуой](?:ми|х|м)?|"
    r"номер\w*\s+карт\w*|"
    r"банковск\w*\s+карт\w*|"
    r"платежн\w*\s+карт\w*|"
    r"кредитн\w*\s+карт\w*|"
    r"дебетов\w*\s+карт\w*|"
    r"зарплатн\w*\s+карт\w*|"
    r"держател\w*\s+карт\w*|"
    r"владел\w*\s+карт\w*|"
    r"pan|"
    r"card(?:\s*(?:no|num|number|#))?|"
    r"credit\s+card|"
    r"debit\s+card|"
    r"cardholder"
    r")(?![а-яa-z0-9_])"
)
_RE_CTX_EXP: Final[re.Pattern[str]] = re.compile(
    r"(?<![а-яa-z0-9_])(?:"
    r"срок\w*\s+действ\w*|"
    r"срок\w*\s+карт\w*|"
    r"срок\s+(?:до|по)|"
    r"срок(?=\s*[:=\-]|\s+\d)|"
    r"действ\w*\s+(?:до|по)|"
    r"год(?:ен|на)\s+(?:до|по)|"
    r"окончани\w*\s+действ\w*|"
    r"мм\s*/\s*гг(?:гг)?|"
    r"месяц\s*/\s*год|"
    r"valid\s*(?:thru|through|until|to)|"
    r"good\s*thru|"
    r"exp(?:ir(?:y|ation|es))?(?:\s*date)?|"
    r"mm\s*/\s*yy(?:yy)?"
    r")(?![а-яa-z0-9_])"
)
_RE_CTX_CVV: Final[re.Pattern[str]] = re.compile(
    r"(?<![а-яa-z0-9_])(?:"
    r"cvv2?|"
    r"cvc2?|"
    r"cvn|"
    r"cid|"
    r"цвв2?|"
    r"свв2?|"
    r"цвц2?|"
    r"security\s+code|"
    r"card\s+verification(?:\s+code|\s+value)?|"
    r"verification\s+code|"
    r"код\s+безопасност\w*|"
    r"защитн\w*\s+код\w*|"
    r"проверочн\w*\s+код\w*|"
    r"секретн\w*\s+код\w*|"
    r"код\s+проверки|"
    r"на\s+оборот\w*\s+карт\w*|"
    r"три\s+цифры"
    r")(?![а-яa-z0-9_])"
)
# Для платежной системы "Мир" проверяем регистр отдельно, чтобы не ловить слово "мир" в бытовом смысле.
_RE_PAYSYS_CI: Final[re.Pattern[str]] = re.compile(
    r"(?<![а-яa-z0-9_])(?:"
    r"visa|виза|mastercard|master\s*card|мастеркард|мастер\s*кард|"
    r"maestro|маэстро|unionpay|юнионпэй|юнионпей|"
    r"amex|american\s+express|jcb|discover|diners(?:\s+club)?|"
    r"платежн\w*\s+систем\w*\s+мир|карт\w*\s+мир"
    r")(?![а-яa-z0-9_])"
)
_RE_PAYSYS_MIR_CASE: Final[re.Pattern[str]] = re.compile(
    r"(?<![А-Яа-яA-Za-z0-9_])(?:МИР|Мир|MIR|Mir)(?![А-Яа-яA-Za-z0-9_])"
)
_RE_CTX_EN_CARD: Final[re.Pattern[str]] = re.compile(
    r"(?<![a-z0-9_])(?:"
    r"card|cardholder|pan|valid\s*(?:thru|through|until|to)|good\s*thru|"
    r"exp(?:ir(?:y|ation|es))?(?:\s*date)?|cvv2?|cvc2?|security\s+code|"
    r"visa|mastercard|maestro|amex|unionpay|jcb|discover|diners"
    r")(?![a-z0-9_])"
)

# Регулярные выражения для совместной встречаемости соседних элементов карты.
# Все паттерны линейны по времени (без неоднозначных вложенных квантификаторов).
_RE_COOC_PAN_DIGITS: Final[re.Pattern[str]] = re.compile(
    r"(?<!\d)(?:"
    r"(?:\d{4}[ \t\u00a0\-]){3}\d{4}(?:[ \t\u00a0\-]\d{1,3})?|"
    r"\d{4}[ \t\u00a0\-]\d{6}[ \t\u00a0\-]\d{4,5}|"
    r"\d{13,19}"
    r")(?!\d)"
)
_RE_COOC_MASKED_PAN: Final[re.Pattern[str]] = re.compile(
    r"(?<![0-9*Xx\u2022\u00b7\u0425\u0445])"
    r"(?:\d{4,6}[ \t\u00a0\-]{0,2})?"
    r"[*Xx\u2022\u00b7\u0425\u0445]{2,15}"
    r"(?:[ \t\u00a0\-]{1,2}[*Xx\u2022\u00b7\u0425\u0445]{2,8}){0,3}"
    r"[ \t\u00a0\-]{0,2}\d{4}(?!\d)"
)
_RE_COOC_EXP_CAND: Final[re.Pattern[str]] = re.compile(
    r"(?<![\d./\-])(0[1-9]|1[0-2])[ \t\u00a0]*/[ \t\u00a0]*(\d{2}|\d{4})(?![\d./\-])"
)
_RE_COOC_CVV_CAND: Final[re.Pattern[str]] = re.compile(
    r"(?<![а-яa-z0-9_])(?:"
    r"cvv2?|cvc2?|цвв2?|свв2?|"
    r"security[ \t\u00a0]+code|"
    r"код[ \t\u00a0]+безопасност\w*|"
    r"защитн\w*[ \t\u00a0]+код\w*"
    r")(?![а-яa-z0-9_])[ \t\u00a0]*[:=\-#]?[ \t\u00a0]*\d{3,4}(?!\d)"
)

# Антиконтекст и отрицания.
_RE_NEG_NEGATION: Final[re.Pattern[str]] = re.compile(
    r"(?<![а-яa-z0-9_])(?:"
    r"нет|отсутств\w*|не\s+указан\w*|не\s+требует\w*|не\s+нужн\w*|"
    r"без\s+карты|бессрочн\w*|не\s+сообщ\w*|не\s+переда\w*|не\s+называ\w*|"
    r"никому\s+не|n/a|none|null|do\s+not\s+share|never\s+share"
    r")(?![а-яa-z0-9_])"
)
_RE_NEG_PHONE: Final[re.Pattern[str]] = re.compile(
    r"(?:(?<![а-яa-z0-9_])(?:"
    r"тел\.?|телефон\w*|моб\.?|мобильн\w*|сотов\w*|факс\w*|"
    r"phone|mobile|cell|fax|whatsapp|viber"
    r")(?![а-яa-z0-9_])|\+7(?=\s*[\(\-\d]))"
)
_RE_NEG_REQUISITES: Final[re.Pattern[str]] = re.compile(
    r"(?<![а-яa-z0-9_])(?:"
    r"инн|кпп|огрн(?:ип)?|снилс|бик|окпо|октмо|оквэд|кбк|"
    r"р/с|к/с|расчетн\w*\s+счет\w*|корр\w*\s+счет\w*|счет\w*|"
    r"iban|swift|договор\w*|контракт\w*|заказ\w*|накладн\w*|"
    r"артикул\w*|штрих[\-\s]?код\w*|трек(?:[\-\s]?номер\w*)?|"
    r"паспорт\w*|полис\w*|омс|дмс|стс|птс|"
    r"invoice|order|tracking|barcode|sku|account|passport"
    r")(?![а-яa-z0-9_])"
)
_RE_NEG_NONCARD_DATE: Final[re.Pattern[str]] = re.compile(
    r"(?<![а-яa-z0-9_])(?:"
    r"дата\s+договор\w*|договор\w*\s+от|дата\s+рождени\w*|д\.?\s*р\.|"
    r"родил(?:ся|ась)|выдан\w*|дата\s+выдач\w*|счет\w*\s+от|"
    r"акт\w*\s+от|приказ\w*\s+от|заявлени\w*\s+от|накладн\w*\s+от|"
    r"постановлени\w*\s+от|дата\s+подписани\w*|дата\s+создани\w*|"
    r"дата\s+доставк\w*|дата\s+оплат\w*|birth\s*date|date\s+of\s+birth|dob|issued"
    r")(?![а-яa-z0-9_])"
)
_RE_NEG_UNITS_ADDR_MONEY: Final[re.Pattern[str]] = re.compile(
    r"(?:(?<![а-яa-z0-9_.])(?:"
    r"эт\.|д\.|оф\.|пом\.|коп\.|ver\."
    r")(?![а-яa-z0-9_])|(?<![а-яa-z0-9_])(?:"
    r"этаж\w*|кв\.?|квартир\w*|дом|корп\.?|стр\.?|офис\w*|подъезд\w*|"
    r"шт\.?|штук\w*|дроб\w*|оценк\w*|размер\w*|верси\w*|"
    r"руб\.?|рубл\w*|usd|eur|rub|rur|pcs|qty|apt|floor|version|"
    r"балл\w*|мм|см|кг|мл"
    r")(?![а-яa-z0-9_])|(?<=\s)из(?=\s+\d)|[%₽€$])"
)
_RE_NEG_NONCARD_CODE: Final[re.Pattern[str]] = re.compile(
    r"(?<![а-яa-z0-9_])(?:"
    r"код\s+подразделени\w*|код\s+регион\w*|код\s+валют\w*|код\s+страны|"
    r"код\s+города|код\s+товара|код\s+ошибк\w*|код\s+операц\w*|"
    r"код\s+подтверждени\w*|код\s+доступа|код\s+из\s+смс|"
    r"смс|sms|otp|пин(?:[\-\s]?код\w*)?|pin|доб\.?|добавочн\w*|ext\.?|"
    r"индекс|zip\s*code|postal\s*code"
    r")(?![а-яa-z0-9_])"
)
_RE_NEG_SAMPLE: Final[re.Pattern[str]] = re.compile(
    r"(?<![а-яa-z0-9_])(?:"
    r"пример\w*|образец|образц\w*|шаблон\w*|тест\w*|фиктивн\w*|демо|макет\w*|"
    r"test\w*|sample|example|dummy|mock|placeholder|fake"
    r")(?![а-яa-z0-9_])"
)

# Табличные заголовки: отдельные паттерны для заголовков ячеек.
_RE_TBL_SEP_LINE: Final[re.Pattern[str]] = re.compile(r"^[\s|+\-=:]+$")
_RE_TBL_MULTISPACE: Final[re.Pattern[str]] = re.compile(r" {2,}")
_RE_TWO_DIGITS: Final[re.Pattern[str]] = re.compile(r"\d{2}")
_RE_TBL_HDR_PAN: Final[re.Pattern[str]] = re.compile(
    r"(?<![а-яa-z0-9_])(?:"
    r"карт[аыеуой]|номер\s+карт\w*|банковск\w*\s+карт\w*|pan|card(?:\s*(?:no|num|number|#))?"
    r")(?![а-яa-z0-9_])"
)
_RE_TBL_HDR_EXP: Final[re.Pattern[str]] = re.compile(
    r"(?<![а-яa-z0-9_])(?:"
    r"срок(?:\s+действ\w*|\s+карт\w*)?|действ\w*\s+до|годен\s+до|годна\s+до|"
    r"окончани\w*\s+действ\w*|мм\s*/\s*гг(?:гг)?|valid\s*(?:thru|through|until|to)|"
    r"exp(?:ir(?:y|ation|es))?(?:\s*date)?|mm\s*/\s*yy(?:yy)?"
    r")(?![а-яa-z0-9_])"
)
_RE_TBL_HDR_CVV: Final[re.Pattern[str]] = re.compile(
    r"(?<![а-яa-z0-9_])(?:"
    r"cvv2?|cvc2?|cvn|cid|цвв2?|свв2?|цвц2?|security\s+code|"
    r"код\s+безопасност\w*|защитн\w*\s+код\w*|проверочн\w*\s+код\w*"
    r")(?![а-яa-z0-9_])"
)
_RE_TBL_HDR_NEG: Final[re.Pattern[str]] = re.compile(
    r"(?<![а-яa-z0-9_])(?:"
    r"дата\s+договор\w*|дата\s+рождени\w*|дата\s+выдач\w*|дата\s+оплат\w*|"
    r"дата\s+создани\w*|дата|д\.?\s*р\.|birth|dob|"
    r"тел\.?|телефон\w*|моб\.?|факс|phone|mobile|fax|"
    r"инн|кпп|огрн(?:ип)?|снилс|бик|счет\w*|р/с|к/с|iban|паспорт\w*|полис\w*|"
    r"договор\w*|заказ\w*|артикул\w*|штрих[\-\s]?код\w*|трек\w*|"
    r"количеств\w*|кол\-во|шт\.?|сумм\w*|цен[аы]|стоимост\w*|итог\w*|размер\w*|вес|"
    r"адрес\w*|город\w*|улиц\w*|дом|кв\.?|этаж\w*|офис\w*|индекс|"
    r"код\s+подразделени\w*|код\s+регион\w*|код\s+валют\w*|пин|pin|смс|sms|доб\.?|"
    r"фио|фамили\w*|имя|клиент\w*|контрагент\w*|организаци\w*|комментари\w*|примечани\w*|"
    r"amount|price|total|qty|quantity|address|account|order|invoice"
    r")(?![а-яa-z0-9_])"
)


def _norm(s: str) -> str:
    """Нормализует текст для поиска ключевых слов без влияния регистра."""
    return s.lower().replace("\u0451", "е")


def _zero_vector(kind: str) -> dict[str, float]:
    """Создает базовый словарь признаков из нулей в фиксированном порядке."""
    vec: dict[str, float] = {name: 0.0 for name in FEATURE_NAMES}
    if kind == KIND_PAN:
        vec["kind_pan"] = 1.0
    elif kind == KIND_EXP:
        vec["kind_exp"] = 1.0
    elif kind == KIND_CVV:
        vec["kind_cvv"] = 1.0
    return vec


def _luhn_ok(digits: str) -> bool:
    """Проверяет контрольную сумму по алгоритму Луна для 13..19 цифр."""
    n = len(digits)
    if n < 13 or n > 19:
        return False
    if set(digits) == {"0"}:
        return False
    total = 0
    parity = n % 2
    for idx, ch in enumerate(digits):
        d = ord(ch) - 48
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (total % 10) == 0


def _is_known_bin(leading_digits: str, total_len: int | None) -> bool:
    """Проверяет соответствие префикса известным BIN-диапазонам платежных систем."""
    if len(leading_digits) < 4:
        return False
    d1 = leading_digits[0]
    d2 = int(leading_digits[:2])
    d3 = int(leading_digits[:3])
    d4 = int(leading_digits[:4])
    d6 = int(leading_digits[:6]) if len(leading_digits) >= 6 else -1

    # Мир: 2200..2204 (16..19 цифр)
    if 2200 <= d4 <= 2204:
        return total_len is None or (16 <= total_len <= 19)
    # Visa: 4 (13, 16, 19 цифр)
    if d1 == "4":
        return total_len is None or total_len in (13, 16, 19)
    # Mastercard: 51..55, 2221..2720 (16 цифр)
    if (51 <= d2 <= 55) or (2221 <= d4 <= 2720):
        return total_len is None or total_len == 16
    # AmEx: 34, 37 (15 цифр)
    if d2 in (34, 37):
        return total_len is None or total_len == 15
    # UnionPay: 62, 81 (16..19 цифр)
    if d2 in (62, 81):
        return total_len is None or (16 <= total_len <= 19)
    # JCB: 3528..3589 (16..19 цифр)
    if 3528 <= d4 <= 3589:
        return total_len is None or (16 <= total_len <= 19)
    # Discover: 6011, 644..649, 65, 622126..622925 (16..19 цифр)
    if d4 == 6011 or (644 <= d3 <= 649) or d2 == 65 or (622126 <= d6 <= 622925):
        return total_len is None or (16 <= total_len <= 19)
    # Diners Club: 300..305, 36, 38, 39 (14..19 цифр)
    if (300 <= d3 <= 305) or d2 in (36, 38, 39):
        return total_len is None or (14 <= total_len <= 19)
    # Maestro: 50, 56..69 (13..19 цифр)
    if d2 == 50 or (56 <= d2 <= 69):
        return total_len is None or (13 <= total_len <= 19)
    return False


def _is_masked_pan(span_stripped: str) -> tuple[bool, str]:
    """Проверяет формат маскированного PAN и возвращает ведущий цифровой префикс."""
    if not span_stripped or len(span_stripped) > 40:
        return False, ""
    if not _RE_MASKED_ALLOWED.match(span_stripped):
        return False, ""

    compact_chars: list[str] = []
    digit_count = 0
    mask_count = 0
    for ch in span_stripped:
        if "0" <= ch <= "9":
            compact_chars.append(ch)
            digit_count += 1
        elif ch in _MASK_CHARS:
            compact_chars.append("*")
            mask_count += 1

    total = digit_count + mask_count
    if mask_count < 2 or digit_count < 4 or not (6 <= total <= 19):
        return False, ""

    compact = "".join(compact_chars)
    if not compact[-4:].isdigit():
        return False, ""

    # Выделяем ведущие цифры до первой маски.
    first_mask = compact.find("*")
    leading = compact[:first_mask] if first_mask != -1 else ""
    if leading and not leading.isdigit():
        return False, ""

    # Допускаем либо префикс 4..8 цифр + маска + 4 цифры в конце,
    # либо только маску в начале + 4 цифры в конце (например "**** 1234").
    if len(leading) == 0:
        # Остальные символы до последних 4 цифр должны быть масками.
        if set(compact[:-4]) == {"*"}:
            return True, ""
        return False, ""
    if 4 <= len(leading) <= 8:
        middle = compact[len(leading):-4]
        if middle and set(middle) == {"*"}:
            return True, leading
    return False, ""


def _card_grouping_ok(span_stripped: str) -> bool:
    """Проверяет стандартную группировку PAN (4-4-4-4, 4-6-5, 4-4-4-4-3 и т. п.)."""
    if not span_stripped or len(span_stripped) > 40:
        return False
    if not _RE_MASKED_ALLOWED.match(span_stripped):
        return False

    has_space = any(ch in _SPACE_CHARS for ch in span_stripped)
    has_dash = any(ch in _DASH_CHARS for ch in span_stripped)
    if not (has_space or has_dash):
        return False
    if has_space and has_dash:
        return False

    if has_space:
        parts = [p for p in _RE_SPLIT_SPACE.split(span_stripped) if p]
    else:
        parts = [p for p in _RE_SPLIT_DASH.split(span_stripped) if p]

    if len(parts) < 3:
        return False
    lengths = tuple(len(p) for p in parts)
    return lengths in _CARD_GROUPINGS


def _is_sequential_digits(digits: str) -> bool:
    """Определяет монотонные (+1/-1 по mod 10) и циклические последовательности цифр."""
    n = len(digits)
    if n < 4:
        return False
    inc = 0
    dec = 0
    for i in range(n - 1):
        diff = (ord(digits[i + 1]) - ord(digits[i])) % 10
        if diff == 1:
            inc += 1
        elif diff == 9:
            dec += 1
    threshold = (n - 1) * 0.75
    return max(inc, dec) >= threshold


def _nearest_proximity(
    window: str,
    rel_left: int,
    rel_right: int,
    patterns: tuple[re.Pattern[str], ...],
) -> float:
    """Вычисляет обратное расстояние 1 / (1 + dist / 20) до ближайшего совпадения."""
    min_dist: int | None = None
    for pat in patterns:
        for m in pat.finditer(window):
            ms, me = m.start(), m.end()
            # Пропускаем совпадения, полностью лежащие внутри самого спана.
            if ms >= rel_left and me <= rel_right:
                continue
            if me <= rel_left:
                dist = rel_left - me
            elif ms >= rel_right:
                dist = ms - rel_right
            else:
                dist = 0
            if min_dist is None or dist < min_dist:
                min_dist = dist
                if min_dist == 0:
                    return 1.0
    if min_dist is None:
        return 0.0
    return 1.0 / (1.0 + float(min_dist) / 20.0)


def _extract_lines_around(
    text: str,
    left: int,
    right: int,
    max_prev: int,
    max_next: int,
) -> tuple[str, int, int, list[str], list[str]]:
    """Извлекает текущую строку и соседние строки в ограниченном окне за O(1)."""
    n = len(text)
    search_start = max(0, left - _LINE_SCAN_RADIUS)
    search_end = min(n, right + _LINE_SCAN_RADIUS)

    cur_line_start = text.rfind("\n", search_start, left)
    cur_line_start = search_start if cur_line_start == -1 else cur_line_start + 1

    cur_line_end = text.find("\n", right, search_end)
    if cur_line_end == -1:
        cur_line_end = search_end

    cur_line = text[cur_line_start:cur_line_end].rstrip("\r")
    rel_left = left - cur_line_start
    rel_right = min(len(cur_line), right - cur_line_start)

    # Предыдущие строки (от ближайшей к самой верхней).
    prev_lines: list[str] = []
    pos = cur_line_start - 1  # указывает на '\n' перед текущей строкой
    for _ in range(max_prev):
        if pos < search_start or pos < 0:
            break
        prev_nl = text.rfind("\n", search_start, pos)
        line_s = search_start if prev_nl == -1 else prev_nl + 1
        prev_lines.append(text[line_s:pos].rstrip("\r"))
        if prev_nl == -1:
            break
        pos = prev_nl

    # Последующие строки (сверху вниз).
    next_lines: list[str] = []
    pos = cur_line_end + 1
    for _ in range(max_next):
        if pos > search_end or pos > n:
            break
        next_nl = text.find("\n", pos, search_end)
        if next_nl == -1:
            next_lines.append(text[pos:search_end].rstrip("\r"))
            break
        next_lines.append(text[pos:next_nl].rstrip("\r"))
        pos = next_nl + 1

    return cur_line, rel_left, rel_right, prev_lines, next_lines


def _split_delimited_row(line: str, mode: str) -> list[tuple[int, int, str]]:
    """Разбивает табличную строку на ячейки (start, end, text) по заданному разделителю."""
    if mode == "|":
        # Учитываем возможные внешние вертикальные черты "| a | b |".
        stripped_l = line.lstrip(" \t")
        lead_offset = len(line) - len(stripped_l)
        work = stripped_l
        has_leading = work.startswith("|")
        if has_leading:
            work = work[1:]
            lead_offset += 1
        rstripped = work.rstrip(" \t")
        if rstripped.endswith("|"):
            work = rstripped[:-1]
        cells: list[tuple[int, int, str]] = []
        pos = 0
        for part in work.split("|"):
            start = lead_offset + pos
            end = start + len(part)
            cells.append((start, end, part))
            pos += len(part) + 1
        return cells

    if mode in ("\t", ";"):
        cells = []
        pos = 0
        for part in line.split(mode):
            start = pos
            end = start + len(part)
            cells.append((start, end, part))
            pos = end + 1
        return cells

    # Режим выравнивания множественными пробелами (>= 2 пробела).
    cells = []
    pos = 0
    for m in _RE_TBL_MULTISPACE.finditer(line):
        if m.start() > pos:
            seg = line[pos:m.start()]
            if seg.strip():
                cells.append((pos, m.start(), seg))
        pos = m.end()
    if pos < len(line):
        seg = line[pos:]
        if seg.strip():
            cells.append((pos, len(line), seg))
    return cells


def _detect_table_mode(line: str) -> str | None:
    """Определяет разделитель табличной строки или возвращает None."""
    if "|" in line:
        cells = _split_delimited_row(line, "|")
        if len(cells) >= 2:
            return "|"
    if "\t" in line:
        return "\t"
    if ";" in line:
        return ";"
    # Множественные пробелы между непробельными фрагментами (исключаем простой отступ слева).
    stripped = line.strip(" ")
    if _RE_TBL_MULTISPACE.search(stripped):
        return "space"
    return None


def _is_header_row(cells: list[tuple[int, int, str]]) -> bool:
    """Определяет, является ли табличная строка текстовой шапкой без числовых значений."""
    non_empty = [c[2].strip() for c in cells if c[2].strip()]
    if len(non_empty) < 2:
        return False
    for txt in non_empty:
        if _RE_TWO_DIGITS.search(txt):
            return False
        if not any(ch.isalpha() for ch in txt):
            return False
    return True


def _extract_table_features(
    cur_line: str,
    rel_left: int,
    rel_right: int,
    prev_lines: list[str],
) -> tuple[float, float, float, float, float, float]:
    """Извлекает табличные признаки и совпадение заголовка того же столбца."""
    mode = _detect_table_mode(cur_line)
    if mode is None:
        return 0.0, 0.0, 0.0, 0.0, 0.0, 0.0

    row_cells = _split_delimited_row(cur_line, mode)
    num_cols = len(row_cells)
    if num_cols < 2:
        return 0.0, 0.0, 0.0, 0.0, 0.0, 0.0

    # Находим индекс колонки, в которой находится середина спана.
    mid = (rel_left + rel_right) // 2
    col_idx = -1
    for idx, (cs, ce, _) in enumerate(row_cells):
        if cs <= mid <= ce:
            col_idx = idx
            break
    if col_idx == -1:
        # Запасной выбор ближайшей ячейки по перекрытию или центру.
        best_dist = 10**9
        for idx, (cs, ce, _) in enumerate(row_cells):
            dist = 0 if (cs <= rel_right and rel_left <= ce) else min(abs(mid - cs), abs(mid - ce))
            if dist < best_dist:
                best_dist = dist
                col_idx = idx

    col_norm = float(col_idx) / float(num_cols - 1)
    row_cs, row_ce, _ = row_cells[col_idx]

    hdr_pan = 0.0
    hdr_exp = 0.0
    hdr_cvv = 0.0
    hdr_neg = 0.0

    seen_sep = False
    just_saw_sep = False

    for prev_line in prev_lines[:_TABLE_LOOKBACK_LINES]:
        if not prev_line.strip():
            # Пустая строка отделяет предыдущую таблицу или блок текста.
            break
        if _RE_TBL_SEP_LINE.match(prev_line):
            if seen_sep:
                # Повторная линия-разделитель указывает на границу более ранней таблицы.
                break
            seen_sep = True
            just_saw_sep = True
            continue

        # Проверяем совместимость формата и числа колонок с текущей таблицей.
        if mode in ("|", "\t", ";"):
            if mode not in prev_line:
                break
            hdr_cells = _split_delimited_row(prev_line, mode)
            if len(hdr_cells) != num_cols:
                break
            cell_text = hdr_cells[col_idx][2]
        else:
            if not _RE_TBL_MULTISPACE.search(prev_line.strip(" ")):
                break
            hdr_cells = _split_delimited_row(prev_line, "space")
            if len(hdr_cells) < 2 or abs(len(hdr_cells) - num_cols) > 1:
                break
            cell_text = ""
            if len(hdr_cells) == num_cols:
                cell_text = hdr_cells[col_idx][2]
            else:
                # Ищем заголовок по горизонтальному перекрытию колонок.
                for hs, he, htxt in hdr_cells:
                    if hs <= row_ce and row_cs <= he:
                        cell_text = htxt
                        break
                if not cell_text:
                    break

        is_hdr = just_saw_sep or _is_header_row(hdr_cells)
        just_saw_sep = False
        if not is_hdr:
            # Строка данных текущей таблицы: поднимаемся дальше к ее шапке.
            continue

        # Нашли шапку текущей таблицы: снимаем сигналы только по ней и останавливаемся,
        # чтобы не смешивать заголовки из более ранней таблицы выше.
        norm_cell = _norm(cell_text)
        cell_is_pan = bool(_RE_TBL_HDR_PAN.search(norm_cell))
        cell_is_exp = bool(_RE_TBL_HDR_EXP.search(norm_cell))
        cell_is_cvv = bool(_RE_TBL_HDR_CVV.search(norm_cell))
        cell_is_neg = bool(_RE_TBL_HDR_NEG.search(norm_cell))

        if cell_is_pan:
            hdr_pan = 1.0
        if cell_is_exp:
            hdr_exp = 1.0
        if cell_is_cvv:
            hdr_cvv = 1.0
        # Заголовок срока действия (например "Дата окончания действия") не считаем негативом.
        if cell_is_neg and not (cell_is_pan or cell_is_exp or cell_is_cvv):
            hdr_neg = 1.0
        break

    return 1.0, col_norm, hdr_pan, hdr_exp, hdr_cvv, hdr_neg


def _check_cooccurrence(
    text: str,
    left: int,
    right: int,
    prev_lines: list[str],
    next_lines: list[str],
    cur_line: str,
    rel_left: int,
    rel_right: int,
) -> tuple[float, float, float]:
    """Проверяет наличие других карточных элементов рядом (вне самого спана)."""
    n = len(text)
    w_start = max(0, left - _COOC_WINDOW)
    w_end = min(n, right + _COOC_WINDOW)

    # Заменяем сам спан непечатным барьером '\x00', чтобы его собственная метка
    # (например "CVV: ") не склеивалась с посторонним числом справа или на следующей строке.
    masked_near = text[w_start:left] + "\x00" + text[right:w_end]
    masked_cur = cur_line[:rel_left] + "\x00" + cur_line[rel_right:]
    lines_block = "\n".join(list(reversed(prev_lines[:3])) + [masked_cur] + next_lines[:3])

    # Объединяем локальное символьное окно и окно +-3 строк через барьер.
    cooc_raw = masked_near + "\n\x00\n" + lines_block
    cooc_norm = _norm(cooc_raw)

    pan_found = 0.0
    for m in _RE_COOC_PAN_DIGITS.finditer(cooc_raw):
        cand = m.group(0).strip()
        digits = "".join(ch for ch in cand if "0" <= ch <= "9")
        if 13 <= len(digits) <= 19 and _RE_PAN_ALLOWED.match(cand):
            if _luhn_ok(digits) or _card_grouping_ok(cand):
                pan_found = 1.0
                break
    if pan_found == 0.0:
        for m in _RE_COOC_MASKED_PAN.finditer(cooc_raw):
            is_masked, _ = _is_masked_pan(m.group(0).strip())
            if is_masked:
                pan_found = 1.0
                break

    exp_found = 0.0
    for m in _RE_COOC_EXP_CAND.finditer(cooc_raw):
        yr_str = m.group(2)
        yr = int(yr_str)
        if (len(yr_str) == 2 and 15 <= yr <= 45) or (len(yr_str) == 4 and 2015 <= yr <= 2045):
            exp_found = 1.0
            break

    cvv_found = 1.0 if _RE_COOC_CVV_CAND.search(cooc_norm) else 0.0
    return pan_found, exp_found, cvv_found


def features(text: str, left: int, right: int, kind: str) -> dict[str, float]:
    """Извлекает фиксированный вектор числовых признаков для спана ``text[left:right]``.

    Args:
        text: исходный текст документа.
        left: левая граница спана (включительно).
        right: правая граница спана (исключительно).
        kind: тип кандидата (``"КАРТА_PAN"``, ``"КАРТА_СРОК"`` или ``"КАРТА_CVV"``).

    Returns:
        Словарь ``dict[str, float]`` с ключами строго в порядке ``FEATURE_NAMES``.
        На некорректных границах или пустом тексте возвращает безопасный вектор без исключений.
    """
    kind_str = kind if isinstance(kind, str) else ""
    vec = _zero_vector(kind_str)

    if (
        not isinstance(text, str)
        or not isinstance(left, int)
        or not isinstance(right, int)
        or isinstance(left, bool)
        or isinstance(right, bool)
    ):
        return vec

    n = len(text)
    if n == 0 or left < 0 or right <= left or right > n:
        return vec

    span_raw = text[left:right]
    span_stripped = span_raw.strip()
    if not span_stripped:
        return vec

    vec["span_valid"] = 1.0

    # --- Группа 2: Форма и структурные валидаторы ---
    span_len = len(span_raw)
    span_inspect = span_raw[:_MAX_SPAN_INSPECT]
    inspect_len = len(span_inspect)

    digits_list: list[str] = []
    mask_count = 0
    sep_count = 0
    for ch in span_inspect:
        if "0" <= ch <= "9":
            digits_list.append(ch)
        elif ch in _MASK_CHARS:
            mask_count += 1
        elif not ch.isalnum():
            sep_count += 1

    digits_str = "".join(digits_list)
    digit_count = len(digits_str)

    vec["form_len_norm"] = float(min(span_len, 32)) / 32.0
    vec["form_digit_count_norm"] = float(min(digit_count, 24)) / 24.0
    vec["form_digit_ratio"] = float(digit_count) / float(inspect_len)
    vec["form_mask_count_norm"] = float(min(mask_count, 16)) / 16.0
    vec["form_sep_ratio"] = float(sep_count) / float(inspect_len)

    stripped_inspect = span_stripped[:_MAX_SPAN_INSPECT]
    vec["form_sep_space"] = 1.0 if any(ch in _SPACE_CHARS for ch in stripped_inspect) else 0.0
    vec["form_sep_dash"] = 1.0 if any(ch in _DASH_CHARS for ch in stripped_inspect) else 0.0
    vec["form_sep_slash"] = 1.0 if "/" in stripped_inspect else 0.0
    vec["form_sep_dot"] = 1.0 if "." in stripped_inspect else 0.0

    digit_groups = _RE_DIGIT_GROUPS.findall(stripped_inspect)
    vec["form_digit_groups_norm"] = float(min(len(digit_groups), 8)) / 8.0

    # Оценка структурных валидаторов только на спанах разумной длины.
    if span_len <= 48:
        vec["form_card_grouping_ok"] = 1.0 if _card_grouping_ok(span_stripped) else 0.0

        pan_len_ok = (
            mask_count == 0
            and 13 <= digit_count <= 19
            and bool(_RE_PAN_ALLOWED.match(span_stripped))
        )
        vec["form_pan_len_ok"] = 1.0 if pan_len_ok else 0.0

        if pan_len_ok:
            vec["form_luhn_ok"] = 1.0 if _luhn_ok(digits_str) else 0.0
            vec["form_known_bin"] = 1.0 if _is_known_bin(digits_str, digit_count) else 0.0
        else:
            masked_ok, leading_digits = _is_masked_pan(span_stripped)
            vec["form_masked_pan_ok"] = 1.0 if masked_ok else 0.0
            if masked_ok and leading_digits:
                vec["form_known_bin"] = 1.0 if _is_known_bin(leading_digits, None) else 0.0

        if digit_count >= 3 and len(set(digits_str)) == 1:
            vec["form_all_same_digit"] = 1.0
        if _is_sequential_digits(digits_str):
            vec["form_sequential_digits"] = 1.0

        exp_match = _RE_EXP_PATTERN.match(span_stripped)
        if exp_match is not None:
            vec["form_exp_pattern_ok"] = 1.0
            month_val = int(exp_match.group(1))
            year_str = exp_match.group(3)
            year_val = int(year_str)
            if 1 <= month_val <= 12:
                vec["form_month_valid"] = 1.0
            if len(year_str) == 4:
                vec["form_has_4digit_year"] = 1.0
                if 2015 <= year_val <= 2045:
                    vec["form_year_plausible"] = 1.0
            else:
                if 15 <= year_val <= 45:
                    vec["form_year_plausible"] = 1.0

        if _RE_DIGITS_3.match(span_stripped):
            vec["form_digits_3"] = 1.0
        elif _RE_DIGITS_4.match(span_stripped):
            vec["form_digits_4"] = 1.0

    # --- Группа 2b: Граничные признаки ---
    if left > 0:
        ch_l = text[left - 1]
        if ch_l.isalnum():
            vec["bound_alnum_left"] = 1.0
        if "0" <= ch_l <= "9":
            vec["bound_digit_left"] = 1.0
    if right < n:
        ch_r = text[right]
        if ch_r.isalnum():
            vec["bound_alnum_right"] = 1.0
        if "0" <= ch_r <= "9":
            vec["bound_digit_right"] = 1.0

    left_tail = text[max(0, left - 16):left]
    right_head = text[right:min(n, right + 16)]

    if _RE_DATE3_LEFT.search(left_tail) or _RE_DATE3_RIGHT.match(right_head):
        vec["bound_part_of_3part_date"] = 1.0

    if _RE_PHONE_PREFIX_LEFT.search(left_tail):
        vec["bound_phone_prefix_left"] = 1.0

    # --- Извлечение строк вокруг кандидата ---
    cur_line, rel_left, rel_right, prev_lines, next_lines = _extract_lines_around(
        text, left, right, max_prev=_TABLE_LOOKBACK_LINES, max_next=3
    )

    left_same_line = cur_line[:rel_left]
    if _RE_KV_SEP_LEFT.search(left_same_line):
        vec["bound_kv_sep_left"] = 1.0

    # --- Группа 3: Позитивный контекст и совместная встречаемость ---
    raw_left60 = text[max(0, left - _LEFT60_WINDOW):left]
    blank_sep = raw_left60.rfind("\n\n")
    if blank_sep != -1:
        raw_left60 = raw_left60[blank_sep + 2:]
    norm_left60 = _norm(raw_left60)

    if _RE_CTX_PAN.search(norm_left60):
        vec["ctx_pan_left60"] = 1.0
    if _RE_CTX_EXP.search(norm_left60):
        vec["ctx_exp_left60"] = 1.0
    if _RE_CTX_CVV.search(norm_left60):
        vec["ctx_cvv_left60"] = 1.0

    # Окно текущей строки (ограниченное по радиусу вокруг спана для больших строк).
    line_win_l = max(0, rel_left - _PROX_WINDOW)
    line_win_r = min(len(cur_line), rel_right + _PROX_WINDOW)
    cur_line_slice = cur_line[line_win_l:line_win_r]
    norm_line_slice = _norm(cur_line_slice)
    adj_l = rel_left - line_win_l
    adj_r = rel_right - line_win_l

    if _RE_PAYSYS_CI.search(norm_line_slice) or _RE_PAYSYS_MIR_CASE.search(cur_line_slice):
        vec["ctx_paysys_line"] = 1.0

    vec["ctx_pan_prox"] = _nearest_proximity(norm_line_slice, adj_l, adj_r, (_RE_CTX_PAN,))
    vec["ctx_exp_prox"] = _nearest_proximity(norm_line_slice, adj_l, adj_r, (_RE_CTX_EXP,))
    vec["ctx_cvv_prox"] = _nearest_proximity(norm_line_slice, adj_l, adj_r, (_RE_CTX_CVV,))

    # Соседние строки (+-1..2 строки, не включая текущую).
    neighbors_norm = _norm("\n".join(prev_lines[:2] + next_lines[:2]))
    if neighbors_norm:
        if _RE_CTX_PAN.search(neighbors_norm):
            vec["ctx_pan_neighbor_lines"] = 1.0
        if _RE_CTX_EXP.search(neighbors_norm):
            vec["ctx_exp_neighbor_lines"] = 1.0
        if _RE_CTX_CVV.search(neighbors_norm):
            vec["ctx_cvv_neighbor_lines"] = 1.0

    en_win = _norm(text[max(0, left - 100):min(n, right + 100)])
    if _RE_CTX_EN_CARD.search(en_win):
        vec["ctx_en_card"] = 1.0

    cooc_pan, cooc_exp, cooc_cvv = _check_cooccurrence(
        text, left, right, prev_lines, next_lines, cur_line, rel_left, rel_right
    )
    vec["cooc_pan_nearby"] = cooc_pan
    vec["cooc_exp_nearby"] = cooc_exp
    vec["cooc_cvv_nearby"] = cooc_cvv

    # --- Группа 4: Антиконтекст и отрицания ---
    # Для большинства антиконтекстов берем окно +-80 символов на текущей строке;
    # для единиц/адресов/денег берем более тесное окно +-48 символов.
    neg_l = max(0, rel_left - 80)
    neg_r = min(len(cur_line), rel_right + 80)
    neg_slice = _norm(cur_line[neg_l:neg_r])
    neg_adj_l = rel_left - neg_l
    neg_adj_r = rel_right - neg_l

    near_l = max(0, rel_left - _NEG_NEAR_WINDOW)
    near_r = min(len(cur_line), rel_right + _NEG_NEAR_WINDOW)
    near_slice = _norm(cur_line[near_l:near_r])

    if _RE_NEG_NEGATION.search(neg_slice):
        vec["neg_negation"] = 1.0
    if _RE_NEG_PHONE.search(neg_slice):
        vec["neg_phone"] = 1.0
    if _RE_NEG_REQUISITES.search(neg_slice):
        vec["neg_requisites"] = 1.0
    if _RE_NEG_NONCARD_DATE.search(neg_slice):
        vec["neg_noncard_date"] = 1.0
    if _RE_NEG_UNITS_ADDR_MONEY.search(near_slice):
        vec["neg_units_addr_money"] = 1.0
    if _RE_NEG_NONCARD_CODE.search(neg_slice):
        vec["neg_noncard_code"] = 1.0
    if _RE_NEG_SAMPLE.search(neg_slice):
        vec["neg_sample_template"] = 1.0

    neg_patterns_wide = (
        _RE_NEG_NEGATION,
        _RE_NEG_PHONE,
        _RE_NEG_REQUISITES,
        _RE_NEG_NONCARD_DATE,
        _RE_NEG_NONCARD_CODE,
        _RE_NEG_SAMPLE,
    )
    prox_wide = _nearest_proximity(neg_slice, neg_adj_l, neg_adj_r, neg_patterns_wide)
    prox_near = _nearest_proximity(
        near_slice,
        rel_left - near_l,
        rel_right - near_l,
        (_RE_NEG_UNITS_ADDR_MONEY,),
    )
    vec["neg_nearest_prox"] = max(prox_wide, prox_near)

    # --- Группа 5: Табличные заголовки и позиция в строке ---
    (
        tbl_delim,
        tbl_col_norm,
        tbl_hdr_pan,
        tbl_hdr_exp,
        tbl_hdr_cvv,
        tbl_hdr_neg,
    ) = _extract_table_features(cur_line, rel_left, rel_right, prev_lines)

    vec["tbl_is_delimited_row"] = tbl_delim
    vec["tbl_col_index_norm"] = tbl_col_norm
    vec["tbl_header_pos_pan"] = tbl_hdr_pan
    vec["tbl_header_pos_exp"] = tbl_hdr_exp
    vec["tbl_header_pos_cvv"] = tbl_hdr_cvv
    vec["tbl_header_neg"] = tbl_hdr_neg

    if len(cur_line) > 0:
        pos_rel = (float(rel_left + rel_right) / 2.0) / float(len(cur_line))
        vec["pos_line_rel"] = min(1.0, max(0.0, pos_rel))

    # Контроль конечности на случай непредвиденных граничных значений.
    for key in FEATURE_NAMES:
        val = float(vec[key])
        vec[key] = val if math.isfinite(val) else 0.0

    return vec

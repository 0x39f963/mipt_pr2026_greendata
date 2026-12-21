"""Поля анкет и заявлений: подпись и значение стоят в одной строке бланка, вне сетки таблицы.

Находки только дополняют ответ. Место им даёт pipeline._finalize, готовые находки не вытесняются.
"""

import os
import re

from pii.contracts import Span
from pii.rules import identity, organizations
from pii.rules.cells import classify
from pii.rules.columns import document, majority, semantic, tokens


SERIES = re.compile(r"\bсери[яи]\b[ :№]{0,3}(\d{2} ?\d{2})(?!\d)", re.I)
NUMBER = re.compile(r"(?:\bномер\b|№)[ :]{0,3}(\d{6})(?!\d)", re.I)
SERIES_LABEL = re.compile(r"сери[яи][ :]*", re.I)
NUMBER_LABEL = re.compile(r"(?:номер|№)[ :]*", re.I)
PAIR = re.compile(r"(?<![\d./-])(\d{2} ?\d{2})[ №-]+(\d{6})(?![\d./-])")
ISSUER = re.compile(r"\b(?:кем(?: и когда)? выдан[оа]?|выдан[оа]?|орган выдачи)\b(?: паспорт\b)?[ :]*", re.I)
# Под явной подписью достаточно слова органа в начале значения. В свободном
# тексте остаётся строгая проверка identity.AUTHORITY.
AUTHORITY = re.compile(r"\b(?:отдел(?:ом|ение|ением)?|управление[м]?|гу|[оу]?мвд|о?уфмс|фмс|[руг]?овд|г?увд|"
                       r"тп|мп|овм|оп|паспортн\w+ стол\w*|милици\w+|полици\w+)\b", re.I)
PLACE = re.compile(r"(?:г\.|гор\.|по |района?\b|области\b|россии\b|республик)", re.I)
WORDS = re.compile(r"[^\W\d_]+(?: [^\W\d_]+)*")
SHORT = re.compile(r"[А-ЯЁ]{2,8} «[^«»]{2,60}»")
QUOTED = re.compile(r"[^«»\d:;=@]{0,40}«[^«»]{2,60}»")
OTHER_DOCUMENT = {"птс", "тс", "свидетельство", "свидетельства", "диплом", "диплома", "полис", "полиса",
                  "удостоверение", "удостоверения", "договор", "договора", "заказ", "заказа"}


def span(start, end, kind):
    return Span(start, end, kind, .99, "label:form")


def foreign(lines):
    """Серия и номер другого документа: права, свидетельство, полис."""
    for a in lines:
        words = set(tokens(a.value))
        if words & OTHER_DOCUMENT or document(words) == "ВУ":
            return True
    return False


def band(matrix, j, a, h, reach=1.6):
    """Строки того же ряда и соседних рядов рядом по высоте."""
    for row in matrix[max(0, j-2):j+3]:
        for b in row:
            if b is not a and abs(b.y-a.y) <= reach*h:
                yield b


def series_values(matrix, h):
    """Серия после подписи: в той же строке OCR или в следующей клетке ряда."""
    for j, row in enumerate(matrix):
        for i, a in enumerate(row):
            if m := SERIES.search(a.value):
                yield j, a, (a.start+m.start(1), a.start+m.end(1)), m.end()
            elif (SERIES_LABEL.fullmatch(a.value) and i+1 < len(row)
                  and re.fullmatch(r"\d{2} ?\d{2}", row[i+1].value)):
                yield j, row[i+1], row[i+1].bounds, len(row[i+1].value)


def number_value(matrix, j, a, offset, h):
    """Номер справа от серии: в той же строке OCR, в соседней клетке или после своей подписи."""
    if m := NUMBER.search(a.value, offset):
        return a.start+m.start(1), a.start+m.end(1)
    row = matrix[j]
    near = sorted((b for b in band(matrix, j, a, h) if 0 <= b.x-a.right <= 12*h), key=lambda b: b.x)
    for b in near:
        if (m := NUMBER.match(b.value)) and not b.value[m.end():].strip(" .,;"):
            return b.start+m.start(1), b.start+m.end(1)
        if NUMBER_LABEL.fullmatch(b.value) and b in row:
            i = row.index(b)
            if i+1 < len(row) and re.fullmatch(r"\d{6}", row[i+1].value):
                return row[i+1].bounds
        if not SERIES_LABEL.fullmatch(b.value):
            break


def passports(text, matrix, h):
    zero = os.getenv("PII_FORM_ZERO_SERIES") == "1"
    for j, a, series, offset in series_values(matrix, h):
        context = [b for b in matrix[j] if b.x <= a.x] + (matrix[j-1] if j else [])
        if foreign(context):
            continue
        number = number_value(matrix, j, a, offset, h)
        if not number or text[number[0]:number[1]] == "000000":
            continue
        # Серия из нулей — заглушка, как и в текстовых правилах. Переключатель нужен только для замера.
        if zero or not text[series[0]:series[1]].startswith("00"):
            yield span(*series, "ПАСПОРТ_СЕРИЯ")
        yield span(*number, "ПАСПОРТ_НОМЕР")
    for row in matrix:
        for a in row:
            # Подписи стоят перед значениями: «паспорт серия №, выдан 0000 000000».
            if "серия" in tokens(a.value) and not SERIES.search(a.value) and not foreign([a]):
                if (m := PAIR.search(a.value)) and m[2] != "000000":
                    if zero or not m[1].startswith("00"):
                        yield span(a.start+m.start(1), a.start+m.end(1), "ПАСПОРТ_СЕРИЯ")
                    yield span(a.start+m.start(2), a.start+m.end(2), "ПАСПОРТ_НОМЕР")


def authority(a, offset=0):
    """Название органа от начала значения до даты, кода или следующей подписи."""
    value = a.value[offset:]
    stop = identity.STOP.search(value)
    value = value[:stop.start()] if stop else value
    value = value.rstrip(" ,.;:-")
    # Слово органа ищем в начале значения: «Первомайский отдел», «ОВД района».
    if (not value[:1].isalpha() or not AUTHORITY.search(" ".join(value.split()[:4]))
            or len(value) > 120 or not (" " in value or value.isupper())):
        return None, False
    return (a.start+offset, a.start+offset+len(value)), stop is None


def place(a):
    """Перенос территориального уточнения на следующую строку поля."""
    if not PLACE.match(a.value):
        return
    stop = identity.STOP.search(a.value)
    value = (a.value[:stop.start()] if stop else a.value).rstrip(" ,.;:-")
    if len(value) > 2:
        return a.start, a.start+len(value)


def issuers(matrix, h):
    for j, row in enumerate(matrix):
        for i, a in enumerate(row):
            m = ISSUER.search(a.value)
            if not m:
                continue
            if m[0].casefold().startswith(("кем", "орган")):
                known = not foreign(b for b in row if b.x <= a.x)
            else:
                # Слово «выдан» без «кем» встречается у справок и дипломов: нужен паспорт рядом.
                known = not foreign([a]) and any(
                    document(set(tokens(b.value))) == "ПАСПОРТ" or SERIES.search(b.value)
                    for b in (a, *band(matrix, j, a, h, 2.)))
            if not known:
                continue
            first, anchor = a, a
            if a.value[m.end():].strip():
                part, open_end = authority(a, m.end())
            elif i+1 < len(row):
                first = row[i+1]
                part, open_end = authority(first)
            else:
                continue
            if not part:
                continue
            parts = [part]
            if open_end:
                k = row.index(first)+1
                # Значение в клетках по буквам OCR делит на несколько строк.
                if (k < len(row) and row[k].x-first.right < 2.5*h and WORDS.fullmatch(row[k].value)
                        and not ISSUER.search(row[k].value)):
                    parts.append(row[k].bounds)
                below = [b for r in matrix[j+1:j+4] for b in r
                         if .6*h < b.y-a.y <= 2.6*h and b.x < anchor.right and b.right > anchor.x]
                if below:
                    b = min(below, key=lambda b: b.y)
                    if abs(b.x-anchor.x) <= 1.6*h and (tail := place(b)):
                        parts.append(tail)
            for bounds in parts:
                yield span(*bounds, "ПАСПОРТ_КЕМ_ВЫДАН")


def packed(text, matrix, h):
    """Плотная ячейка таблицы: серия с номером, затем орган выдачи рядом или строкой ниже."""
    zero = os.getenv("PII_FORM_ZERO_SERIES") == "1"
    for j, row in enumerate(matrix):
        for a in row:
            m = PAIR.search(a.value)
            if not m or m.end() != len(a.value) or m[2] == "000000":
                continue
            near = [b for b in row if 0 <= b.x-a.right < 2.5*h]
            near += [b for r in matrix[j+1:j+3] for b in r
                     if .6*h < b.y-a.y <= 1.6*h and abs(b.x-a.x) < 1.2*h]
            for b in near:
                part, _ = authority(b)
                if part:
                    if zero or not m[1].startswith("00"):
                        yield span(a.start+m.start(1), a.start+m.end(1), "ПАСПОРТ_СЕРИЯ")
                    yield span(a.start+m.start(2), a.start+m.end(2), "ПАСПОРТ_НОМЕР")
                    yield span(*part, "ПАСПОРТ_КЕМ_ВЫДАН")
                    break


def labelled(matrix):
    """Ряд из подписи и значения. Тип не распространяем на соседние ряды."""
    for row in matrix:
        if len(row) != 2 or row[0].right >= row[1].x:
            continue
        label, value = row
        words = tokens(label.value)
        if semantic(label.value) == "ДАТА_РОЖДЕНИЯ":
            if classify("ДАТА_РОЖДЕНИЯ", value.value) == "ДАТА_РОЖДЕНИЯ":
                yield span(*value.bounds, "ДАТА_РОЖДЕНИЯ")
        elif words[:2] == ["место", "работы"] or semantic(label.value) == "ОРГАНИЗАЦИЯ":
            if m := QUOTED.match(value.value):
                yield span(value.start, value.start+m.end(), "ОРГАНИЗАЦИЯ")
            elif organizations.LEGAL.fullmatch(value.value):
                yield span(*value.bounds, "ОРГАНИЗАЦИЯ")


def employers(columns):
    """Столбец места работы в таблице бланка. Берём только название в кавычках или с формой."""
    for header, lines in columns:
        words = tokens(header)
        named = (set(words) & {"организация", "организации", "работодатель"}
                 or any(pair == ("место", "работы") for pair in zip(words, words[1:])))
        if not named and majority(a.value for a in lines) != "ОРГАНИЗАЦИЯ":
            # Без подписи нужен повторяющийся вид «сокращение и название в кавычках».
            short = sum(bool(SHORT.fullmatch(a.value)) for a in lines)
            if short < 2 or 2*short <= len(lines):
                continue
        for a in lines:
            if m := QUOTED.match(a.value):
                yield span(a.start, a.start+m.end(), "ОРГАНИЗАЦИЯ")
            elif organizations.LEGAL.fullmatch(a.value):
                yield span(*a.bounds, "ОРГАНИЗАЦИЯ")


JOB_WORDS = {"должность", "должности", "профессия", "профессии", "специальность", "специальности"}
PAY_WORDS = {"оклад", "оклада", "зарплата", "зарплаты"}
PAY = re.compile(r"заработн(?:ой|ая)плат|оплат[аы]труда")
JOB = re.compile(r"[^\W\d_]{3,}(?:[ -][^\W\d_]+){0,5}")


def staff_heading(header):
    """Подпись столбца должности; остальные распознанные подписи нужны для счёта столбцов шапки."""
    words = tokens(header)
    # Слово в узкой графе переносится без дефиса, поэтому сравниваем без пробелов.
    if PAY.search("".join(words)) or PAY_WORDS.intersection(words):
        return "ЗАРПЛАТА"
    if JOB_WORDS.intersection(words):
        return "ДОЛЖНОСТЬ"
    return semantic(header)


def fields(text, matrix, h, columns=()):
    seen = set()
    for found in (passports(text, matrix, h), issuers(matrix, h), packed(text, matrix, h), labelled(matrix),
                  employers(columns)):
        for s in found:
            if (s.start, s.end, s.type) not in seen:
                seen.add((s.start, s.end, s.type))
                yield s

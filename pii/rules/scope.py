"""Уточнение географии в пределах предложения и поля формы."""

import re
from dataclasses import replace

from pii.contracts import Page, Span
from pii.ner.geography import ADDRESS, CITY_FIELD, HOUSE, LOCATION, geography
from .identity import birth_places

# Внутри адреса сокращения и точки в числах не завершают предложение.
BREAK = re.compile(
    r"[;|!?\t\n]|,\s*(?=\w+(?: +\w+)? *[:=])|"
    r"(?<!\bг)(?<!\bул)(?<!\bд)(?<!\bкв)(?<!\bобл)(?<!\bпер)(?<!\bпр)(?<!\bпос)"
    r"(?<!\bмкр)(?<!\bмкр-н)(?<!\bмикр)(?<!\bр-н)"
    r"(?<!\bпросп)(?<!\bнаб)(?<!\bпл)(?<!\bпр-д)(?<!\bвл)(?<!\bлит)(?<!\bAve)(?<!\bBlvd)"
    r"(?<!\bбул)(?<!\bш)(?<!\bалл)(?<!\bстр)(?<!\bкорп)(?<!\bк)(?<!\bSt)(?<!\bRd)\.(?=\s)", re.I)
MOTION = re.compile(r"\b(?:вернул(?:ся|ась|ись)|возвраща\w*|перееха(?:л[аи]?|ть)|"
                    r"приеха(?:л[аи]?|ть)|уеха(?:л[аи]?|ть)|выезжа\w*) +(?:в|из|до|через) +$", re.I)
ROOM = re.compile(r"\b(?:кабинет|аудитория|зал|офис|room) *[№#]? *$", re.I)
HOUSE_PART = re.compile(r"(?:д|кв|корп|к|стр|ст|лит|вл)\.? *\d", re.I)
HOUSE_FIELD = re.compile(r"\b(?:дом|квартира)(?: и квартира)?\s*[:=]\s*$", re.I)
FORM_CAPTION = re.compile(
    r"\b(?:фио|ф\.[ \t]*и\.[ \t]*о)\b\.?|"
    r"\bпол\b(?=[ \t]*[:=]|[ \t]*(?:\r?\n[ \t]*)?(?:[мж](?!\.)|мужской|женский)\b)", re.I)


def without_captions(text, spans):
    """Отбрасываем и целую подпись, и ложные инициалы внутри неё."""
    ends = {i: m.end() for m in FORM_CAPTION.finditer(text) for i in range(*m.span())}
    return (s for s in spans if s.end > ends.get(s.start, 0))


def contextualize(text, spans):
    """Уточняем тип по соседним словам до разрешения пересечений в pipeline.resolve."""
    names = {s.end for s in spans if s.type in {"ИМЯ", "ФАМИЛИЯ", "ОТЧЕСТВО"}}
    if names:
        for a, b in birth_places(text, person_ends=names):
            yield Span(a, b, "МЕСТО_РОЖДЕНИЯ", .99, "label")
    streets = {i for s in spans if s.type == "УЛИЦА" for i in (s.start, s.end-1)}
    for s in geography(text, spans):
        if s.type in {"ГОРОД", "ДОМ_КВАРТИРА"}:
            left = BREAK.split(text[max(0, s.start-90):s.start])[-1]
            right = BREAK.split(text[s.end:s.end+90], 1)[0]
            value = text[s.start:s.end]
            if s.type == "ДОМ_КВАРТИРА":
                # В номер помещения модель иногда включает само слово «кабинет».
                prefix = re.split(r"\d", value, 1)[0]
                if ROOM.search(left + prefix):
                    continue
            address = (ADDRESS.search(left) or ADDRESS.search(right)
                       or any(i in streets for i in range(s.start-len(left), s.end+len(right))))
            if not address:
                if s.type == "ДОМ_КВАРТИРА":
                    # Голый номер может продолжать строку улицы в многострочном адресе.
                    numeric = re.match(r"[№# ]*\d", value)
                    standalone = not left.strip(" ,№#") or left.rstrip().endswith(",")
                    if not (HOUSE.search(value) or HOUSE_PART.match(value) or HOUSE_FIELD.search(left)
                            or (numeric and standalone)):
                        continue
                elif not CITY_FIELD.search(text[max(0, s.start-60):s.start]) and (
                        LOCATION.search(left) or (len(left.split()) <= 4 and MOTION.search(left))
                        or (re.match(r"г\.", value, re.I) and re.search(r"\b(?:в|из|до|под|через) +$", left, re.I))):
                    s = replace(s, type="МЕСТОПОЛОЖЕНИЕ")
        yield s


UNIT = re.compile(
    r"(?:(?:жилое|нежилое) +)?(?:пом(?:ещ(?:ение)?)?|комн(?:ата)?|апартаменты?|кв|кварт(?:ира)?|"
    r"корп(?:ус)?|строен(?:ие)?|влад(?:ение)?|здание|литера?|дом|apt|apartment|flat|unit|building)"
    r"\.?\s*[№#]?\s*\d", re.I)
NOT_ADDRESS = re.compile(
    r"\b(?:каб(?:инет)?|ауд(?:итория)?|офис|зал|room|office|заказ\w*|сч[её]т\w*|"
    r"заявк\w*|договор\w*|оплат\w*|плат[её]ж\w*|цен[аы]|стоимость|аренд\w*|"
    r"руб\w*|тыс|rub|usd|eur)\b|[₽$€]", re.I)


def _continues_house(page: Page, span: Span, selected: list[Span]) -> bool:
    text, glyphs = page.text, page.glyphs
    a, b = span.start, span.end
    unit = UNIT.match(text[a:b])
    if not unit or "\n" in text[a:b]:
        return False
    start = text.rfind("\n", 0, a) + 1
    if not start or text[start:a].strip(" ,"):
        return False
    # После номера не должно идти пояснение товара, урока или другого объекта.
    stop = text.find("\n", b)
    rest = text[b:stop] if stop >= 0 else text[b:]
    if rest.strip(" \t\r.,;") or re.search(r"[^\W\d_]{3,}", text[a+unit.end():b]):
        return False
    if NOT_ADDRESS.search(text[start:b]):
        return False

    # Требуются две уже принятые части верхней строки. Не переносим подпись между ячейками.
    street = max((s for s in selected if s.type == "УЛИЦА" and a-90 <= s.start < s.end < start),
                 key=lambda s: s.end, default=None)
    if not street:
        return False
    end = text.index("\n", street.end, start)
    tail = text[street.end:end]
    if re.search(r"[;|\t!?]", tail) or NOT_ADDRESS.search(tail):
        return False
    if not any(s.type == "ДОМ_КВАРТИРА" and street.end <= s.start < s.end <= end
               and re.search(r"\d", text[s.start:s.end]) for s in selected):
        return False
    if any((lo < end and street.start < hi) or (lo < b and a < hi)
           for _, parts in (getattr(text, "cells", None) or ()) for lo, hi in parts):
        return False

    reading = getattr(text, "reading_glyphs", None)

    def _box(idx: int):
        if reading is not None and idx < len(reading) and reading[idx] is not None:
            return reading[idx]
        return glyphs[idx].bbox

    prev_i = next((i for i in range(street.start, street.end) if glyphs[i]), None)
    cur_i = next((i for i in range(a, b) if glyphs[i]), None)
    if prev_i is None or cur_i is None:
        return False
    prev, cur = glyphs[prev_i], glyphs[cur_i]
    if prev.block_id != cur.block_id or cur.line_id <= prev.line_id:
        return False
    x, y, _, y2 = _box(prev_i)
    u, v, _, v2 = _box(cur_i)
    height = max(y2-y, v2-v)
    if abs(x-u) > 2*height or not .4*height <= v-y <= 2*height:
        return False
    # Строки соседней колонки могут читаться между двумя строками адреса.
    if re.search(r"\n[ \t]*\n", text[end:start]):
        return False
    edge = max(_box(i)[2] for i in range(street.start, end) if glyphs[i])
    return not any(glyphs[i] and _box(i)[0] < edge and _box(i)[2] > min(x, u)
                   for i in range(end+1, start-1))


def extend_address(page: Page, raw: list[Span], selected: list[Span]) -> list[Span]:
    """Восстанавливает отсеянный фрагмент, не вытесняя готовый ответ."""
    if "\n" not in page.text or not any(s.type == "УЛИЦА" for s in selected):
        return selected
    options = [s for s in raw if s.type == "ДОМ_КВАРТИРА" and _continues_house(page, s, selected)]
    if not options:
        return selected
    kept = list(selected)
    for candidate in sorted(options, key=lambda s: (-s.confidence, s.start, -s.end, s.source)):
        if not any(s.start < candidate.end and candidate.start < s.end for s in kept):
            kept.append(candidate)
    return sorted(kept, key=lambda s: s.start)

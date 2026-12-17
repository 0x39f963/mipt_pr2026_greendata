"""Узкий повторный запрос к уже загруженному ruBERT для незанятых чисел."""

from dataclasses import dataclass
import re

from pii.contracts import Span
from pii.rules.core import NORMALIZE, OTHER as OTHER_FIELD
from pii.rules.finance import inn, snils

# Проверяем только целые последовательности цифр. Структурные поля идут отдельным путем.
NUMBER = re.compile(r"(?<![\w.,+/-])[0-9]{10,12}(?!\w|[.,+/-]\d|/\w)")
OTHER = re.compile(
    r"\b(?:заказ\w*|заявк\w*|накладн\w*|товар\w*|артикул\w*|телефон\w*|"
    r"штрихкод\w*|договор\w*|идентификатор\w*|сч[её]т\w*|тел|моб\w*|посылк\w*|трек\w*|id|sku)\b(?: *\([^()]{1,30}\))?[ \t|.:№#=-]*$", re.I,
)


@dataclass(frozen=True)
class Window:
    document: int
    start: int
    end: int
    label: str
    kind: str
    offset: int
    text: str


def windows(texts, found, *, radius=100, limit=4):
    """Сохраняем координаты исходного числа, не передаем модели обрезанный номер."""
    if not 0 < radius <= 160 or limit < 1:
        raise ValueError("Проверьте радиус контекста и число запросов")
    for doc, (text, spans) in enumerate(zip(texts, found, strict=True)):
        count = 0
        normalized = text.translate(NORMALIZE)
        for match in NUMBER.finditer(normalized):
            a, b = match.span()
            if any(s.start < b and a < s.end for s in spans):
                continue
            left = normalized[max(0, a-96):a]
            right = normalized[b:b+20]
            # Подпись может стоять слева от разделителя. Пустая ячейка обрывает связь.
            cells = re.split(r"[;|\t]", re.split(r"[\r\n]", left)[-1])
            caption = cells[-1]
            if len(cells) > 1 and not caption.strip(" .:№#=-"):
                caption = cells[-2].rstrip()
            if OTHER.search(caption) or OTHER_FIELD.search(caption):
                continue
            # Не выделяем часть телефона, дроби или более длинного составного номера.
            if (re.search(r"[+\d][ /.-]*\Z", left)
                    or re.match(r"[ /.-]*\d", right)):
                continue
            digits = list(map(int, match[0]))
            if len(set(digits)) == 1:
                continue
            if len(digits) == 11:
                if not snils(digits):
                    continue
                label, kind = "SNILS", "СНИЛС"
            else:
                if not inn(digits):
                    continue
                label = "INN"
                kind = "ИНН_ЮЛ" if len(digits) == 10 else "ИНН_ФЛ"
            # Берем только текущую строку, чтобы не перенести подпись чужой записи.
            left_part = re.split(r"[\r\n]", text[max(0, a-radius):a])[-1]
            right_part = re.split(r"[\r\n]", text[b:b+radius], 1)[0]
            start = a - len(left_part)
            yield Window(doc, a, b, label, kind, start, text[start:b+len(right_part)])
            count += 1
            if count >= limit:
                break


def confirm(window, offsets, labels, threshold):
    """Каждый фрагмент числа должен поддерживать один тип. Пробелы в покрытии запрещены."""
    a, b = window.start - window.offset, window.end - window.offset
    pos = a
    scores = []
    # Токенизатор возвращает непаддированные смещения, модель дополняет пакет.
    if len(labels) < len(offsets):
        raise ValueError("Не хватает выходов модели")
    for (lo, hi), (tag, score) in zip(offsets, labels[:len(offsets)], strict=True):
        if lo >= b or hi <= a:
            continue
        if lo != pos or hi > b or tag != ("I-" if scores else "B-") + window.label:
            return None
        if not threshold <= score <= 1:
            return None
        pos = hi
        scores.append(score)
    if pos != b or not scores:
        return None
    return Span(window.start, window.end, window.kind, min(scores), "rubert:crop")


def supplement_numbers(bert, texts, found, *, threshold=0.70, radius=100, limit=4):
    """Оцениваем кандидаты пакетно, без повторной загрузки весов. Возвращаем только добавки."""
    if not 0 < threshold <= 1:
        raise ValueError("Порог вне (0, 1]")
    jobs = list(windows(texts, found, radius=radius, limit=limit))
    extra = [[] for _ in texts]
    for i in range(0, len(jobs), bert.batch_size):
        batch = jobs[i:i+bert.batch_size]
        encoded = bert.tokenizer([w.text for w in batch], return_offsets_mapping=True,
                                 truncation=True, max_length=512)
        offsets = encoded.pop("offset_mapping")
        rows = [{k: v[j] for k, v in encoded.items()} for j in range(len(batch))]
        labels = bert._predict(rows)
        for w, spans, predictions in zip(batch, offsets, labels, strict=True):
            match = confirm(w, spans, predictions, threshold)
            if match:
                extra[w.document].append(match)
    return extra, len(jobs)

"""Поиск названия по роли банка и локальному справочнику. Имена не входят в код."""
import json
import re

from pii.rules.cells import empty
from pii.rules.core import NORMALIZE

_WORD = re.compile(r"[a-zа-яё0-9]+", re.I)
_GAP = re.compile(r"""[ \t"«»()\-–—.,/]{1,6}""")
_ROLE = re.compile(
    r"\b(?:банк(?:а|ом|у|е)?|кредитн(?:ая|ой|ую) организаци[яию]|кб|акб)"
    r"(?:[ -]+(?:отправител[ья]|получател[ья]|плательщи(?:к|ка)|эквайер[а]?|эмитент[а]?|"
    r"""партн[её]р[а]?|бенефициара|корреспондент[а]?))?\b[ \t:=«“"]{0,10}\Z""", re.I)
_DENY = re.compile(
    r'\b(?:не|нет|отмена|ооо|фонд\w*|магазин\w*|компани\w*|фирм\w*|издательств\w*|поставщик\w*|'
    r'подрядчик\w*|кооператив\w*|ателье|завод\w*|отел\w*|центр\w*)[\s:«"(]{0,7}$', re.I)
_CONTEXT = re.compile(r'\b(?:обслуживается в|откры\w+ сч[её]т в)[ \t:«“"()—-]{0,8}\Z', re.I)
_STOP = set(("РФ РФС ПАО АО КБ ЦФА БИК КПП СМИ ИНН ЦБ СНГ СБП ООО ЕАЭС ЕС США НЕ НЕТ "
             "ОТСУТСТВУЕТ NONE NULL SWIFT IBAN ОГРН СНИЛС МАГАЗИН").split())


def _key(word):
    return word.casefold().replace("ё", "е")


def load(path):
    """Словарь префиксов строим один раз. None отмечает законченное название."""
    root = {}
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            item = json.loads(line)
            for name in [item["short"], item["name"], *item["variants"]]:
                words = _WORD.findall(name)
                if sum(map(len, words)) < 2:
                    continue
                node = root
                for word in words:
                    node = node.setdefault(_key(word), {})
                node[None] = True
    if not root:
        raise ValueError("Пустой реестр банков")
    return root


def find(text, root):
    """Проверяем левое окружение даже при совпадении с коротким именем."""
    text = text.translate(NORMALIZE)
    words = list(_WORD.finditer(text))
    for pos, first in enumerate(words):
        node, end = root, None
        for j in range(pos, len(words)):
            word = words[j]
            if j > pos and not _GAP.fullmatch(text[words[j-1].end():word.start()]):
                break
            node = node.get(_key(word[0]))
            if node is None:
                break
            if None in node:
                end = word.end()
        if end is None:
            continue
        a = first.start()
        left = text[max(0, a-65):a]
        value = text[a:end]
        if _DENY.search(left) or empty(value) or any(w.upper() in _STOP for w in _WORD.findall(value)):
            continue
        # Кавычки и регистр не подтверждают существование банка. Для любой роли
        # проверяем название по тому же реестру, включая короткие варианты.
        if _ROLE.search(left) or _CONTEXT.search(left) or re.search(r"банк(?:а|ом|у|е)?\b", value, re.I):
            yield a, end, "БАНК"

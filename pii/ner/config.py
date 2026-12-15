"""Пороги и перевод меток моделей в классы GreenData. У ruBERT две метки местоположения."""

RUBERT_THRESHOLD = 0.30
RUBERT_LABELS = {
    "FIRST_NAME": "ИМЯ",
    "LAST_NAME": "ФАМИЛИЯ",
    "MIDDLE_NAME": "ОТЧЕСТВО",
    "CITY": "ГОРОД",
    "STREET": "УЛИЦА",
    "HOUSE": "ДОМ_КВАРТИРА",
    "COUNTRY": "СТРАНА",
    "REGION": "МЕСТОПОЛОЖЕНИЕ",
    "DISTRICT": "МЕСТОПОЛОЖЕНИЕ",
}

GLINER_THRESHOLD = 0.95
# Запрашиваем шесть типов. Два отключаются после поиска в predict.SKIP_FROM_GLINER.
GLINER_LABELS = {
    "company": "ОРГАНИЗАЦИЯ",
    "bank": "БАНК",
    "job title": "ДОЛЖНОСТЬ",
    "industry": "ОТРАСЛЬ",
    "place of birth": "МЕСТО_РОЖДЕНИЯ",
    "salary": "ЗАРПЛАТА",
}

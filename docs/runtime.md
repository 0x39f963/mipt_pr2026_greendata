# Инструкция по запуску текстового конвейера и опциональных модулей

## 1. Текстовая цепочка `pii/text_pipeline.py`

Для текстов (пакетный запуск `predict.py` и функция `predict_text` из `pii/__init__.py`) используется `TextPipeline`. Страницы PDF и изображения идут по отдельному пути `pipeline.detect_page`.

Метод `TextPipeline.detect_many` обрабатывает каждый пакет в четыре шага.
1. Базовый слой из `predict.build_detectors()`: правила (`RuleDetector`), `RubertDetector` (`rubert-base-pii-ner`) и `GlinerDetector` (`gliner-guard-omni`, без `ОТРАСЛЬ` и `МЕСТО_РОЖДЕНИЯ`), затем сведение `pipeline._finalize`.
2. Дополнительный проход по копии оболочки `GlinerDetector` с порогом `0.85` (веса общие, на страницах сохраняется прежний порог Guard): добираются `ОТРАСЛЬ` (`>= 0.85`) и `ДОЛЖНОСТЬ` (`[0.85, 0.95)`) через `guard_pass.allow_industry` и `guard_pass.allow_job`, затем повторное сведение `pipeline._finalize`.
3. Функция `take` добавляет поля на свободные позиции. Для этого используются следующие проверки.
   - правила `finance_pass` и повторный проход `ruBERT` по числовым окнам (`number_pass`);
   - модули `card_context`, `international_context`, `login_context`, `password_context` (при заданной `PII_NYM` получают подтверждения модели `Nym` по своим окнам).
4. При заданной `PII_CONTEXT` добавляются фрагменты линейного классификатора `experiments/r18_context.py` с порогом `0.80` на свободные позиции; типы `ЗАРПЛАТА` и `КАРТА_СРОК` на этом шаге исключены.

## 2. Переменные окружения и опциональные модели

| Переменная | Назначение | Поведение по умолчанию |
|---|---|---|
| `PII_MODELS` | Каталог базовых локальных весов | Папка `models` рядом с `predict.py` |
| `PII_OCR` | Размер локальной OCR-модели (`PageReader`) | `small` |
| `PII_NYM` | Каталог локальной модели `Nym` (`pii/ner/nym.py`) | Не задана, шаг отключен |
| `PII_CONTEXT` | Путь к файлу весов `.npz` контекстного классификатора | Не задана, шаг отключен |

Особенности `PII_NYM` (`pii/ner/nym.py`):
- Загружает `tokenizer.json` через `PreTrainedTokenizerFast` и `safetensors` (`local_files_only=True`, `use_safetensors=True`, `trust_remote_code=False`).
- Всегда работает на CPU, оставляя видеопамять основным моделям и OCR.
- Обрабатывает короткие неоднозначные окна пакетами по 4 с порогом `0.5` для меток `PAYMENT` (`КАРТА_PAN`, `КАРТА_CVV`, `IBAN`, `SWIFT`) и `ACCESS` (`ЛОГИН`, `ПАРОЛЬ`).

## 3. Обучение контекстной модели (`tools/train_context.py`)

```bash
python tools/train_context.py --train "$HOME/greendata/train.jsonl" --out "$HOME/greendata/context.npz"
```

- `--train` (обязательный): JSONL-файл обучающей выборки без проверочных меток; уникальные `id`, непересекающиеся `start`/`end`, типы из `pii/labels.py`.
- `--out` (обязательный): новый файл `.npz` вне Git (режим `xb`, существующий файл не перезаписывается).
- Классификатор сохраняется в сжатый `.npz` без `pickle` и без исходных текстов; при загрузке используется `allow_pickle=False`.

Минимальный вымышленный пример строки формата JSONL (одной строки для обучения недостаточно - требуется полноценная обучающая выборка с многоклассовой разметкой нескольких разных типов сущностей из `pii/labels.py`):

```json
{"id": "demo-1", "text": "Город: Тверь, должность: инженер", "entities": [{"start": 7, "end": 12, "type": "ГОРОД"}, {"start": 25, "end": 32, "type": "ДОЛЖНОСТЬ"}]}
```

## 4. Запуск CLI `predict.py`

Запуск с включенными `PII_NYM` и `PII_CONTEXT`:

```bash
PII_MODELS="$HOME/greendata/models" PII_NYM="$HOME/greendata/nym" PII_CONTEXT="$HOME/greendata/context.npz" \
HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 \
python predict.py --input "$HOME/greendata/in" --output "$HOME/greendata/out"
```

Проверка базового режима без опциональных моделей (принудительно на CPU добавьте `CUDA_VISIBLE_DEVICES=""`):

```bash
env -u PII_NYM -u PII_CONTEXT PII_MODELS="$HOME/greendata/models" \
HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 \
python predict.py --input "$HOME/greendata/in" --output "$HOME/greendata/out"
```

- Обязательные аргументы: `--input` и `--output`. На входе читаются `text_input.jsonl` (пакетами по 64) и `images/` (или `imgs/` с `.pdf`, `.png`, `.jpg`, `.jpeg`).
- На выходе всегда создаются `text_pred.jsonl` и `img_pred.jsonl`; при отсутствии изображений модули PDF и OCR не загружаются. При доступной CUDA базовые модели и OCR используют GPU, иначе CPU.

## 5. Работа без сети

Все веса читаются строго с диска без сторонних API и сетевых запросов. Храните модели и файлы `.npz` вне Git и не пишите вывод `predict_text` в журналы.


Для контекстного классификатора потребуются NumPy, SciPy и scikit-learn. Проверенные версии для обучения на CPU указаны в таблице.

| Пакет | Версия |
|---|---|
| NumPy | 2.5.5 |
| SciPy | 1.18.1 |
| scikit-learn | 1.10.0 |

Каталог `PII_NYM` содержит локальную копию `Wismut/nym-pii-multilingual`, ревизия `0ed0242d67a30ca6a83e5f118506ff1e1daf83ca`. Для нее нужны config.json, tokenizer.json и model.safetensors. Загрузчик основных весов ее не устанавливает. Без переменных `PII_NYM` и `PII_CONTEXT` остаются базовые модели, правила и дополнительные проверки текста с уже загруженными моделями. Это другой режим, его метрики сравнивайте отдельно.

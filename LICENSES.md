# Реестр лицензий поставки (Кейс 2 GreenData)

Дата актуализации: 2026-12-19 (профиль `release` = `candidate + combined + pan_guard2`).

> **Важно:** по переписке с заказчиком от 2026-12-18 явно допущены `MPL-2.0` и `CC BY-SA 3.0` (для данных). Явного письменного ответа по `LGPL-2.1`/`LGPL-3.0` (вложенным в `shapely`, `setuptools`, `opencv-python-headless`) и `NVIDIA Proprietary` (в колёсах CUDA для PyTorch/ORT) нет — все такие позиции выделены в разделе 4.

## 0. Собственный код решения

Код решения в этом хранилище (каталоги `pii/`, `experiments/`, `tools/`, `tests/`, файл `predict.py` и другие собственные файлы) распространяется по лицензии MIT, правообладатель Команда GreenData, МФТИ, 2026. Текст лицензии: [LICENSE](LICENSE). Собственные файлы данных в `assets/` описаны в разделе 2.

## 1. Публичные модели (6 моделей, скачиваются при сборке из Hugging Face)

| Модель | Ревизия (commit SHA) | Лицензия | Базовая модель | Размер (МБ) | Статус |
|---|---|---|---|---:|---|
| `redmadrobot-rnd/rubert-base-pii-ner` | `c802e8cd26f85d1cf920973ea6f83965a0618d63` | Apache-2.0 (`LICENSE` в репо) | `ai-forever/ruBert-base` (Apache-2.0) | 714.76 | Permissive OK |
| `hivetrace/gliner-guard-omni` | `763f8aa9a7714dd2c3264f3751acdd5d854c5ac4` | Apache-2.0 (в `README.md`) | `fastino/gliner2-multi-v1` (Apache-2.0) | 1244.46 | Permissive OK (нет отдельного файла `LICENSE`, сохранена карточка) |
| `PaddlePaddle/PP-OCRv6_small_det_onnx` | `28fe5895c24fd108c19eb3e8479f4ab385fbfc62` | Apache-2.0 (в `README.md`) | PaddleOCR PP-OCRv6 | 10.13 | Permissive OK (нет отдельного файла `LICENSE`, сохранена карточка) |
| `metrika-labs/PP-OCRv6_small_rec_cyrillic_onnx` | `6d6bc99a3d58f66b029f5f7bc2533c5af432e387` | Apache-2.0 (`LICENSE` + `NOTICE` в репо) | PaddleOCR PP-OCRv6 | 12.54 | Permissive OK (`NOTICE` перенесён в корневой `NOTICE`) |
| `Wismut/nym-pii-multilingual` | `0ed0242d67a30ca6a83e5f118506ff1e1daf83ca` | MIT (в `README.md`) | `jhu-clsp/mmBERT-base` (Apache-2.0) | 1245.79 | Permissive OK (нет отдельного файла `LICENSE`, проверить происхождение `nym-pii-multilingual-data`) |
| `fastino/gliner2-privacy-filter-PII-multi` | `bb79244e189b0b5ae62b0abe00922b5931800864` | Apache-2.0 (в `README.md`) | `fastino/GLiNER2` (Apache-2.0) | 1244.45 | Permissive OK (обучена на synthetic; нет отдельного файла `LICENSE`) |

## 2. Собственные файлы команды (5 ресурсов в `assets/`)

| Файл | SHA-256 | Содержание | Происхождение и статус прав |
|---|---|---|---|
| `context.npz` | `5c0e82da9fe81d3f0da6cfb49df3f217c017f713393083e10c4061405513cba8` | Числовые веса `SGDClassifier` (без `pickle` и без текстов) | Обучен командой; права на передачу подтверждает владелец (проверить лицензии обучающего сплита) |
| `industry.npz` | `56e2048d447419eb2bb522de31c5c22ddd90719e1ab51717806dc143f39a68e8` | Числовые веса бинарного классификатора `ОТРАСЛЬ` (без `pickle`) | Обучен командой; права на передачу подтверждает владелец |
| `banks.jsonl` | `50dcfb0bdfd93a5022053fb2391a352d04fcdf8e726eb1a8ea26b9245661f830` | Справочник наименований банков | Сформирован командой; подтвердить открытый источник и права на передачу |
| `captions.json` | `063349cfb039bd39531e4a8ac1730b2e7250a7698cbe97f83a174f00ebec4ba3` | Словарь подписей полей | Извлечён командой из обучающего сплита; проверить отсутствие ПДн |
| `expiry.json` | `56bfbc93d269f3673304f0f5340101515c999835e588254bb845c6f9b8fec301` | Коэффициенты логистической регрессии для `КАРТА_СРОК` | Обучен командой; числовые коэффициенты без текстов |

Откуда обучены три файла. `industry.npz`, `captions.json` и `expiry.json` получены на рабочей части обучающего набора команды (4 297 из 5 421 документа; документы разделены по группам, чтобы одна группа не попадала в обе части). В этом наборе нет документов с запретом на обучение. Основание: скрипты подготовки и обучения и их журналы, совпадение сумм полученных файлов. Отдельного сопоставления по каждому документу не делалось.

Еще один собственный файл лежит не в `assets/`, а рядом с кодом правила: `experiments/accepted_rules/b34/model.npz` (6 349 байт, SHA-256 `1a09f4a8f7606f233bfc2cd1042ec2968027e51a06a422b9c3dfb43c4149c3d5`). Внутри числовые веса малой логистической регрессии для типа `ОТРАСЛЬ`, нормировка признаков, порог и словарь из 167 отраслевых сочетаний; текстов документов нет. Обучен командой на 5 695 документах одной папки обучающей части, у всех есть разрешение на обучение. Сумма файла проверяется тестами и при сборке.

## 3. Зависимости Python (`requirements.txt`, 71 пакет, CPython 3.12 Linux x86_64)

### 3.1. Permissive (MIT / Apache-2.0 / BSD / PSF / CNRI) — 51 пакет

| Группа | Кол-во | Пакеты и версии |
|---|---:|---|
| MIT | 15 | `annotated-types==0.8.0`, `charset-normalizer==3.5.3`, `colorlog==6.12.0`, `filelock==4.6.0`, `narwhals==2.31.0`, `onnxruntime-gpu==1.32.0`*, `pyclipper==1.4.0`, `pydantic==2.14.4`, `pydantic-core==2.50.5`, `pyyaml==6.0.4`, `setuptools==80.10.2`*, `six==1.17.0`, `triton==3.9.0`*, `typing-inspection==0.4.5`, `urllib3==2.8.0` |
| Apache-2.0 | 13 | `accelerate==1.16.0`, `cuda-pathfinder==1.9.1`, `flatbuffers==26.12.11`, `gliner2==2.2.0`, `hf-xet==1.8.2`, `huggingface-hub==0.36.2`, `opencv-python-headless==5.1.0.95`*, `peft==0.22.0`, `rapidocr==3.10.1`*, `requests==2.34.2`, `safetensors==0.8.0`, `tokenizers==0.22.2`, `transformers==4.57.6` |
| BSD-2/3-Clause | 16 | `cloudpickle==3.1.3`, `fsspec==2026.9.0`, `idna==3.22`, `jinja2==3.1.6`, `joblib==1.6.0`, `markupsafe==3.0.4`, `mpmath==1.3.0`, `networkx==3.7`, `omegaconf==2.4.0`, `protobuf==7.37.0`, `psutil==7.2.2`, `scikit-learn==1.10.0`, `scipy==1.18.1`, `shapely==2.2.0`*, `sympy==1.14.0`, `threadpoolctl==3.8.0` |
| Составные permissive | 7 | `numpy==2.5.5` (BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0), `packaging==26.4` (Apache-2.0 OR BSD-2-Clause), `pillow==13.0.0` (MIT-CMU + FreeType), `pypdfium2==5.15.2` (BSD-3-Clause / Apache-2.0 + PDFium third-party), `regex==2026.12.10` (Apache-2.0 AND CNRI-Python), `torch==2.15.0` (Apache-2.0 + LLVM-exception + BSD/MIT/Zlib/ISC/BSL), `typing-extensions==4.16.0` (PSF-2.0) |

\* Пакеты со звёздочкой имеют встроенные компоненты с дополнительными условиями (см. раздел 4).

### 3.2. MPL-2.0 (явно разрешена организатором 2026-12-18) — 2 пакета

| Пакет | Лицензия | Примечание |
|---|---|---|
| `certifi==2026.11.20` | MPL-2.0 | Обязательная зависимость `requests` |
| `tqdm==4.70.1` | MPL-2.0 AND MIT | Обязательная зависимость `transformers`, `huggingface-hub`, `gliner2`, `peft`, `rapidocr` |

### 3.3. GPU-рантайм NVIDIA (обязательные зависимости `torch==2.15.0` и `onnxruntime-gpu==1.32.0`) — 18 пакетов

`cuda-bindings==13.2.0`, `cuda-toolkit==13.2.2` (метапакет), `nvidia-cublas==13.4.1.3`, `nvidia-cuda-cccl==13.3.5.0.6`, `nvidia-cuda-cupti==13.2.86`, `nvidia-cuda-nvrtc==13.2.86`, `nvidia-cuda-runtime==13.2.86`, `nvidia-cudnn-cu13==9.26.0.51`, `nvidia-cufft==12.2.0.57`, `nvidia-cufile==1.17.1.22`, `nvidia-curand==10.4.5.76`, `nvidia-cusolver==12.2.0.11`, `nvidia-cusparse==12.7.10.12`, `nvidia-cusparselt-cu13==0.8.1`, `nvidia-nccl-cu13==2.30.7`, `nvidia-nvjitlink==13.2.86`, `nvidia-nvshmem-cu13==3.7.2`, `nvidia-nvtx==13.2.86` (плюс NVIDIA-бинарники внутри `triton==3.9.0`). Стандартные runtime-зависимости PyTorch/ONNX Runtime для запуска на RTX 4090 организатора.

## 4. Открытые лицензионные риски и неясности (требуют фиксации перед финальной сдачей)

1. **`shapely==2.2.0` -> `libgeos` / `libgeos_c` (LGPL-2.1):** зависимость `rapidocr==3.10.1`. В коде `rapidocr` используется только вычисление площади/периметра полигона (`DBPostProcess.unclip`), однако удаление `shapely` требует пересборки/патча `rapidocr`.
2. **`setuptools==80.10.2` -> `autocommand` (LGPL-3.0):** обязательная зависимость `torch==2.15.0` (используется в `torch.utils.cpp_extension`).
3. **`opencv-python-headless==5.1.0.95` -> FFmpeg (LGPL-2.1), Intel IPP, OpenBLAS (`libgfortran`/`libquadmath`):** видеокодеки в пайплайне не вызываются, но слинкованы в стандартном PyPI-колесе OpenCV.
4. **Встроенные ONNX в `rapidocr==3.10.1`:** колесо содержит ~31.7 МБ дефолтных весов `PP-OCR`, которые **не используются** (в `pii/pages/ocr.py` заданы явные пути к проверенным `PP-OCRv6_small_*_onnx`, а `use_cls=False`).
5. **NVIDIA CUDA EULA:** колёса `nvidia-*` и бинарники NVIDIA внутри `triton==3.9.0` устанавливаются при сборке с PyPI для работы на RTX 4090.
6. **Базовый образ `python:3.12.12-slim`:** системные пакеты Debian (`glibc` LGPL-2.1, `bash`/`coreutils` GPL-3.0 и др.) относятся к базовой ОС контейнера, а не к коду решения.
7. **Библиотеки времени выполнения компилятора внутри колес:** `scipy`, `numpy` и `opencv-python-headless` содержат `libgfortran` (GPL-3.0 с исключением GCC Runtime Library Exception) и `libquadmath` (LGPL-2.1), `scikit-learn` содержит `libgomp` (GPL-3.0 с тем же исключением). Это стандартные колеса PyPI, библиотеки не изменяются и используются только при запуске.

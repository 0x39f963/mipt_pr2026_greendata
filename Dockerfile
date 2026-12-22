FROM python:3.12.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore

WORKDIR /app

# Значения по умолчанию обеспечивают стандартную сборку организатора `docker build -t team .` без параметров.
ARG PIP_INDEX_URL=https://pypi.org/simple
ARG MODELS_URL=https://huggingface.co

# 1. Установка зафиксированных колёс с проверкой SHA-256 (CPython 3.12, Linux x86_64).
COPY requirements.txt ./
RUN python -m pip install --index-url "$PIP_INDEX_URL" --only-binary=:all: \
    --require-hashes --no-compile -r requirements.txt

# 2. Регистрация разделяемых библиотек CUDA из колёс NVIDIA для ONNX Runtime GPU.
RUN conf=/etc/ld.so.conf.d/nvidia-wheels.conf && \
    find /usr/local/lib/python3.12/site-packages/nvidia \
        \( -name '*.so' -o -name '*.so.*' \) -printf '%h\n' > "$conf" && \
    test -s "$conf" && sort -u -o "$conf" "$conf" && ldconfig

# 3. Загрузка 6 публичных моделей по зафиксированным ревизиям с проверкой SHA-256 каждого файла.
COPY tools/fetch_models.py tools/models.json tools/assets.sha256 tools/
RUN MODELS_URL="$MODELS_URL" python tools/fetch_models.py /app/models

# 4. Копирование 5 собственных артефактов профиля release с проверкой SHA-256 без сети.
COPY assets/context.npz assets/industry.npz assets/banks.jsonl assets/captions.json assets/expiry.json /app/models/
RUN --network=none cd /app/models && sha256sum -c --quiet /app/tools/assets.sha256

# 5. Копирование кода решения и документации лицензий.
COPY pii/ pii/
COPY experiments/ experiments/
COPY predict.py README.md LICENSE NOTICE LICENSES.md ./

# 6. Режим поставки задан внутри образа: профиль release, состав правил PII_B34_ALL (без 6 снятых модулей,
#    с правилами COOKIE, ЗАРПЛАТА и ОТРАСЛЬ группы b34), S1 включен, M1 выключен. Сеть и телеметрия отключены.
ENV PII_PROFILE=release \
    PII_MODELS=/app/models \
    PII_OCR=small \
    HF_HUB_OFFLINE=1 \
    TRANSFORMERS_OFFLINE=1 \
    HF_DATASETS_OFFLINE=1 \
    HF_HUB_DISABLE_TELEMETRY=1 \
    ORT_DISABLE_TELEMETRY=1 \
    TOKENIZERS_PARALLELISM=false
ENV PII_B34_ALL=1 \
    PII_FASTINO_PREFILTER=1 \
    PII_FASTINO_GPU=1 \
    PII_GUARD_SINGLE_PASS=1
# Добавления на страницах (расширенный список из 19 типов вместо строгих трёх), поля анкет и шапки таблиц бланков,
# значения с подменой знаков OCR, уточнение ОГРН и столбец должности, выравнивание малого наклона страницы.
ENV PII_PAGE_ADD=1 \
    PII_PAGE_ADD_WIDE=1 \
    PII_TABLE_FORM=1 \
    PII_OCR_REPAIR=1 \
    PII_PAGE_FIX=1 \
    PII_DESKEW=1 \
    PII_DESKEW_MIN_DEG=3.0 \
    PII_DESKEW_MAX_DEG=22.5 \
    PII_DESKEW_SEARCH_DEG=27.0
# Рамки строк из OCR на 2 % выше и ниже (символы текстового слоя PDF не трогаются).
ENV PII_OCR_BOX_PAD=0.02,0.02

# 7. Контрольные проверки внутри образа без сети: зависимости, контрольные суммы моделей, импорты и чтение локальных артефактов.
RUN --network=none python -m pip check
RUN --network=none python tools/fetch_models.py --verify-only /app/models
RUN --network=none python - <<'PY'
from importlib import import_module
from pathlib import Path

import predict
import tools.fetch_models

for root in ("pii", "experiments"):
    for path in sorted(Path(root).rglob("*.py")):
        module = path.parent if path.name == "__init__.py" else path.with_suffix("")
        import_module(".".join(module.parts))

import cv2
import numpy
import onnxruntime
import pypdfium2
import rapidocr
import scipy
import sklearn
import torch
import triton
import torch.utils.cpp_extension
from gliner2 import GLiNER2
from transformers import AutoModelForTokenClassification, AutoTokenizer, PreTrainedTokenizerFast

# Проверка, что снятых файлов и кода подправила C2 нет, что 5 собственных артефактов совместимы, что состав
# PII_B34_ALL ровно 66 правил (65 модулей и R2_geo), S1 включен, а M1 выключен.
import hashlib
from experiments import accepted_chain, audit_updates, bank_roles, expiry_runtime, r18_context, team_updates, upgrade
from experiments.accepted_rules.tc3 import r_tc3_tech_fp

for forbidden in (
    "experiments/accepted_rules/g1/r_cookie.py",
    "experiments/accepted_rules/g2/r_salary.py",
    "experiments/accepted_rules/g5/r_position.py",
    "experiments/accepted_rules/g6/r_salary_tc2.py",
    "experiments/accepted_rules/reserve/r_position_fp.py",
    "experiments/accepted_rules/b34/r_tc3_tech_fp_no_c2.py",
):
    assert not Path(forbidden).exists(), f"forbidden file present in image: {forbidden}"

assert "C2" not in r_tc3_tech_fp.RULES and "C2" not in r_tc3_tech_fp.DEFAULT_RULES
assert len(r_tc3_tech_fp.DEFAULT_RULES) == 21
for root in ("experiments", "pii"):
    for py in Path(root).rglob("*.py"):
        src = py.read_text(encoding="utf-8")
        assert "drop_c2" not in src and "_SHORT_NUM_VAL" not in src, f"C2 code leaked in {py}"
        for bad_sha in ("05682bb2", "06752ab3", "a50e6b7d", "ee3607f8"):
            assert bad_sha not in src, f"omitted rule ref {bad_sha} leaked in {py}"

assert upgrade.resolve_config() == ("release", "combined", "pan_guard2")
assert upgrade.current_profile() == "release" and upgrade.is_delivery_profile()
assert "pan_guard2" in audit_updates.VARIANTS and "guard2" in audit_updates.VARIANTS
assert "combined" in team_updates.VARIANTS

accepted_rules, master_on = upgrade.resolve_accepted_rules("release")
assert master_on is True
rule_ids = [r.RULE_ID for r in accepted_rules]
assert len(accepted_rules) == accepted_chain.B34_CHAIN_LEN == 65
assert upgrade.resolve_r2_geo_bounds("release", default_on=master_on) is True
assert len(accepted_rules) + 1 == 66
assert "cookie_fn" in rule_ids
tc3_ids = [r.RULE_ID for r in accepted_rules if r.ENV_FLAG.startswith("PII_TC3_")]
assert tc3_ids == ["tc3_login_fn", "tc3_tech_fp", "tc3_password_fn"]
assert not any("token" in r.RULE_ID.lower() for r in accepted_rules if r.ENV_FLAG.startswith("PII_TC3_"))
b34_ids = [r.RULE_ID for r in accepted_rules if r.ENV_FLAG.startswith("PII_B34_")]
assert b34_ids == ["b34_clean_cookie", "b34_clean_salary", "b34_v1_industry"]
assert rule_ids[-6:] == ["tc3_login_fn", "tc3_tech_fp", "tc3_password_fn", "b34_clean_cookie", "b34_clean_salary", "b34_v1_industry"]
v1_mod = accepted_rules[-1]
assert v1_mod.DEFAULT_MODEL_PATH.is_file()
assert hashlib.sha256(v1_mod.DEFAULT_MODEL_PATH.read_bytes()).hexdigest() == "1a09f4a8f7606f233bfc2cd1042ec2968027e51a06a422b9c3dfb43c4149c3d5"
assert v1_mod.load_model() is not None
assert upgrade.resolve_salary_rule_k("release", default_on=master_on) is True
assert upgrade.resolve_r18_variants("release", default_on=master_on) == ("ps_tok5", "gosnomer", "phone")
assert upgrade.resolve_fastino_prefilter() is True
assert upgrade.resolve_fastino_gpu() is True
assert upgrade.resolve_guard_single_pass() is True
assert upgrade.resolve_disable_fastino() is False
assert upgrade.resolve_m1_config("release") is None
assert upgrade.resolve_tc_specs("release") == ()

models = Path("/app/models")
assert upgrade.read_captions(models / "captions.json")
assert bank_roles.load(models / "banks.jsonl")
assert r18_context.load_weights(models / "context.npz") is not None
assert callable(expiry_runtime.load_filter(models / "expiry.json", "conservative"))
with numpy.load(models / "industry.npz", allow_pickle=False) as ind:
    assert ind["version"].tolist() == 1 and ind["mode"].tolist() == "near"
print("Build-time offline verification PASSED (profile=release, PII_B34_ALL: 66/66 rules, 6 withdrawn modules absent, subrule C2 absent, S1=ON, M1=OFF, tc3 TOKEN rule absent).")
PY

CMD ["python", "predict.py", "--input", "/data/input", "--output", "/data/output"]

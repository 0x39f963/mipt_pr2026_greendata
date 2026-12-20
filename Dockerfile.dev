FROM python:3.12.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_INDEX=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
COPY requirements.txt .
RUN --network=none --mount=type=bind,source=wheels,target=/wheels,readonly \
    python -m pip install --no-index --only-binary=:all: --require-hashes --find-links=/wheels -r requirements.txt && \
    python -m pip check && \
    find /usr/local/lib/python3.12/site-packages/nvidia -name '*.so*' -printf '%h\n' > /etc/ld.so.conf.d/nvidia-wheels.conf && ldconfig

COPY pii/ pii/
COPY experiments/ experiments/
COPY predict.py SHA256SUMS ./
COPY models/ models/
RUN --network=none sha256sum -c --quiet SHA256SUMS
ENV PII_PROFILE=release PII_MODELS=/app/models PII_OCR=small \
    HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 HF_DATASETS_OFFLINE=1 \
    HF_HUB_DISABLE_TELEMETRY=1 ORT_DISABLE_TELEMETRY=1 TOKENIZERS_PARALLELISM=false
ENV PII_B34_ALL=1 \
    PII_FASTINO_PREFILTER=1 \
    PII_FASTINO_GPU=1 \
    PII_GUARD_SINGLE_PASS=1
RUN --network=none python - <<'PY'
import hashlib
from pathlib import Path
from experiments import accepted_chain, upgrade
from experiments.accepted_rules.tc3 import r_tc3_tech_fp

# 1. Физическая проверка отсутствия 5 удаленных модулей и кода подправила C2 в образе.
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

# 2. Проверка точного состава правил под PII_B34_ALL (66 правил), включенного S1, выключенного M1 и локального model.npz.
profile = upgrade.current_profile()
if profile in ("release", "candidate"):
    accepted_rules, master_on = upgrade.resolve_accepted_rules(profile)
    ids = [r.RULE_ID for r in accepted_rules]
    assert master_on is True
    assert len(accepted_rules) == accepted_chain.B34_CHAIN_LEN == 65
    assert upgrade.resolve_r2_geo_bounds(profile, default_on=master_on) is True
    assert len(accepted_rules) + 1 == 66
    assert "cookie_fn" in ids
    assert ids[-6:] == ["tc3_login_fn", "tc3_tech_fp", "tc3_password_fn", "b34_clean_cookie", "b34_clean_salary", "b34_v1_industry"]
    v1_mod = accepted_rules[-1]
    assert v1_mod.DEFAULT_MODEL_PATH.is_file()
    assert hashlib.sha256(v1_mod.DEFAULT_MODEL_PATH.read_bytes()).hexdigest() == "1a09f4a8f7606f233bfc2cd1042ec2968027e51a06a422b9c3dfb43c4149c3d5"
    assert v1_mod.load_model() is not None
    assert upgrade.resolve_fastino_prefilter() is True
    assert upgrade.resolve_fastino_gpu() is True
    assert upgrade.resolve_guard_single_pass() is True
    assert upgrade.resolve_m1_config(profile) is None
    print("Dockerfile build check PASSED (PII_B34_ALL: 66 rules, withdrawn modules absent, subrule C2 absent, S1=ON, M1=OFF).")
PY
CMD ["python", "predict.py", "--input", "/data/input", "--output", "/data/output"]

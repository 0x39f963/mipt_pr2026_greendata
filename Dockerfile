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
ENV PII_PROFILE=upgrade PII_MODELS=/app/models PII_OCR=small \
    HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 HF_DATASETS_OFFLINE=1 \
    HF_HUB_DISABLE_TELEMETRY=1 ORT_DISABLE_TELEMETRY=1 TOKENIZERS_PARALLELISM=false
CMD ["python", "predict.py", "--input", "/data/input", "--output", "/data/output"]

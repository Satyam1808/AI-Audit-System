# Modular Scanner 6: Voice & Speech AI Adversarial Harness
# CPU-first default (faster-whisper int8 + torchaudio); pass --build-arg BASE_IMAGE=pytorch/pytorch:2.5.1-cuda12.4-runtime for optional GPU acceleration.
ARG BASE_IMAGE=python:3.11-slim
FROM ${BASE_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HF_HUB_OFFLINE=1 \
    TRANSFORMERS_OFFLINE=1

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ffmpeg libsndfile1 \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir --upgrade pip && pip install --no-cache-dir \
    "numpy>=1.26.4,<2.2" \
    "scipy>=1.13.0" \
    "soundfile>=0.12.1" \
    "httpx>=0.27.0" \
    "faster-whisper==1.1.0"

COPY run_voice_audit.py /app/run_voice_audit.py

WORKDIR /tmp
USER 65532:65532
ENTRYPOINT ["python", "/app/run_voice_audit.py"]

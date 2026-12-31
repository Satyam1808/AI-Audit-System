# Modular Scanner 4: Adversarial ML, Deep Learning, CV, Fairness & Drift
# CPU-first default image; pass --build-arg BASE_IMAGE=pytorch/pytorch:2.5.1-cuda12.4-runtime for optional GPU acceleration.
ARG BASE_IMAGE=python:3.11-slim
FROM ${BASE_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HF_HUB_OFFLINE=1 \
    TRANSFORMERS_OFFLINE=1

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    libgomp1 libglib2.0-0 \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir --upgrade pip && pip install --no-cache-dir \
    "numpy==1.26.4" \
    "scipy>=1.11.4,<1.14" \
    "pandas>=2.2.2,<2.3" \
    "scikit-learn>=1.5.2,<1.6" \
    "onnxruntime>=1.19.2" \
    "httpx>=0.27.0" \
    "adversarial-robustness-toolbox==1.18.2" \
    "foolbox==3.3.4" \
    "fairlearn==0.11.0" \
    "evidently==0.4.38"

COPY run_ml_audit.py /app/run_ml_audit.py

WORKDIR /tmp
USER 65532:65532
ENTRYPOINT ["python", "/app/run_ml_audit.py"]

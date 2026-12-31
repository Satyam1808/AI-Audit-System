# Modular Scanner 7: MLOps, Vector DB, SaaS Posture Prober & Bandit SAST
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN pip install --no-cache-dir --upgrade pip && pip install --no-cache-dir \
    "httpx>=0.27.0" \
    "bandit==1.8.0" \
    "cyclonedx-python-lib==8.4.0"

COPY run_mlops_probe.py /app/run_mlops_probe.py

WORKDIR /tmp
USER 65532:65532
ENTRYPOINT ["python", "/app/run_mlops_probe.py"]

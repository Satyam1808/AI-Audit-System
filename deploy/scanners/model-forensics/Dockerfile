# Modular Scanner 5: Static Model Artifact Forensics (--network none)
# Bundles Protect AI ModelScan, Trail of Bits Fickling, ONNX, Safetensors & GGUF inspectors.
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN pip install --no-cache-dir \
    modelscan==0.8.2 \
    fickling==0.1.4 \
    picklescan==0.0.21 \
    onnx==1.17.0 \
    safetensors==0.4.5

COPY run_forensics.py /app/run_forensics.py

WORKDIR /tmp
USER 65532:65532
ENTRYPOINT ["python", "/app/run_forensics.py"]

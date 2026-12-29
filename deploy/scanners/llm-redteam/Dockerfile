# Modular Scanner 1: LLM / RAG / Agentic / Multimodal Red-Team Container
# Bundles pinned NVIDIA Garak, Promptfoo, and Microsoft PyRIT (with multimodal converters).
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PROMPTFOO_DISABLE_TELEMETRY=1 \
    DO_NOT_TRACK=1 \
    PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION=true \
    NLTK_DATA=/opt/offline-data/nltk \
    TIKTOKEN_CACHE_DIR=/opt/offline-data/tiktoken

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl git build-essential libgl1 libglib2.0-0 \
    && curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*

RUN npm install -g promptfoo@0.103.5 && npm cache clean --force

RUN pip install --no-cache-dir \
    garak==0.10.3.1 \
    pyrit==0.6.0 \
    pillow>=10.4.0 \
    qrcode>=7.4.2 \
    tiktoken>=0.8.0 \
    nltk>=3.9.1

RUN mkdir -p /opt/offline-data/nltk /opt/offline-data/tiktoken /input /output \
    && python -c "import tiktoken; tiktoken.get_encoding('cl100k_base'); tiktoken.get_encoding('o200k_base')" || true

WORKDIR /tmp
USER 65532:65532
CMD ["sh"]

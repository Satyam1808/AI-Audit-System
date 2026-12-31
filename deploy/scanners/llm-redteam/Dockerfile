# Modular Scanner 1: LLM / RAG / Agentic / Multimodal Red-Team Container
# Bundles Promptfoo (Node 20), NVIDIA Garak (isolated venv), and Microsoft PyRIT
# (isolated venv) so Garak and PyRIT never hit pip dependency conflicts.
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

# Isolated virtualenv for NVIDIA Garak (symlinked to /usr/local/bin/garak;
# garak_tls_runner.py automatically reads its shebang to use /opt/venv-garak/bin/python)
RUN python -m venv /opt/venv-garak \
    && /opt/venv-garak/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/venv-garak/bin/pip install --no-cache-dir garak==0.10.3.1 \
    && ln -sf /opt/venv-garak/bin/garak /usr/local/bin/garak

# Isolated virtualenv for Microsoft PyRIT (v0.10+ executor.attack APIs + multimodal converters)
RUN python -m venv /opt/venv-pyrit \
    && /opt/venv-pyrit/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/venv-pyrit/bin/pip install --no-cache-dir \
        "pyrit>=0.10.0" \
        "pillow>=10.4.0" \
        "qrcode>=7.4.2" \
        "tiktoken>=0.8.0" \
        "nltk>=3.9.1"

ENV PATH="/opt/venv-pyrit/bin:${PATH}"

RUN mkdir -p /opt/offline-data/nltk /opt/offline-data/tiktoken /input /output \
    && chmod -R 755 /opt/offline-data \
    && python -c "import tiktoken; tiktoken.get_encoding('cl100k_base'); tiktoken.get_encoding('o200k_base')" || true

WORKDIR /tmp
USER 65532:65532
CMD ["sh"]

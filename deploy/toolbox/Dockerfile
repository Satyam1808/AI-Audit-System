FROM python:3.11-slim

# Install system dependencies & Node.js for Promptfoo
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    git \
    build-essential \
    && curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*

# Install npm-based red teaming tools
RUN npm install -g promptfoo

# Install Python-based SAST, Supply Chain, and Red Teaming tools
RUN pip install --no-cache-dir \
    bandit \
    semgrep \
    pip-audit \
    picklescan \
    modelscan \
    garak \
    pyrit \
    nemoguardrails \
    && pip install --no-cache-dir mcp-scan || true

WORKDIR /target

CMD ["bash"]


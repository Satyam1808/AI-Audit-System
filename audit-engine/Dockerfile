FROM docker:27-cli AS docker-cli

FROM python:3.11-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ENGINE_HOST=0.0.0.0 \
    ENGINE_PORT=8000

# Copy static Docker CLI binary (communicates with least-privilege
# docker-socket-proxy via DOCKER_HOST; no local Docker daemon inside container).
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker

# Install Unicode/Devanagari PDF fonts (offline PDF export) and git
# (required for read-only shallow clones of GitHub model/code targets).
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    git \
    fontconfig \
    fonts-dejavu-core \
    fonts-noto-core \
    fonts-noto-extra \
    && fc-cache -f \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy runtime code only. In particular, never bake data/ (SQLite, WAL,
# encryption keys, uploaded artifacts) or local environment files into images.
COPY run.py ./
COPY engine ./engine

EXPOSE 8000

CMD ["python", "run.py"]


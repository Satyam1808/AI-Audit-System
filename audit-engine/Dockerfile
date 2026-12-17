FROM python:3.11-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ENGINE_HOST=0.0.0.0 \
    ENGINE_PORT=8000

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy runtime code only. In particular, never bake data/ (SQLite, WAL,
# encryption keys, uploaded artifacts) or local environment files into images.
COPY run.py ./
COPY engine ./engine

EXPOSE 8000

CMD ["python", "run.py"]


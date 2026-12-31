# Modular Scanner 2: Persistent Playwright Browser Worker
# Unlocks stateful multi-turn web chatbot sessions (supports_history=True)
# and LangGraph Auto-DOM Recon without per-turn container cold starts.
FROM mcr.microsoft.com/playwright/python:v1.49.0-noble

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN pip install --no-cache-dir --upgrade pip && pip install --no-cache-dir \
    "playwright==1.49.0" \
    "fastapi>=0.111.0" \
    "uvicorn[standard]>=0.30.0" \
    "pydantic>=2.7.0"

COPY server.py /app/server.py

EXPOSE 8090

CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8090", "--workers", "1"]

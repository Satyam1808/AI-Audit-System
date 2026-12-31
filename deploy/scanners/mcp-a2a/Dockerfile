# Modular Scanner 3: MCP & A2A Protocol Security Inspector
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN pip install --no-cache-dir --upgrade pip && pip install --no-cache-dir \
    "httpx>=0.27.0" \
    "pydantic>=2.7.0" \
    "mcp>=1.2.0"

COPY run_mcp_a2a.py /app/run_mcp_a2a.py

WORKDIR /tmp
USER 65532:65532
ENTRYPOINT ["python", "/app/run_mcp_a2a.py"]

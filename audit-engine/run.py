import os
import sys

import uvicorn

if __name__ == "__main__":
    # Windows consoles default to cp1252; make logs UTF-8 safe.
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    # Bind to localhost only: the engine is reached through the Node backend,
    # which enforces login. Set ENGINE_HOST=0.0.0.0 only inside docker-compose.
    host = os.getenv("ENGINE_HOST", "127.0.0.1")
    port = int(os.getenv("ENGINE_PORT", "8000"))
    print(f"[>>] AI System Audit Engine v3 on http://{host}:{port}")
    uvicorn.run("engine.main:app", host=host, port=port, reload=False)

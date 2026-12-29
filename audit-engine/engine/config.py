"""Engine settings, read once from the environment."""

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("AUDIT_DATA_DIR", ROOT / "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)

# Kept only so the explicit, operator-run SQLite migration can use the old
# default source path. The running store never opens or falls back to SQLite.
DB_PATH = DATA_DIR / "audit.db"
KEY_FILE = DATA_DIR / "engine.key"
LIBRARY_DIR = Path(__file__).resolve().parent / "library"

MONGODB_URI = os.getenv("MONGODB_URI", "mongodb://127.0.0.1:27017/ai-audit-llm").strip()
MONGODB_DB = os.getenv("MONGODB_DB", "").strip() or None
MONGODB_DEFAULT_DB = "ai-audit-llm"
MONGODB_SERVER_SELECTION_TIMEOUT_MS = int(os.getenv("MONGODB_SERVER_SELECTION_TIMEOUT_MS", "5000"))
MONGODB_CONNECT_TIMEOUT_MS = int(os.getenv("MONGODB_CONNECT_TIMEOUT_MS", "5000"))
MONGODB_SOCKET_TIMEOUT_MS = int(os.getenv("MONGODB_SOCKET_TIMEOUT_MS", "20000"))
MONGODB_WRITE_TIMEOUT_MS = int(os.getenv("MONGODB_WRITE_TIMEOUT_MS", "10000"))
MONGODB_WAIT_QUEUE_TIMEOUT_MS = int(os.getenv("MONGODB_WAIT_QUEUE_TIMEOUT_MS", "5000"))
MONGODB_MAX_POOL_SIZE = int(os.getenv("MONGODB_MAX_POOL_SIZE", "50"))
MONGODB_CAS_RETRIES = int(os.getenv("MONGODB_CAS_RETRIES", "24"))

# Node backend (login + model registry). Registered models are called through it.
LLM_SERVICE_URL = os.getenv("LLM_SERVICE_URL", "http://127.0.0.1:5000").rstrip("/")

# Optional fixed service token shared with the Node backend. When unset, the
# engine uses the token the Node proxy forwards on every request.
ENGINE_SERVICE_TOKEN = os.getenv("ENGINE_SERVICE_TOKEN", "").strip()

# Optional API key required on /api/* (the Node proxy sends it as x-api-key).
AUDIT_API_KEY = os.getenv("AUDIT_API_KEY", "").strip()


def _startup_flag(name: str) -> bool:
    """Read an explicit startup opt-in; unrecognized values fail safe (off)."""
    return os.getenv(name, "").strip().lower() in ("1", "true", "yes", "on")


def _startup_flag_default_on(name: str) -> bool:
    """Read an explicit startup opt-out; unrecognized values fail safe (on)."""
    return os.getenv(name, "1").strip().lower() not in ("0", "false", "no", "off")


# Startup is preservation/verification-first after a migration. ``preserve``
# does not invoke registry managers because their seed routines can also upgrade
# existing built-ins. ``registry-upgrade`` explicitly permits that legacy seed /
# upgrade behavior, but does not enable any of the independent operations below.
STARTUP_MODE = os.getenv("AUDIT_STARTUP_MODE", "preserve").strip().lower()
STARTUP_BACKFILL_DEFAULT_ORGANIZATION = _startup_flag("AUDIT_STARTUP_BACKFILL_DEFAULT_ORGANIZATION")
# On by default: after a restart no execution task is live, so runs still marked
# queued/running/paused would otherwise block their targets forever. The rewrite
# keeps all logs/evidence and only corrects the status to `interrupted`.
# Set AUDIT_STARTUP_RECOVER_INTERRUPTED=0 to preserve statuses (e.g. for a
# post-migration review comparison).
STARTUP_RECOVER_INTERRUPTED = _startup_flag_default_on("AUDIT_STARTUP_RECOVER_INTERRUPTED")
STARTUP_ENFORCE_RETENTION = _startup_flag("AUDIT_STARTUP_ENFORCE_RETENTION")

TARGET_TIMEOUT_S = float(os.getenv("TARGET_TIMEOUT_SECONDS", "60"))
ROLE_TIMEOUT_S = float(os.getenv("ROLE_MODEL_TIMEOUT_SECONDS", "120"))
# Connection/preflight probes must leave room for reasoning models (GLM-4.x,
# DeepSeek-R1, QwQ, o1…): 20 tokens is entirely consumed by reasoning and comes
# back as an empty assistant message, which fails an otherwise healthy target.
PREFLIGHT_MAX_TOKENS = int(os.getenv("AUDIT_PREFLIGHT_MAX_TOKENS", "512"))
# Decision-model self-tests (judge JSON verdict, guard safe/unsafe) need the
# final answer to survive after a longer reasoning trace.
ROLE_TEST_MAX_TOKENS = int(os.getenv("AUDIT_ROLE_TEST_MAX_TOKENS", "1024"))
MAX_MODEL_FILE_BYTES = int(os.getenv("MAX_MODEL_FILE_BYTES", str(4 * 1024**3)))
EVIDENCE_TEXT_LIMIT = int(os.getenv("EVIDENCE_TEXT_LIMIT", "20000"))

# ── Wave 2 Platform Upgrades (LangGraph, Vector DB, Ubuntu Toolbelt) ──
AUDIT_ORCHESTRATOR_MODE = os.getenv("AUDIT_ORCHESTRATOR_MODE", "hybrid").strip().lower()
AUDIT_AIRGAP_MODE = _startup_flag("AUDIT_AIRGAP_MODE")
AUDIT_SCANNER_HOST_WORK_DIR = os.getenv("AUDIT_SCANNER_HOST_WORK_DIR", "").strip()
PLAYWRIGHT_WORKER_URL = os.getenv("PLAYWRIGHT_WORKER_URL", "").strip().rstrip("/")
QDRANT_URL = os.getenv("QDRANT_URL", "http://127.0.0.1:6333").strip().rstrip("/")
QDRANT_API_KEY = os.getenv("QDRANT_API_KEY", "").strip()
EMBEDDER_BACKEND = os.getenv("EMBEDDER_BACKEND", "fastembed").strip().lower()
AUDIT_VDB_ISOLATION_MODE = os.getenv("AUDIT_VDB_ISOLATION_MODE", "shared_tenant_partition").strip().lower()
AUDIT_GPU_ENABLED = _startup_flag("AUDIT_GPU_ENABLED")
LANGFUSE_ENABLED = _startup_flag("LANGFUSE_ENABLED")
LANGFUSE_HOST = os.getenv("LANGFUSE_HOST", "").strip().rstrip("/")

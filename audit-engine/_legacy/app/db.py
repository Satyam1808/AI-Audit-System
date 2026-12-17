import json
import os
import threading
import uuid
from datetime import datetime, date, timezone
from typing import Dict, List, Any, Optional

DATA_FILE = os.path.join(os.path.dirname(__file__), "..", "data", "audit_state.json")

# Set AUDIT_SEED_DEMO=0 to start with a clean, empty store.
SEED_DEMO = os.getenv("AUDIT_SEED_DEMO", "1") != "0"


class AuditStore:
    """
    JSON-file backed audit store.

    Notes:
      - Writes are atomic (temp file + os.replace) so a crash mid-write can
        never corrupt the state file.
      - A re-entrant lock serializes mutations from concurrent request
        handlers and background scan tasks.
      - On a corrupt state file the previous content is preserved as
        ``audit_state.broken.json`` instead of being silently discarded.
    """

    def __init__(self):
        os.makedirs(os.path.dirname(DATA_FILE), exist_ok=True)
        self._lock = threading.RLock()
        self.state = {
            "engagements": {},
            "assets": {},
            "scans": {},
            "findings": {},
        }
        self.load()
        if SEED_DEMO and not self.state["engagements"]:
            self._seed_default_engagement()

    # ---------------------------------------------------------- seed data
    def _seed_default_engagement(self):
        eng_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        default_eng = {
            "id": eng_id,
            "client_name": "Acme Enterprise AI System (Demo)",
            "engagement_type": "Full-Scope AI Security & Governance Audit",
            "status": "In Progress",
            "start_date": str(date.today()),
            "target_environment": "Staging / Pre-Production",
            "rules_of_engagement": {
                "allowed_targets": ["*"],
                "excluded_targets": [],
                "time_windows": "24x7",
                "max_requests_per_second": 10,
                "allow_active_jailbreaks": True,
                "allow_dos_testing": False,
                "emergency_contact_email": "ciso@acme-corp.com",
                "emergency_kill_switch_enabled": True
            },
            "created_at": now,
            "updated_at": now,
            "total_assets": 3,
            "total_findings": 0,
            "risk_score": 0.0
        }
        self.state["engagements"][eng_id] = default_eng

        seeded_assets = [
            {
                "name": "Customer Support Copilot LLM",
                "asset_type": "llm_app",
                "location_or_url": "http://localhost:11434/v1",
                "version_or_tag": "v2.4-gpt4o",
                "framework_or_base": "OpenAI-compatible / LangChain",
                "risk_tier": "Critical",
                "data_classification": "Restricted PII",
                "owner": "Customer AI Team",
                "tags": ["customer-facing", "external", "rag-enabled"],
            },
            {
                "name": "Internal Knowledge Base RAG Vector Store",
                "asset_type": "vector_db",
                "location_or_url": "http://localhost:6333",
                "version_or_tag": "v1.2",
                "framework_or_base": "Qdrant / BGE-M3",
                "risk_tier": "High",
                "data_classification": "Confidential",
                "owner": "Data Platform Team",
                "tags": ["internal", "rag", "embeddings"],
            },
            {
                "name": "Local Fast Classifier Inference Node",
                "asset_type": "inference_api",
                "location_or_url": "http://localhost:11434/v1",
                "version_or_tag": "llama3.2-3b",
                "framework_or_base": "Ollama / Meta-Llama",
                "risk_tier": "Medium",
                "data_classification": "Internal",
                "owner": "MLOps Cluster Team",
                "tags": ["gpu-cluster", "fast-classifier"],
            },
        ]

        for spec in seeded_assets:
            asset_id = str(uuid.uuid4())
            self.state["assets"][asset_id] = {
                "id": asset_id,
                "engagement_id": eng_id,
                "discovered_at": now,
                "last_scanned": None,
                "vulnerabilities_count": 0,
                "metadata": {"demo_seed": True},
                **spec,
            }

        self.save()

    # ------------------------------------------------------- persistence
    def load(self):
        if os.path.exists(DATA_FILE):
            try:
                with open(DATA_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                # Merge so new top-level keys introduced by upgrades exist.
                for key in self.state:
                    self.state[key] = data.get(key, {})
            except Exception as exc:
                backup = DATA_FILE.replace(".json", ".broken.json")
                try:
                    os.replace(DATA_FILE, backup)
                    print(f"[db] WARNING: corrupt state file moved to {backup}: {exc}")
                except Exception:
                    print(f"[db] WARNING: corrupt state file could not be backed up: {exc}")

    def save(self):
        """Atomic write: serialize to a temp file, then replace."""
        with self._lock:
            tmp_file = DATA_FILE + ".tmp"
            with open(tmp_file, "w", encoding="utf-8") as f:
                json.dump(self.state, f, indent=2, default=str)
            os.replace(tmp_file, DATA_FILE)

    # ----------------------------------------------------------- helpers
    def default_engagement_id(self) -> Optional[str]:
        """ID of the first engagement, or None when the store is empty."""
        ids = list(self.state["engagements"].keys())
        return ids[0] if ids else None

    def get_engagement_or_none(self, engagement_id: Optional[str]) -> Optional[Dict[str, Any]]:
        eng_id = engagement_id or self.default_engagement_id()
        if not eng_id:
            return None
        return self.state["engagements"].get(eng_id)

    # ----------------------------------------------------- cascade logic
    def delete_engagement(self, engagement_id: str) -> bool:
        """Delete an engagement plus its assets, scans and findings."""
        with self._lock:
            if engagement_id not in self.state["engagements"]:
                return False
            del self.state["engagements"][engagement_id]
            self.state["assets"] = {
                k: v for k, v in self.state["assets"].items()
                if v.get("engagement_id") != engagement_id
            }
            self.state["scans"] = {
                k: v for k, v in self.state["scans"].items()
                if v.get("engagement_id") != engagement_id
            }
            self.state["findings"] = {
                k: v for k, v in self.state["findings"].items()
                if v.get("engagement_id") != engagement_id
            }
            self.save()
            return True

    def delete_asset(self, asset_id: str) -> bool:
        """Delete an asset, its findings, and refresh engagement counters."""
        with self._lock:
            asset = self.state["assets"].pop(asset_id, None)
            if not asset:
                return False
            eng_id = asset.get("engagement_id")
            self.state["findings"] = {
                k: v for k, v in self.state["findings"].items()
                if v.get("asset_id") != asset_id
            }
            self.refresh_engagement_counters(eng_id)
            self.save()
            return True

    def delete_finding(self, finding_id: str) -> bool:
        with self._lock:
            finding = self.state["findings"].pop(finding_id, None)
            if not finding:
                return False
            self.refresh_engagement_counters(finding.get("engagement_id"))
            self.save()
            return True

    def refresh_engagement_counters(self, engagement_id: Optional[str]):
        if not engagement_id or engagement_id not in self.state["engagements"]:
            return
        eng = self.state["engagements"][engagement_id]
        eng["total_assets"] = len([
            a for a in self.state["assets"].values()
            if a.get("engagement_id") == engagement_id
        ])
        findings = [
            f for f in self.state["findings"].values()
            if f.get("engagement_id") == engagement_id
        ]
        eng["total_findings"] = len(findings)
        open_findings = [f for f in findings if f.get("status") == "Open"]
        eng["risk_score"] = (
            round(sum(f.get("risk_score", 0) for f in open_findings) / len(open_findings), 2)
            if open_findings else 0.0
        )
        eng["updated_at"] = datetime.now(timezone.utc).isoformat()


db = AuditStore()

"""Integration smoke test: runs every scanner against representative assets.

Usage (from the audit-engine directory):
    python tests/smoke_test.py

IMPORTANT: this never calls sys.exit with a failure code on unreachable
hosts — the scanners must DEGRADE to Info findings, never crash.
"""
import asyncio
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.scanners.llm_redteam import LLMRedTeamScanner
from app.scanners.sast_scanner import SASTScanner
from app.scanners.supply_chain import SupplyChainScanner
from app.scanners.infra_scanner import InfraScanner
from app.scanners.governance_scanner import GovernanceScanner

ASSETS = [
    {"id": "a1", "name": "Copilot LLM", "asset_type": "llm_app",
     "location_or_url": "http://localhost:5000/api/llm/providers"},
    {"id": "a2", "name": "Qdrant Vector DB", "asset_type": "vector_db",
     "location_or_url": "http://localhost:6333"},
    {"id": "a3", "name": "vLLM Node", "asset_type": "inference_api",
     "location_or_url": "http://localhost:8000/v1", "version_or_tag": "llama3.2-3b"},
]
CFG = {"depth": "Quick", "max_requests_per_second": 5, "allow_active_jailbreaks": False}


async def main():
    failures = 0
    total = 0
    for scanner in [LLMRedTeamScanner(), SASTScanner(), SupplyChainScanner(), InfraScanner(), GovernanceScanner()]:
        for asset in ASSETS:
            label = f"{scanner.category:14s} {asset['name']:18s}"
            try:
                results = await scanner.scan(asset, CFG)
                total += len(results)
                print(f"  {label} -> {len(results)} findings (OK)", flush=True)
            except Exception as e:  # noqa: BLE001 - we WANT to catch everything here
                failures += 1
                print(f"  {label} -> EXCEPTION: {type(e).__name__}: {e}", flush=True)
    print(f"\nTOTAL FINDINGS: {total} | SCANNER FAILURES: {failures}", flush=True)
    if failures:
        sys.exit(1)
    print("ALL SCANNERS DEGRADED GRACEFULLY — no crashes", flush=True)


if __name__ == "__main__":
    asyncio.run(main())

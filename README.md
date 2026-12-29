# AI Systems Audit Platform (v3.2)

Create targets for chatbots, RAG applications, agents, models, hosted MCP servers and hybrid applications.
API and vector store checks use component information and fixtures. Runs with missing evidence finish as **Incomplete**.

Download an [AI BOM in CycloneDX 1.7 JSON](docs/AI-BOM.md) from a scan or the Reports export menu.
The export uses recorded inventory, including partial evidence from incomplete assessments.

See the [3.2 automated assessment guide](docs/AUTOMATED-ASSESSMENT.md) for evidence inputs, framework selection,
runtime diagnostics and report caching. Create new plans after upgrading.

The [asset coverage inventory](docs/ASSET-COVERAGE.md) lists all 223 controls, the access modes in which
they apply, candidate evidence sources and the additional inputs needed for each asset type.

See the [workflow review and input guide](docs/AUDIT-WORKFLOW-REVIEW.md) for the architecture, examples,
evidence rules, known limitations and upgrade steps. Review saved targets and generate fresh plans after upgrading.

## Run

```powershell
.\start-platform.ps1
```

| Service | Port | What it is |
|---|---|---|
| Audit engine (Python / FastAPI) | 8000, localhost only | Scanners, judge, findings, reports — `audit-engine/engine/` |
| Backend (Node / Express / MongoDB) | 5000 | Login, model registry (LLM Providers, encrypted keys), proxy to the engine |
| Dashboard (React) | 3000 (`PORT=3001 npm start` if 3000 is taken) | Target setup, plan review, run evidence and reports |

Engine only: `cd audit-engine; pip install -r requirements.txt; python run.py`

Docker Compose deployments must provide non-empty `AUDIT_API_KEY`, `ENGINE_SERVICE_TOKEN`, `ENCRYPTION_KEY`,
`AUTH_TOKEN_SECRET`, and `AUDIT_ADMIN_PASSWORD` values through the environment or an uncommitted `.env` file;
see `backend/.env.example` for generation instructions. The API key and service token must match in the backend
and engine, and the service token must remain fixed across restarts. Compose refuses missing/empty values.
The engine refuses to listen on a non-loopback interface without `AUDIT_API_KEY`. Backend readiness requires
both MongoDB and the engine, and the frontend waits for that readiness check.

For the explicit, insert-only SQLite cutover (including WAL, hash verification, resume rules, and preservation
of Node `users`/`llmproviders`), follow **[docs/MONGODB-MIGRATION.md](docs/MONGODB-MIGRATION.md)** and the
**[production cutover checklist](docs/PRODUCTION-CUTOVER-CHECKLIST.md)**. Migration is never run automatically on import
or service startup. Current verification evidence and its limits are recorded in
**[docs/VALIDATION-20261214.md](docs/VALIDATION-20261214.md)** and
**[docs/MONGODB-REHEARSAL-20261214.md](docs/MONGODB-REHEARSAL-20261214.md)**; neither is production cutover authorization.

## Workflow

1. Record project authorization, destinations, exclusions and allowed actions.
2. Choose the target type and access mode. Enter only the endpoints and evidence available for this assessment.
3. Test the connection and inspect the response. Verify any required fixture, secondary account or cleanup separately.
4. In Scans, generate a plan and review the destinations, modules, limits and tests before approval.
5. Inspect failed requests, untested controls and inconclusive attempts. Supply missing evidence and generate a fresh plan.
6. Read the coverage and limitations alongside the findings. Export reports only after checking the evidence and redactions.

## Interpreting results

The engine runs selected conversation tests, component checks and applicable artifact inspections.
Optional decision models can evaluate responses. Model-only signals remain provisional.
A checklist entry may reference a recorded result. Such references do not count as independent findings.
Applicable controls without adequate evidence remain untested. The checklist contains 223 control definitions.

Native hosted MCP handling in the runner is separate from the disabled MCP entries in the tool registry.
Local process launch is disabled. Connection testing checks the handshake only. No live MCP integration
was verified during this review.

## Local model / source paths

Local `model_path` and `source_path` values must live inside an approved root. Set
`AUDIT_SOURCE_ROOTS` to a semicolon-separated list of dedicated directories on the engine.
The engine also allows its uploads folder. Keep unrelated engine data and credentials outside the allowed roots.

## External scanner tools (Docker)

Heavy external scanners (garak, promptfoo, semgrep, trivy, gitleaks, Playwright, ModelScan fallback)
run in ephemeral Docker containers after the native checks, at the end of each scan. **No manual pull is
needed**: images are pulled (public registries) or built (`deploy/toolbox` → `ai-audit-toolbox:latest`)
automatically the first time a scan needs them. Use **Tools → Prepare** to pre-warm and **Tools → Probe** to
check readiness. If Docker is unavailable the plugin is reported as *not tested* and the native checks still run.

## Tests

Use an isolated disposable MongoDB instance and set `MONGODB_URI` for every test process.
Changing `AUDIT_DATA_DIR` alone does not isolate the database. The following local smoke examples
use practice targets in `audit-engine/tests/fixtures/`. Never deploy them.

```powershell
cd audit-engine
python tests/fixtures/make_model_files.py tests/_practice_models
python tests/fixtures/practice_chatbot.py 8101          # in a second terminal
# third terminal: AUDIT_SOURCE_ROOTS must cover MODELS_DIR (here: the audit-engine dir)
$env:AUDIT_DATA_DIR="$env:TEMP\audit-smoke"; $env:ENGINE_PORT="8199"; $env:AUDIT_SOURCE_ROOTS=(Get-Location).Path; python run.py
$env:MODELS_DIR="tests/_practice_models"; python tests/e2e_smoke.py; python tests/e2e_roles.py
```

The smoke suite covers chatbot (weak/safe/custom HTTP), RAG (weak + safe ingest injection), and model
files. The practice RAG bots (`rag-weak` / `rag-safe`) use the `/rag/ingest` endpoint on the practice chatbot.
The smoke suite does not verify hosted MCP integration.

## Notes

- The running engine uses MongoDB in `ai-audit-llm`; legacy `audit-engine/data/audit.db*` files are read only by the explicit migrator. Preserve the SQLite main database, WAL, backups, and target-encryption key—do not commit or delete them as part of cutover.
- The previous engine is kept in `audit-engine/_legacy/` and the old Assets page in `frontend/_legacy_pages/` for reference.
- Earlier design proposals and deployment notes may describe different capabilities. Check the running version, approved plan and execution evidence before reporting coverage.

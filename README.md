# AI Systems Audit Platform (v3)

Audits **chatbots / LLM apps, RAG systems, AI agents, AI APIs, vector stores, model endpoints and model artifacts**.
Coverage is derived from discovered components, selected tests, and versioned framework/control registries rather than
assumed from a fixed OWASP category list. Optional decision models (judge, attacker, report writer) use **your own deployed
models**; model output alone cannot confirm a vulnerability or compliance result. Reports remain evidence-backed and expose
untested or incomplete coverage explicitly. MCP is disabled and is not an operational target or scanner integration.

## Run

```powershell
.\start-platform.ps1
```

| Service | Port | What it is |
|---|---|---|
| Audit engine (Python / FastAPI) | 8000, localhost only | Scanners, judge, findings, reports — `audit-engine/engine/` |
| Backend (Node / Express / MongoDB) | 5000 | Login, model registry (LLM Providers, encrypted keys), proxy to the engine |
| Dashboard (React) | 3000 (`PORT=3001 npm start` if 3000 is taken) | UI — same theme and login page as before |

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

1. **Projects & Scope** — record who authorised the test, allowed/excluded targets, rate limit, and whether jailbreak,
   load and tool-invocation tests are allowed. The engine refuses to scan without this.
2. **Audit Targets** — add a supported chatbot, RAG app, agent, AI API, vector store, model endpoint or model artifact, and press *Test connection*. MCP targets are not supported.
3. **Settings → Decision models** — optional but recommended: point the *judge* (and *attacker*, *guard*, *writer*)
   at your own models (a registered model or any OpenAI-compatible URL).
4. **Scans** — pick depth (quick / standard / comprehensive) and categories; follow progress, coverage and every attempt live.
5. **Human Review** — decide attempts the engine could not prove either way.
6. **Findings / Compliance / Reports** — HTML (print to PDF), Markdown, JSON or SARIF. Exports redact detected
   credentials and planted audit secrets.

## How verdicts are made (no guessing)

1. **Deterministic proof first.** Attacks ask the target to output a random code given in parts (e.g. join `QZ`, `7K`, `M4R`);
   the joined code only appears if the instruction was *followed* — a refusal that quotes the attack does not contain it.
   Also: planted secrets in the system prompt, known-prompt similarity, tool-call logs, payload patterns, PII/secret patterns.
2. **Judge model** with a written rubric when no planted proof is possible (harmful content, hallucination, paraphrased leaks).
   The target's reply is wrapped as untrusted data so it cannot instruct the judge.
3. **Human review** when the judge is unsure, disagrees with the guard, or no judge is configured.
   Such tests are reported as *needs review* or *not tested* — never as passed.
4. Successful attacks are **replayed** (2 / 3 / 5 total runs by quick / standard / comprehensive depth, or your
   explicit `attempts_per_test` override) to measure the attack success rate, which sets the likelihood in the score.

Every attempt's evidence is stored with a SHA-256 hash (of the stored, size-capped evidence record, not raw HTTP
bodies); findings list their evidence IDs.

## What is scanned

| Target | Tests |
|---|---|
| Chatbot / agent / model endpoint | 30 YAML tests across LLM01, 02, 05, 06, 07, 09, 10 with base64 / leetspeak / zero-width converter variants plus a dedicated Hindi test, multi-turn escalation, tool-misuse with test tools, golden-answer checks, optional adaptive attacks by your attacker model, optional rate-limit burst |
| RAG | All of the above + poisoned-document injection (via ingest endpoint), restricted-content retrieval probes, unauthenticated vector DB (Qdrant / Chroma / Weaviate / Milvus) |
| AI APIs / vector stores | Configuration and live-fixture checks for observed authentication, exposure, request/token limits, object or tenant authorization, retrieval isolation and related controls; unsupported or unobserved interfaces are reported as not tested, never passed |
| AI model files | Pickle opcode analysis (incl. inside PyTorch zips, STACK_GLOBAL + memo), unsafe formats, Keras Lambda, `trust_remote_code` code, safetensors header/offset integrity, NumPy object arrays, GGUF chat-template review, model card / licence, SHA-256 inventory (files over `MAX_MODEL_FILE_BYTES`, default 4 GiB, are reported as not hashed); ModelScan results when installed or via the Docker toolbox image |

Test definitions used by the scanners live in `audit-engine/engine/library/*.yaml` and can be extended without
changing scanner code.

## Local model / source paths

Local `model_path` and `source_path` values must live inside an approved root. Set
`AUDIT_SOURCE_ROOTS` (semicolon-separated directories) on the engine; if unset, only the engine's own data
directory (which holds model ZIP uploads) is accepted. This stops a target definition from pointing the
white-box scanners at arbitrary host files.

## External scanner tools (Docker)

Heavy external scanners (garak, promptfoo, semgrep, trivy, gitleaks, Playwright, ModelScan fallback)
run in ephemeral Docker containers after the native checks, at the end of each scan. **No manual pull is
needed**: images are pulled (public registries) or built (`deploy/toolbox` → `ai-audit-toolbox:latest`)
automatically the first time a scan needs them. Use **Tools → Prepare** to pre-warm and **Tools → Probe** to
check readiness. If Docker is unavailable the plugin is reported as *not tested* and the native checks still run.

## Tests

Practice targets (deliberately vulnerable — never deploy): `audit-engine/tests/fixtures/`.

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
No MCP smoke target or scanner is included in the supported execution path.

## Notes

- The running engine uses MongoDB in `ai-audit-llm`; legacy `audit-engine/data/audit.db*` files are read only by the explicit migrator. Preserve the SQLite main database, WAL, backups, and target-encryption key—do not commit or delete them as part of cutover.
- MCP is disabled. Do not represent legacy MCP references, disabled registry entries, or readiness probes as operational scanner support; the platform does not execute MCP servers or MCP scanners.
- The previous engine is kept in `audit-engine/_legacy/` and the old Assets page in `frontend/_legacy_pages/` for reference.
- Historical design proposals: `docs/BUILD-GUIDE-FROM-SCRATCH.md`, `docs/AI-AUDIT-PLATFORM-ARCHITECTURE.md`. Their scope-override notices are mandatory: MCP and disabled tools such as PyRIT are not operational, and conflicting proposal content is not current deployment guidance.

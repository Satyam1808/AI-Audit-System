# Integrated validation record — 2026-12-14

> **Current status:** The Decision Models uniqueness addendum below is the latest result. The retained integrated baseline records remediation and independent closure of EX-01, EX-02, and EX-03 in [EXECUTION-SECURITY-REVIEW-20261214.md](EXECUTION-SECURITY-REVIEW-20261214.md). Both sections are validation evidence, not production cutover authorization.

## Decision Models uniqueness fix — current addendum

### Root cause and code correction

Model-only Decision Role updates called `agents_mgr.upsert_agent` without an agent identity. The partial-upsert path derived the fallback slug `custom-agent` instead of retaining the existing built-in agent's slug. The first save could therefore rename that agent; a later role save collided with the unique `agents.slug` index and raised a duplicate-key error.

`audit-engine/engine/agents_mgr.py` now preserves the existing slug, name, and enabled state for partial updates. The unique index remains intact, and `audit-engine/tests/test_decision_models.py` proves that one registered provider can be reused across every Decision Role, masked credentials remain byte-for-byte unchanged, disabled state and identities are preserved, and an explicit cross-agent slug collision is still rejected.

`audit-engine/tests/test_framework_api.py` now reads effective paths from OpenAPI because FastAPI 0.162 represents included routers lazily rather than flattening every child route into `app.routes`. This is a test compatibility correction; no framework route or application authorization behavior changed.

### Validation results

| Check | Latest result |
| --- | --- |
| Complete engine discovery suite | **336 passed, 0 failed**, using the isolated disposable MongoDB endpoint at `127.0.0.1:27029` |
| Complete backend suite | **67 passed, 0 failed** |
| Complete frontend suite | **38 passed across 5 suites** |
| Startup-script checks | **27 passed, 0 failed** |
| Python and JavaScript syntax | `python -m compileall -q engine tests` and the modified backend-route `node --check` passed |
| Frontend production build | **Compiled successfully** |

### Guarded local repair and live API verification

Read-only inspection confirmed the original malformed Judge identity. Live-test preflight subsequently found the same pre-existing signature on Writer. Each record was backed up and repaired independently with an exact ID, role, built-in flag, corrupt slug/name, and revision match:

- `agent_judge`: restored `slug: judge` and `name: Primary Judge Agent`; revision advanced **2 → 3**.
- `agent_writer`: restored `slug: writer` and `name: Report Writer Agent`; revision advanced **5 → 6**.

For both repairs, model configuration and every unrelated field were verified unchanged. Backups and manifests are under:

- `C:\Users\Admin(CCB21)\AppData\Local\Temp\opencode\local-decision-model-repair-b0ebcaqq\`
- `C:\Users\Admin(CCB21)\AppData\Local\Temp\opencode\local-decision-model-writer-repair-6q7btx3y\`

Only the local engine was restarted, with explicit approval and after verifying zero queued/running scans and zero active agent runs. The existing paused run `run_169aed5aba08` was not resumed, cancelled, or modified. Its BSON SHA-256 remained `6cb569b54b255ba1d080cffc0552c47b794087862b289f14db98ed95185df992` before and after restart and after the live smoke test. The restarted engine reported healthy.

Through the real local engine API, the existing registered provider was then assigned sequentially to **Judge** and **Writer**. Both `PUT /api/audit/settings/roles/{role}` calls returned **HTTP 200**, and API read-back confirmed the same provider binding on both roles. The smoke test also verified:

- registry identities, enabled states, and stored secret-material hashes were preserved;
- every non-target agent document remained byte-identical;
- the registered-provider and administrator documents remained unchanged;
- all MongoDB index definitions remained unchanged;
- no external model/provider inference request was made.

Machine-readable evidence is at `C:\Users\Admin(CCB21)\AppData\Local\Temp\opencode\local-decision-model-live-smoke-rb7cv498\live-smoke-manifest.json`. The local smoke test used only the host MongoDB `127.0.0.1:27017/ai-audit-llm`, the local engine, and the local backend registry path. It did not perform production migration, controlled cutover, an external assessment, or MCP execution.

## Integrated baseline retained from the earlier run

The pre-addendum workspace passed the integrated offline/unit/fixture validation and disposable-MongoDB rechecks listed below.

| Layer | Result | Scope |
| --- | --- | --- |
| Engine discovery suite | **332 passed, 0 failed** | `python -m unittest discover -s tests -p 'test_*.py' -v`; completed in 16.376 seconds |
| Focused lifecycle/API/dispatch | **73 passed, 0 failed** | Independent rerun of agent tools, main access, and plan dispatch after cancellation/audit fixes |
| Backend | **67 passed, 0 failed** | Complete `npm test` suite: DB readiness, migration, encryption, storage readiness, RBAC, provider tenancy/pinning/redirects/response parsing, proxy, and outage routes |
| Frontend | **38 passed across 5 suites** | Dashboard, findings, reports, scans, and scan-form workflows; completed in 109.72 seconds |
| Frontend production build | **Compiled successfully** | `npm run build`; optimized JS/CSS generated |
| Startup scripts | **27 passed** | PowerShell/Pester preflight, shared-gateway configuration, and launcher safety tests |
| Python and JavaScript syntax | **Passed** | `python -m compileall -q engine tests`; `node --check` for the modified backend route and provider tests |
| Compose | **Both configurations passed** | Root and `deploy/` `docker compose config --quiet`, using validation-only non-secret environment values |

The full engine command explicitly set `AUDIT_TEST_MONGODB_URI=mongodb://127.0.0.1:27029` and a separate validation database. Mongo integration tests created random disposable database names and cleaned up their own case databases. The unrelated default MongoDB instance and the rehearsal `ai-audit-llm` data were not test destinations.

## Security and correctness regressions included

The 332-test engine run includes the final changes for:

- immutable, tenant-bound registered-provider destination snapshots and per-call Node enforcement before credential decryption or upstream requests;
- malformed/empty HTTP 200 responses becoming errors rather than resistance, canary negative evidence, successful usage, or prior-finding closure;
- structured tool-call-only responses remaining valid;
- sanitized registered-provider registry failures becoming HTTP 503 rather than an empty inventory;
- failed, cancelled, not-tested, missing-evidence, and unavailable-evidence workflows completing with explicit gaps;
- real async callback timeouts, nonterminal retryable blocks, stable resume idempotency keys, and request/target-bound create replay;
- stale active-run dispatch rejection, retry-repairable approval/rejection/suite audit events, exact tool-result replay, and stale agent-run reconciliation without repeating uncertain side effects;
- cancelled/timed-out tool reconciliation on terminal replay, with verified draft recovery or honest `interrupted` outcomes and no repeated uncertain handler;
- deterministic insert-only tool audit identities, original actor attribution, and retry repair for both missing events and ambiguous audit-marker failures;
- scanner parser/timeout/cancellation behavior, disabled MCP/PyRIT policy, evidence validation, dynamic discovery/coverage/reporting, RBAC, preservation startup, and vault readiness.

The backend's 67 tests include per-call provider-pin mismatch rejection before secrets or prompts leave Node, malformed provider responses not incrementing successful usage, and 12 real-Axios loopback redirect cases proving that 307/308 responses cannot forward prompts or credentials to another origin. All six provider chat/test calls disable redirects.

The independent reviewer closed EX-01, EX-02, and EX-03 after source/test inspection and found no concrete high- or medium-severity regression in the scoped remediations. The parent independently ran the focused and complete suites listed above.

## Disposable live rechecks

The existing MongoDB 8 rehearsal container remained bound only to `127.0.0.1:27029`.

- Preservation startup again compared every document before and after: **558 documents in 25 collections** remained unchanged. Registry upgrade, backfill, recovery, and retention were not called; direct maintenance defaults were no-ops. Existing indexes were preserved. The earlier 552-document comparison predated six documented disposable backend fixtures; the increase is not a startup write.
- Engine health was healthy with the restored rehearsal key and returned 503 for a deliberately missing key path without generating a replacement key. Unknown startup mode failed closed.
- A new read-only backend recheck reused existing stored legacy CryptoJS and current AES-256-GCM ciphertext fixtures. Both decrypted with the correct rehearsal key, wrong keys failed closed for both formats, and a missing key failed readiness. User/provider collection SHA-256 snapshots were identical before and after. No provider or target HTTP request was made.
- The original `audit.db`, `audit.db-wal`, and `audit.db-shm` SHA-256 values still exactly match the source manifest after all final checks.

Machine-readable evidence is under:

`C:\Users\Admin(CCB21)\AppData\Local\Temp\opencode\audit-migration-rehearsal-20261214\`

The latest rechecks are `startup-verification.json`, `backend-decryption-recheck.json`, and `source-preservation-recheck.json`. See [MONGODB-REHEARSAL-20261214.md](MONGODB-REHEARSAL-20261214.md) for the migration/resume evidence and provenance.

## Explicit limits and remaining release actions

- No production MongoDB connection, production migration, writer quiescence, controlled cutover, or production credential was used.
- No live scanner, real external provider request, external target request, or MCP execution occurred. Scanner and provider behavior was verified with local fixtures, explicitly loopback-only real-Axios redirect servers, mocked transports, parser goldens, and disposable persistence only.
- MongoDB production authentication/TLS, durable production volumes, replica-set failover, production backup/restore, network policy, and production write concerns remain environment-specific release checks.
- Historical referential gaps and disabled states were preserved deliberately; validation did not silently repair them.
- Frontend React Router future-flag warnings and a Node deprecation warning did not fail tests or the production build; they are upgrade notices, not scanner/security findings.

Production work must follow [PRODUCTION-CUTOVER-CHECKLIST.md](PRODUCTION-CUTOVER-CHECKLIST.md) and requires separate approval, a maintenance window, full production-specific verification, and controlled activation. The green results above are a go/no-go input, not cutover authorization.

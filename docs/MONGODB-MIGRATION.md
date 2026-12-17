# SQLite to MongoDB migration runbook

`audit-engine/engine/mongo_migration.py` is an explicit, operator-run migration. Importing the module or starting the platform does not run it. The running engine uses MongoDB only; it does not write to SQLite or fall back to it during an outage.

## Safety properties

- The migrator opens the source with SQLite `mode=ro` and `query_only`, then uses SQLite's online backup API. The consistent temporary snapshot includes records committed in `audit.db-wal`; migration does not read only the main database file.
- The original `audit.db`, `audit.db-wal`, and `audit.db-shm` are never deleted, truncated, checkpointed, or used as a migration destination. Keep all of them, plus an independent application-consistent backup, after a successful migration.
- Every source document receives a canonical logical-document SHA-256. `_id`, `_rev`, and the derived MongoDB `active_slot` are persistence fields and are excluded; the public `id`, timestamps, evidence, ciphertext, and all other source fields are included.
- `migration_runs` stores the snapshot and per-table manifests. `migration_items` stores each source ID/hash checkpoint. Completion requires exact source-ID counts, target-ID counts, per-table manifests, and per-document hashes.
- `migration_attempts` retains every attempt's inserted/skipped counters and outcome. The report's `inserted`, `skipped`, `attempt_inserted`, and `attempt_skipped` describe only the latest attempt; `cumulative_inserted` and `cumulative_skipped` sum recorded work across all attempts. Cumulative skipped is a work counter, not a distinct-document count, so repeatedly resumed documents can be skipped in more than one attempt. After a hard process kill, the next explicitly acknowledged single-migrator resume marks the prior unfinished attempt `interrupted` before starting a new attempt; it does not leave stale attempts apparently running.
- Before any migration document is written, the migrator establishes every unique index used by the engine store: active-run target, run plan, finding target/fingerprint, skill/tool/agent slug, and framework slug/version. MongoDB therefore rejects pre-existing duplicate keys or incompatible index definitions during readiness, before migration writes. The migrator never drops an index or deletes a conflicting document.
- Writes to engine collections are insert-only. An existing target document is skipped only when both its public ID and logical hash match. A same-ID/different-hash document, changed source snapshot, or uniqueness conflict aborts for manual review; nothing is overwritten or deleted to make it fit.
- Reusing `--migration-id` resumes only the identical source snapshot. An insert or checkpoint interruption can be retried without duplicating records. Use a new migration ID for a deliberately different snapshot.
- The migration covers all 20 engine-owned collections. The seven collections added after the original schema are optional for an old 13-table SQLite source but are migrated whenever present.
- Node-owned `users` and `llmproviders` are not migration inputs or outputs. Their ObjectIds and documents are left untouched in the shared `ai-audit-llm` database.

These safeguards are not a transaction across the whole migration. A failed run can leave inserted documents and checkpoints for resume, but it never rolls back by deleting source or target records. There is no cross-collection transaction for progress bookkeeping: a hard process kill between MongoDB operations can require resume and verification to reconcile state.

The migrator does **not** implement a distributed migration lock and does not claim that concurrent migrators or live application writers are safe. It refuses to run unless the operator explicitly acknowledges writer quiescence and a single migrator with `--acknowledge-quiesced-single-migrator`. Unique indexes are necessary backstops, not a substitute for that operational control.

## Before migration

Use the release-specific [production cutover checklist](PRODUCTION-CUTOVER-CHECKLIST.md) alongside this runbook. It records go/no-go approval, full independent verification, controlled activation, and rollback boundaries; none of those steps is implied by a successful disposable rehearsal.

1. Schedule a maintenance window, stop **all SQLite and MongoDB writers**, and ensure exactly one migrator is running. Do not run old and new application versions as active writers during the switchover. Online backup gives a consistent snapshot, but quiescing writers is necessary for a deterministic switchover and exact-snapshot resume. The run command must include `--acknowledge-quiesced-single-migrator` to attest to these conditions.
2. Make an independent application-consistent backup of the SQLite main database and its WAL. Do not archive only `audit.db` while committed data remains in `audit.db-wal`.
3. Preserve the original engine encryption key (`engine.key`, or the equivalent original `ENGINE_SECRET_KEY` configuration) separately and securely, and restore that same key for the cutover engine. Migrated target ciphertext is not re-encrypted; a replacement key cannot decrypt it. The vault no longer auto-generates a missing key during import, startup, encryption, or decryption. **Never run `initialize_key()` for a migration**: doing so must never replace the original key. Do not bake key material into a Docker image or commit it.
4. Back up MongoDB and record pre-migration counts/identifiers for `users` and `llmproviders`. Preserve `backend/data/users.json` as well; the Node startup migration reads but never rewrites or deletes it.
5. Confirm the effective target database is **`ai-audit-llm`**. An explicit `--database` overrides `MONGODB_DB`, which overrides the URI's default database; if none is set, the fallback is `ai-audit-llm`. Using the same database is what allows the Python engine and Node authentication/provider registry to coexist without copying Node-owned records. Production migration rejects every other effective database.
6. Ensure the MongoDB account can create indexes and write the engine and `migration_*` collections, but do not grant it administrative privileges over unrelated databases. Unique-index creation must succeed before migration can write.

## Run and verify

Run only in the approved maintenance window. This example uses a local, non-secret URI; for an authenticated deployment, provide `MONGODB_URI` through the approved secret mechanism rather than placing credentials in shell history or source control.

```powershell
cd audit-engine
$env:MONGODB_URI = "mongodb://127.0.0.1:27017/ai-audit-llm"
python -m engine.mongo_migration `
  --sqlite-path "data/audit.db" `
  --database "ai-audit-llm" `
  --acknowledge-quiesced-single-migrator `
  --migration-id "sqlite-cutover-YYYYMMDD-01"
```

Use the same migration ID to resume an interrupted run of the unchanged, quiesced source. Do not point that ID at a later snapshot. The JSON report must end with `"status": "completed"`; `verified_documents` must equal the sum of all source-table counts, including zero-count tables. Check `attempt_count`, per-attempt counters, and `cumulative_inserted`/`cumulative_skipped` after every resume. Any conflict or aborted result requires review and resume—never source deletion or a forced target overwrite.

A non-production database is accepted **only for a disposable test deployment**. Opt in explicitly with `--allow-disposable-test-database`, or set `AUDIT_MIGRATION_ALLOW_DISPOSABLE_TEST_DATABASE=I_UNDERSTAND_DISPOSABLE_TEST_ONLY`. Neither option makes an arbitrary production database safe or supported; never use them for cutover. Connection, index, and driver error messages suppress URI credentials and server echoes of document contents.

After completion:

1. Retain the JSON report and inspect every table's `source_count`, `verified_count`, `matched_target_id_count`, and `manifest_sha256`. Extra pre-existing target records are reported in `target_total_count`, not removed.
2. Independently compare source/target counts and sampled canonical hashes, especially records known to have been committed only in the WAL.
3. Confirm `users` and `llmproviders` counts, ObjectIds, and representative records match their pre-migration inventory. Verify existing users can log in and existing providers still decrypt with the correct `ENCRYPTION_KEY`.
4. Restore the original engine key into its durable runtime volume or secret configuration. Start the engine in the default preservation mode with every independent startup action off:

   ```powershell
   $env:AUDIT_STARTUP_MODE = "preserve"
   $env:AUDIT_STARTUP_BACKFILL_DEFAULT_ORGANIZATION = "false"
   $env:AUDIT_STARTUP_RECOVER_INTERRUPTED = "false"
   $env:AUDIT_STARTUP_ENFORCE_RETENTION = "false"
   ```

   `preserve` performs no startup registry upgrade, backfill, interrupted-run recovery, or retention enforcement, leaving historical documents and statuses untouched. Use this preservation startup—not `registry-upgrade`—for the initial post-migration health, hash, and status verification.
5. Confirm `/health` is ready and perform read-only checks of migrated projects, targets, attempts/evidence, findings, plans, agent/workflow data, frameworks, controls, discoveries, remediation tasks, and run/attempt statuses. Recheck canonical hashes before any activation that can rewrite records. Keep the SQLite files and backups unchanged until the rollback/retention policy permits archival.

## Preservation-first activation

The startup controls are deliberately independent:

| Control | Default | Explicit non-default behavior |
| --- | --- | --- |
| `AUDIT_STARTUP_MODE` | `preserve` | `registry-upgrade` runs built-in skill/tool/agent seed and upgrade routines, which may rewrite existing built-in documents. |
| `AUDIT_STARTUP_BACKFILL_DEFAULT_ORGANIZATION` | `false` | Assigns legacy unowned records to the default organization, changing historical ownership metadata. |
| `AUDIT_STARTUP_RECOVER_INTERRUPTED` | `false` | Recovers interrupted execution state, changing historical run/attempt statuses. |
| `AUDIT_STARTUP_ENFORCE_RETENTION` | `false` | Enforces retention, which may delete expired historical records. |

`registry-upgrade` does **not** enable any of the other three operations. Enabling one operational flag does not enable the others. Treat registry upgrade, organization backfill, interrupted-run recovery, and retention enforcement as separate operator-approved actions with separate backups and verification; do not combine them implicitly with initial cutover.

Only after preservation-mode counts, manifests, hashes, statuses, login/provider checks, and ciphertext decryption have been verified should an operator approve a separate `AUDIT_STARTUP_MODE=registry-upgrade` activation and restart. Review the resulting built-in registry diffs deliberately. Perform controlled read/write smoke tests only after the required activation steps. Recovery and retention remain separate later actions, not side effects of registry activation.

## Vault key readiness and fresh installs

A missing, unreadable, or invalid engine key makes engine `/health` return HTTP **503** with vault status unavailable, even if MongoDB storage is healthy. A running process or open HTTP port is therefore not proof of cutover readiness. Restore the original migrated key and recheck health; never respond to a migration key-readiness failure by generating a replacement.

For a **fresh, empty installation only**, deliberately initialize a new durable key once from `audit-engine`:

```powershell
python -c "from engine.vault import initialize_key; initialize_key()"
```

Use the equivalent module invocation in a container, with the durable data directory/volume mounted and appropriate file permissions. Existing valid environment/file key configuration is validated and reused. This command is not a migration step and must not be used to initialize a replacement key for migrated ciphertext.

## Compose secrets and readiness

Both Compose files require non-empty values for:

- `AUDIT_API_KEY` (same value in backend and engine)
- `ENGINE_SERVICE_TOKEN` (same value in backend and engine; fixed across restarts)
- `ENCRYPTION_KEY`
- `AUTH_TOKEN_SECRET`
- `AUDIT_ADMIN_PASSWORD`

Generate independent high-entropy values and supply them through an uncommitted `.env` file or a secret manager. Compose variable interpolation is a configuration-time check, not a secret store. The images copy explicit runtime paths so local `.env` files, SQLite/WAL files, encryption keys, user data, and `node_modules` are not included. The backend legacy data directory is mounted read-only for the startup user migration.

MongoDB must be healthy before the engine starts. The engine health endpoint checks both MongoDB and vault key readiness; it returns 503 when the key is absent, unreadable, or invalid rather than creating one. The backend disables premature Mongoose auto-initialization and explicitly creates the user/provider collections and required indexes only after MongoDB connects, before listening for requests. Provider ciphertext decryption with a wrong key or malformed ciphertext raises a sanitized failure rather than becoming an empty credential. The backend health check requires both a connected MongoDB database and an online engine, and the frontend waits for that backend readiness check. Production deployments must additionally apply their required MongoDB authentication/TLS, network policy, durable key/volume backup, and secret-rotation controls and validate them live.

## Offline tests versus live evidence

```powershell
cd audit-engine
python -m unittest tests.test_mongo_migration -v
```

The suite uses only temporary SQLite databases and an in-memory MongoDB test double. It covers committed-WAL preservation, source/WAL byte preservation, all 20 tables, old 13-table sources, canonical hashes and tamper detection, multiple-resume provenance, idempotence, unique-index ordering/collisions before writes, disposable-database opt-ins, sanitized errors, Node collection ownership, and the explicit CLI/quiescence acknowledgement. It does **not** prove behavior against a real MongoDB server.

Before production cutover, run the same lifecycle against a disposable real MongoDB deployment and validate actual unique indexes, majority/journaled writes, ordered partial-batch behavior, writer-quiescence/single-migrator operational controls, credentials/TLS, health checks, restarts, durable volumes, and application-level login/provider/audit workflows. Never use the production database for that rehearsal. See [the 2026-12-14 disposable rehearsal](MONGODB-REHEARSAL-20261214.md) for recorded verification evidence and its explicit limitations; it is not evidence of a production cutover.

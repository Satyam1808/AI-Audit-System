# Production MongoDB cutover checklist

**Current status: planned, not authorized or executed. The implementation-validation and [execution-security review](EXECUTION-SECURITY-REVIEW-20261214.md) gate is complete; production go/no-go approval and every release-specific checklist item below remain pending.** The [integrated validation record](VALIDATION-20261214.md) and disposable rehearsal in [MONGODB-REHEARSAL-20261214.md](MONGODB-REHEARSAL-20261214.md) are supporting evidence only. They are not a production migration, production security validation, or cutover approval.

Complete this checklist with release-specific evidence. Do not carry forward a checked item when code, configuration, source data, keys, target infrastructure, or the maintenance plan changes.

## 1. Release identity and approval

- [ ] Record the exact backend, engine, frontend, scanner-catalog, skill/tool/agent registry, and migration-tool versions or immutable artifact digests.
- [ ] Record the approved maintenance window, release owner, migration operator, verifier, and rollback decision-maker.
- [ ] Record the production migration ID and the approved target database, which must be `ai-audit-llm`.
- [ ] Supply MongoDB and application secrets through the approved secret mechanism. Do not place credentialed URIs, encryption keys, session secrets, or tokens in this checklist, shell history, logs, or source control.
- [ ] Confirm the current integrated engine, backend, frontend, startup-script, syntax, and Compose validation results are attached to the release. Historical green runs before later edits are not sufficient.
- [ ] Confirm production MongoDB authentication, TLS, authorization, network restrictions, durable volumes, backup/restore, monitoring, and the required write concerns have been validated in the actual production environment.
- [ ] Explicitly approve or reject cutover. A passing rehearsal does not constitute approval.

## 2. Preserve sources and configuration

- [ ] Stop every SQLite writer and every MongoDB writer for the engagement database. Ensure old and new application versions are not active writers at the same time; no dual-write period is supported.
- [ ] Confirm no scan, agent, workflow, migration, retention, recovery, registry-upgrade, or organization-backfill task is active. Ensure exactly one migrator will run.
- [ ] Make an independent application-consistent backup that includes `audit.db`, `audit.db-wal`, and `audit.db-shm`. Record each SHA-256 before migration.
- [ ] Back up the original engine encryption key and the backend encryption/session configuration separately and securely. Never run `initialize_key()` for this migration.
- [ ] Back up MongoDB and inventory every pre-existing `users` and `llmproviders` document, including ObjectIds, complete canonical hashes, disabled states, and required indexes. Preserve `backend/data/users.json` and record its hash.
- [ ] Inventory existing engine collections and documents so pre-existing target records can be distinguished from migrated records without deleting either.
- [ ] Review known historical referential gaps (plans whose targets/runs are absent) and record how they will remain visible as historical gaps rather than being silently repaired or hidden.

## 3. Migrate and independently verify

Follow [MONGODB-MIGRATION.md](MONGODB-MIGRATION.md). The operator command must include the production database and explicit quiescence acknowledgement:

```powershell
cd audit-engine
# MONGODB_URI is supplied by the approved secret mechanism.
python -m engine.mongo_migration `
  --sqlite-path "data/audit.db" `
  --database "ai-audit-llm" `
  --acknowledge-quiesced-single-migrator `
  --migration-id "APPROVED-PRODUCTION-MIGRATION-ID"
```

- [ ] Retain the migration JSON report. Require `status: completed`; investigate every conflict, abort, interrupted attempt, or count mismatch.
- [ ] Require the report's verified document count to equal the full source count across all 20 supported engine tables, including empty tables.
- [ ] Independently re-read the consistent source snapshot and **every** target document. Verify exact public IDs, per-table counts, valid BSON, and canonical logical-document SHA-256 values. Do not rely solely on migrator-written checkpoints or sampled records.
- [ ] Verify required unique indexes and their definitions. Confirm no duplicate or unwanted active-slot records were introduced.
- [ ] Compare every pre-existing Node-owned user/provider document and ObjectId with its pre-migration inventory. Confirm the legacy user JSON hash is unchanged.
- [ ] Re-hash the original SQLite DB/WAL/SHM files and require exact matches with the pre-migration values. Do not checkpoint, truncate, delete, or move them as part of migration.
- [ ] If a hard interruption occurs, keep writers quiesced and resume only the unchanged snapshot with the same migration ID and exactly one migrator. Confirm the earlier attempt becomes `interrupted`, review per-attempt and cumulative counters, and repeat full independent verification.

## 4. Preservation-mode startup and read-only acceptance

Start with all historical-data mutations disabled:

```powershell
$env:AUDIT_STARTUP_MODE = "preserve"
$env:AUDIT_STARTUP_BACKFILL_DEFAULT_ORGANIZATION = "false"
$env:AUDIT_STARTUP_RECOVER_INTERRUPTED = "false"
$env:AUDIT_STARTUP_ENFORCE_RETENTION = "false"
```

- [ ] Restore the original engine key, not a newly generated key. Require engine `/health` to report both storage and vault ready; a listening port alone is not acceptance.
- [ ] Require backend health to confirm MongoDB and engine readiness. Confirm user/provider collections and indexes were prepared without rewrites to historical records.
- [ ] Compare all collections and document hashes before and after preservation startup. Confirm registry upgrade, backfill, interrupted-run recovery, and retention were not invoked.
- [ ] Verify representative and privileged RBAC paths, current MongoDB-backed sessions, disabled-user denial, and cross-tenant denial. Do not infer authorization from UI visibility.
- [ ] Verify stored legacy/current provider ciphertext decrypts with the original backend key where such ciphertext exists. Wrong/missing-key checks must fail closed and sanitized. A configured-key round-trip is not a substitute when historical ciphertext is present.
- [ ] Read migrated projects, targets, runs, attempts, evidence, findings, plans, agent/workflow state, frameworks, controls, discoveries, and remediation tasks. Confirm failed, cancelled, interrupted, and not-tested outcomes remain honest and incomplete work remains `completed_with_gaps` where applicable.
- [ ] Confirm reports/dashboards are pinned to their runs and do not substitute current data for historical evidence.

## 5. Controlled activation

- [ ] Obtain separate approval for each required registry upgrade, organization backfill, interrupted-run recovery, or retention action. Do not enable them implicitly with preservation verification or one another.
- [ ] Back up and capture diffs before each approved mutating action; review every changed built-in, ownership, status, or deleted record afterward.
- [ ] Start only the approved new application writers. Keep the SQLite-backed application offline; do not enable dual writes or SQLite fallback.
- [ ] Run controlled non-destructive smoke tests for login, provider inventory, planning/approval binding, evidence retrieval, reporting, and a deliberately disabled scanner. Do not execute a live scanner or provider request unless separately authorized by the ROE and release plan.
- [ ] Monitor errors, audit events, active-run leases, queue state, and storage/vault health through the agreed observation period.
- [ ] Record final go-live acceptance and retain all reports, manifests, hashes, logs, approvals, and incident notes.

## 6. Rollback and retention boundaries

- [ ] If cutover fails before any new MongoDB application writes, stop the new stack, keep every source and target artifact unchanged, and restore the prior SQLite-backed service only under the rollback owner's approval.
- [ ] If new MongoDB writes occurred, do **not** blindly restart SQLite or overwrite either system. Stop writers, preserve both datasets, and invoke a separately reviewed reconciliation/recovery plan. There is no automatic reverse migration or dual-write safety claim.
- [ ] Never resolve a failed migration by deleting source files, dropping MongoDB collections, replacing Node-owned records, generating a replacement vault key, or forcing same-ID documents to match.
- [ ] Keep SQLite DB/WAL/SHM, independent backups, original keys, migration provenance, and verification evidence until a separate retention approval permits archival or disposal.

## Release record

Fill in without secrets:

| Field | Release-specific value |
| --- | --- |
| Migration ID | Pending |
| Artifact/version manifest | Pending |
| Maintenance window | Pending |
| Source DB/WAL/SHM hashes | Pending |
| Independent backup identifiers | Pending |
| Migration report | Pending |
| Independent verification report | Pending |
| Preservation comparison report | Pending |
| Approvals and observation result | Pending |
| Rollback/retention decision | Pending |

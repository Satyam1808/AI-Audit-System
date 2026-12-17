# Disposable MongoDB migration rehearsal — 2026-12-14

## Scope and isolation

This rehearsal used a temporary `mongo:8 --noauth` container with tmpfs storage, published only on `127.0.0.1:27029`. The unrelated `astra-mongo` instance and the default MongoDB port were not used. No production service was stopped, no production MongoDB connection or cutover occurred, and no scanner or MCP functionality was executed.

The migrator read a consistent online-backup snapshot of the legacy SQLite source. This rehearsal did **not** claim that a live production source was quiesced. The production runbook still requires all writers to be stopped and the explicit single-migrator acknowledgement.

## Source preservation

The original files below were hashed before the online backup and again after migration and verification; all hashes remained identical:

| Source suffix | SHA-256 |
| --- | --- |
| `audit.db` | `624d5dadbc41232f40c590a47610ebb2fdb4e716574c15822575c2f880cc7592` |
| `audit.db-wal` | `54dba39849828c6952e25d9322eed4bb7f17cef87ae75c50fd9f821f23d01e64` |
| `audit.db-shm` | `dc195b826838e101e9812ad712a866060a370a00c5418fedf833c928fd5574e1` |

The read-only snapshot contained **274** documents across the 20 supported engine tables: 2 projects, 5 targets, 5 runs, 126 attempts, 45 findings, 3 settings, 1 pin, 8 skills, 23 tools, 7 agents, 12 plans, 37 audit-log records, and zero records in the remaining supported tables. Snapshot-file SHA-256 was `d42c276dbe78ca8107f9ec13aa5bf51a00f7e3efa3f98e992a1277d656b06837`. The migrator's independent logical-manifest SHA-256 was `4d18f4a9ceb0b23211b3e7af85906988969a177a8924e63bf9b21e6743005481`.

## Completed migration and independent verification

Migration ID `rehearsal-main-20261214` inserted and verified all 274 documents with batch size 17. Verification then independently re-read the snapshot and every MongoDB target document, checking exact public/native IDs, per-table counts, valid BSON, and canonical logical-document SHA-256 values rather than relying only on the migrator's completion report.

The following required unique indexes existed with `unique: true`:

- `runs`: `ux_runs_active_target`, `ux_runs_plan`
- `findings`: `ux_findings_target_fingerprint`
- `skills`: `ux_skills_slug`
- `tools`: `ux_tools_slug`
- `agents`: `ux_agents_slug`
- `frameworks`: `ux_frameworks_slug_version`

Separate Node-owned `users` and `llmproviders` fixtures retained their original ObjectIds and complete documents, including password-hash/ciphertext fields. Migration did not replace or re-encrypt them.

## Hard interruption and resume

A child process was deliberately terminated with exit code 23 after durable inserted-batch progress and 43 item checkpoints. At that point:

- 46 engine documents were physically present;
- the active migration attempt still had its pre-cleanup `running` state, modeling a hard kill;
- no source DB/WAL/SHM hash changed.

Resume with the same migration ID and unchanged snapshot then:

- retained attempt 1 as `interrupted` with an end timestamp;
- skipped the 46 already-present same-ID/same-hash documents;
- inserted the remaining 228 documents;
- completed attempt 2 with cumulative counters of 274 inserted and 46 skipped;
- independently verified all 274 target documents and exact collection counts without duplicates.

This validates the real MongoDB resume path and its provenance; it does not weaken the requirement for a quiesced source and exactly one migrator.

## Preservation-first startup and vault readiness

With `AUDIT_STARTUP_MODE=preserve` and backfill, recovery, and retention all false, startup was executed against the rehearsal database. Every document in every collection was compared before and after: the initial run compared **552 documents in 25 collections**, including engine history, Node-owned records, and migration checkpoints/provenance, and all remained unchanged. A final read-only recheck after the documented backend fixtures had been added compared **558 documents in the same 25 collections** with the same result. The six-document difference is the backend rehearsal data described below, not a startup write. Existing indexes remained present. Index readiness created only the required empty collections/index structures on the initial check; it did not alter historical documents.

Registry upgrade, organization backfill, interrupted-run recovery, and retention were not called. Their direct defaults were also no-ops. An unknown startup mode failed closed. Engine health was healthy with the restored configured key and returned HTTP 503 with vault unavailable when a deliberately missing key path was tested; no replacement key file was generated.

The historical SQLite targets contained **no `enc:` target-connection values**. Accordingly, the engine check honestly performed a configured-key encrypt/decrypt round-trip and did not claim to decrypt historical target ciphertext. Separate backend fixtures exercised stored legacy CryptoJS and current AES-256-GCM provider ciphertext successfully with the correct rehearsal key; wrong and missing keys failed closed without exposing plaintext.

## Backend migration and readiness

The backend processed the real `backend/data/users.json` read-only (one legacy record) plus explicit fixtures for `isActive: false`, `active: false`, and a `disabledAt` timestamp. All disabled representations persisted and could not canonicalize into active identities. An existing MongoDB username conflict retained the original Node-owned document and password hash. Repeating migration skipped every input without writes or password resets. The legacy JSON file hash remained unchanged.

`MONGODB_DB=ai-audit-llm` successfully overrode a deliberately mismatched URI database path. Explicit post-connect storage readiness created/verified provider storage and unique `username_1`/`email_1` user indexes. Both provider ciphertext formats decrypted with the correct rehearsal key; wrong-key attempts for both formats and a missing-key readiness check failed closed. The original Node-owned preservation fixtures remained verbatim. A later read-only recheck reused the existing stored ciphertext fixtures without inserting documents or making any provider/target HTTP request; SHA-256 snapshots of all Node-owned user and provider documents were identical before and after, and all decryption/readiness assertions passed again.

## Evidence files and limits

Machine-readable rehearsal outputs are under the approved temporary workspace:

`C:\Users\Admin(CCB21)\AppData\Local\Temp\opencode\audit-migration-rehearsal-20261214\`

- `source-manifest.json`
- `main-report.json`
- `main-verification.json`
- `resume-verification.json`
- `startup-verification.json` (latest preservation recheck: 558 documents)
- `backend-verification.json`
- `backend-decryption-recheck.json`
- `source-preservation-recheck.json` (final DB/WAL/SHM hash comparison)

This rehearsal did not validate MongoDB authentication/TLS, durable production volumes, replica-set failover, production credentials, production writer quiescence, controlled application cutover, or a production migration. Those remain release activities, not implied successes. The temporary database contains only rehearsal data and must never be used as the production system of record.

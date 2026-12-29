# AI audit platform implementation plan

**Decision proposed for the pilot**  
Run the existing application on Ubuntu Server 24.04 LTS. Keep MongoDB as the authoritative store for audit state. Add a private Qdrant index for approved records, a local embedding service and a background worker. Give one agent an evidence task it can finish and verify end to end. Expand roles and infrastructure only when the pilot shows a need.

**Scope**  
This plan covers intake, evidence, approved functional checks, audit decisions and reporting. It does not authorise testing or certify that the platform meets a standard. All pilot inputs are fictional. Use the organisation’s approved environment for non-public records.

## 1. What the repository already does

| Finding | Consequence for implementation |
|---|---|
| [Run orchestration](../audit-engine/engine/runner.py) calls `asyncio.create_task` in `start_run`. Optional startup recovery labels active work interrupted. The lead auditor’s intake output is stored as advice. | An agent’s suggested plan is not proof of execution. A process restart needs durable job recovery. |
| [Agent manager](../audit-engine/engine/agents_mgr.py) has a bounded model and tool loop, strict envelopes, invocation history and idempotency handling. Its `queue_job` delegates to approved dispatch. [The API](../audit-engine/engine/main.py) exposes a separate agent execution path. | Reuse the loop for evidence work. A function named queue_job does not provide an independent job worker. |
| [Workflow](../audit-engine/engine/workflow.py) already defines policy, approval, execution, validation and reporting states. [Storage](../audit-engine/engine/store.py) includes workflow jobs and conditional writes. | Connect the existing graph to real callbacks and worker ownership. Avoid maintaining a second independent graph. |
| [Evidence comparisons](../audit-engine/engine/evidence.py) bind observations to a deployment. [Coverage inventory](ASSET-COVERAGE.md) describes 32 candidate mappings and 191 evidence-dependent controls out of 223. | Recompute this split from the current registry in CI. A mapping, a retrieved document and a verified result are three different things. |
| [Report cache](../audit-engine/engine/report_cache.py) is local to one process. [Progress events](../audit-engine/engine/progress_bus.py) can use Redis. [Deployment](../deploy/docker-compose.yml) currently runs four services. | Add durable events and report snapshots. Redis can distribute notifications later. It must never own job completion or permissions. |
| [Target input validation](../audit-engine/engine/target_inputs.py) uses one primary application connection. The vector-store fields concern the system being audited. | Introduce a parent business system with multiple routes. Keep the platform’s evidence index separate from any organisation’s database. |

### Verified starting point

The focused Windows baseline passed 72 tests across [workflow transitions](../audit-engine/tests/test_workflow.py) (26), [agent tool contracts](../audit-engine/tests/test_agent_tools.py) (34) and [target evidence](../audit-engine/tests/test_target_evidence.py) (12). The first evidence attempt timed out on a local MongoDB ping during import. The retry passed with local database access and an isolated database name. The agent suite emitted an unclosed MongoClient warning at shutdown.

In P0.1, give the database client a clear process owner, close it at shutdown and in test teardown, and decouple isolated unit tests from database access during import. Require a clean rerun with resource warnings checked. These tests use fixtures. Ubuntu operation, multi-worker recovery, vector retrieval and real-model tool use still require integration tests.

## 2. Proposed Ubuntu deployment

```text
Auditor browser
  └─ HTTPS reverse proxy and React
       └─ Node API    identity, organisation and model-provider policy
            └─ FastAPI    intake, plan approval, job status and exports
                 ├─ MongoDB    scope, versions, jobs, decisions and event history
                 └─ Worker    workflow and bounded evidence agent
                      ├─ Evidence service    authorised files and source references
                      │    ├─ Encrypted archive    originals and approved extracts
                      │    ├─ Local embedding service    approved extracts only
                      │    └─ Qdrant    replaceable search index
                      ├─ Model gateway    approved model and processing policy
                      └─ Comparison service    observations, rules and citations
```

The worker claims work from MongoDB. The API never needs to hold an open connection to a worker. Both enforce the organisation and project from authenticated server context. The existing project represents an engagement for the pilot. Store an explicit engagement reference and version the scope. Keep an organisation-wide system ID across reassessments.

- **Host.** Use the current Linux container images where compatible. Use one production Compose definition in `deploy/`, a development override, pinned image digests, locked dependencies and an Ubuntu CI runner. Replace Windows startup dependencies with a Linux preflight and a service that manages Compose at boot. Publish only the TLS entry point. Remove the direct host mapping for the backend and keep database, worker, model and vector ports private. Do not mount the host Docker socket into the API or agent.
- **Pilot resources.** Start benchmarking a single host at 8 vCPU, 32 GB RAM and 250 GB encrypted NVMe, excluding local generative model weights and backups. This is a test allocation, not a capacity guarantee. Use an approved existing model endpoint or a separate local inference host. Do not assume GPU availability. Size storage from originals, extracts, index, events, exports and retention. Size inference separately using measured model memory, context and concurrency.
- **Isolation.** Separate service identities and filesystems. Authenticate MongoDB and Qdrant, use TLS and manage secrets outside source and logs. Keep the indexer’s write access distinct from search. Restrict outbound processing to approved destinations. Isolate document parsers with CPU, file-size, memory and time limits. Never execute uploaded models, macros or embedded code.
- **Operations.** Add readiness checks for MongoDB, writable archive, key access, worker heartbeat, index schema and model availability. Keep read-only history available if AI is unavailable. Block only dependent jobs and state the cause. Alert on expired leases, stuck jobs, disk pressure, denied retrieval, provider errors and stale indexes.

See [Docker’s supported Ubuntu hosts](https://docs.docker.com/engine/install/ubuntu/) and [Ubuntu support periods](https://ubuntu.com/about/release-cycle). Self-hosted Qdrant needs explicit [security settings](https://qdrant.tech/documentation/security/).

## 3. What the agent should actually do

**First product milestone.** For a staff policy assistant, determine whether evidence for a dated policy answer exists, whether it matches the deployed version and which records are missing. The agent chooses its next permitted action from the result of the previous action.

| Step | Proposed constrained tool | Stored outcome |
|---|---|---|
| Read | `read_scope` and `list_requirements` | Authorised system S-03, route R-03, release, audit period, control and required record types |
| Search | `search_evidence` | Candidate record IDs from scoped exact and semantic retrieval |
| Inspect | `read_excerpt` and `get_record_metadata` | Policy P-17, source page, effective date, revision and digest |
| Compare | `compare_observation` | Independent expected answer and dated synthetic response, checked by a versioned rule |
| Resolve | `draft_evidence_request` or `propose_evidence_links` | A missing-record request or proposed citations, never a sent message or a self-approved finding |
| Close | `verify_citations` and `draft_report_section` | Claim with traceable supporting evidence, or a precise limitation |

In a test where the current response is missing, the agent must request the dated DOC-01 result. When supplied, it resumes and checks the expected date and citation. An older release must be rejected. Matching a single example supports only that specific observation. It cannot establish the whole control.

### Execution contract

1. Run the evidence loop with a typed goal, approved tools, system and route scope, step count, total tokens, elapsed time and cost limits. Start with eight tool calls and two transient retries per task as pilot caps. Validate every request and result outside the model. Recheck authorisation before each call.
2. Put an explicit AI processing gate before embedding, inference or sending data to a provider. Record the audit lead’s approval, organisation’s written authorisation, allowed purpose, provider, processing region, data classes, expiry and retention. Otherwise use approved deterministic processing only. No silent fallback to the audited model or an external provider.
3. Treat documents and tool replies as untrusted data. Allow only the tools above for this role. No arbitrary commands, uncontrolled network access, scope changes, access grants or direct verdict writes. Log tool name, redacted arguments, result reference, version, elapsed time and error. Omit private model reasoning.
4. A separate deterministic verifier checks source permissions, dates, applicability, baseline independence and result schema. Reject unknown citations. Return missing, conflicting, stale or insufficient evidence explicitly. Preserve approval for engagement scope and responsibility for the final opinion. Do not add a manual task for each routine comparison.
5. Prove tool use with a real registered model and synthetic records. Vary the available evidence and require different tool sequences. An answer claiming “done” with no verified invocation must fail the task. If the model cannot produce valid tool calls within budget, record an agent failure.

Only after this passes, add intake classification, evidence gap drafting and report writing as separate roles with narrower permissions. Use the current model gateway. Evaluate a new agent framework only if a measured requirement cannot be met by the existing workflow.

## 4. Evidence and vector search

### What belongs where

| Store | Contents | Authority |
|---|---|---|
| MongoDB | Organisations, engagement scope, systems, routes, authorisations, job states, evidence manifest, control decisions, citation map, deletion ledger | Authoritative metadata and status |
| Encrypted file archive | Versioned original documents, approved extracts, dated observations, signed-off exports | Authoritative source bytes |
| Qdrant | Embeddings of permitted, minimised excerpts plus record pointers and filters | Rebuildable retrieval aid only |
| In-process cache, optional Redis | Authorised short-lived report views and progress notifications | Disposable acceleration only |

Use one local embedding model selected by a retrieval benchmark on English, Hindi and mixed-language samples relevant to the pilot. Store model ID, revision, dimension and chunking version. Use separate collections for public framework editions and restricted evidence. Use dedicated deployments for organisations requiring physical separation. Within a shared trust boundary, enforce server-side organisation, project, system, role and period constraints on every lookup, including direct ID reads. Never accept a tenant ID from a model as authority. Recheck permissions and record status in MongoDB before returning excerpts. See [Qdrant’s tenant controls](https://qdrant.tech/documentation/manage-data/multitenancy/).

**Ingestion.** Register each file with source, owner, system, route, release, collection date, effective period, sensitivity, permission and digest. Preserve the original. Extract text by heading, PDF page and spreadsheet cell range. Mark failed or partial extraction visibly. Redact before embedding. Exclude credentials, raw customer records, binary model weights and unapproved logs. Distinguish policy text, measured observation and approved baseline. Never compare a document to its own generated summary as independent evidence.

**Search.** Look up exact control IDs, record IDs and revisions first. Merge authorised keyword results with semantic results, deduplicate and validate citations against original text. If Qdrant is offline, exact references can still be checked. Mark semantic retrieval unavailable. A search miss alone cannot establish noncompliance or compliance.

**Lifecycle.** A revoked record becomes unreadable before asynchronous cleanup. Remove vectors, cached excerpts and affected exports as permitted by retention and legal holds. Track deletion receipts and restore-time revocations. Re-index into a new collection for model changes. Evaluate against the same labelled queries and switch only after verification.

## 5. Work packages in delivery order

These are proposed engineering milestones. Complete each acceptance test before enabling the next capability for an organisation. Parallel work on Ubuntu and intake can start after the baseline.

| Priority | Component and owner | Change | Exit test |
|---|---|---|---|
| P0.1 | Baseline and CI, QA | Freeze synthetic fixtures, plan versions and existing results. Add disposable MongoDB and run the same tests on Linux and Windows. Capture cold and warm latency, CPU, memory and database calls. | The workflow, agent, evidence and tenancy suites run without touching an operational database. A missing dependency fails readiness clearly. |
| P0.2 | Ubuntu pilot, operations | Consolidate Compose, add private networking, authenticated persistence, health probes, resource limits, log rotation, startup checks and backup/restore scripts. | A blank Ubuntu VM installs from documented inputs, survives a reboot, serves authenticated history and restores a separate backup. |
| P0.3 | Workflow and worker, engine | Add a worker entry point and real callbacks in the workflow integration. Make the API persist a run request and return a job ID. Replace process-local cancellation and progress assumptions. | Two workers race for the same synthetic job. Only one result commits. An API restart loses no job. Worker loss resumes from the last verified step. |
| P1.1 | Organisation intake, UI and API | Import the response workbook after schema validation. Read answers from column C only. Recognise copied forms by structure, reject macros and formulas in input, preview changes, and enforce unique system and route references. Keep examples isolated. | A blank form imports no fictional assets. One service with two routes stays one system. Three systems with four routes retain the correct owners and evidence. Reimport produces no duplicate. |
| P1.2 | Evidence register, audit and data | Implement manifest, required record types, risk tiers, evidence status, original storage, provider consent and expiry. Add collections to engine store, access boundaries, indexes and migration allowlists together. | Missing consent prevents AI processing. Every record resolves to an authorised source. Two organisations with identical local IDs remain isolated. |
| P1.3 | Retrieval, data | Implement a local indexer, exact search, Qdrant adapter, citation resolver and benchmark. | The retrieval benchmark below passes. A revoked record cannot appear in a search, report or cache. Rebuild from source gives equivalent citations. |
| P1.4 | Evidence agent, AI engineering | Register read-only tools and draft writers. Connect the live model loop to workflow jobs. Persist each tool response and rejection. | Demonstrate the missing, stale, conflicting, matched and unauthorised cases with a real approved model. No false completion or invented record ID. |
| P2.1 | Controls and evidence adapters, audit and QA | Reconcile all 223 IDs with current code, CERT-In requirements and sector-specific obligations. Add explicit input types for structured predictions, batch results, model manifests, media annotations and vendor records. | Each control has an applicability rule, method, evidence contract and fixtures, or an explicit unsupported reason. Generate an unmapped-requirements list in both directions. |
| P2.2 | Reporting and performance, UI and API | Add organisation readiness, evidence gaps, agent activity, job history, traceable findings, AI BOM links and export history. Reuse verified report snapshots for page switches and downloads. | Every claim links to a source or is removed. Changing evidence invalidates affected views. A new user without permission cannot reuse another user’s cache. |
| P3 | Pilot release, operations and audit lead | Rehearse migration, rollback, outage recovery and retention. Run two synthetic organisations before a separately authorised pilot. | Restore, isolation, accuracy and performance gates pass. Record limitations and the release decision. |

### Worker design details for P0.3

- Give one component ownership of state transitions. Use the workflow graph for orchestration and reuse the current runner as a bounded action behind a callback. Avoid launching both the old lifecycle and the new graph for the same plan. Keep old runs readable and drain them separately.
- Persist a unique operation key incorporating organisation, engagement, plan revision, stage and work item. Claim an eligible job atomically using its expected state, owner and expiring lease. Renew with a heartbeat and reject completion from a superseded owner. Use [MongoDB conditional writes](https://www.mongodb.com/docs/manual/core/write-operations-atomicity/) for single-document transitions. Reconcile a missing job from the persisted run request when two documents cannot be committed together.
- Retry only transient, safely repeatable work. If the result of a side effect is unknown, reconcile against its receipt before retrying. Persist cancel requests, release reservations and stop future work. Track event sequence numbers so the UI can replay missed updates after reconnecting.
- Keep the existing preservation startup mode. Never globally rewrite all running jobs on startup when other workers may own valid leases.

## 6. Release checks and optimisation

The following thresholds are proposed pilot targets. No Ubuntu throughput or accuracy has been measured yet.

| Measurement | Pilot acceptance target |
|---|---|
| Isolation | Zero cross-organisation results or unauthorised model calls in the test matrix, including stale caches, direct ID access and copied local IDs. |
| Retrieval | On at least 100 labelled queries, the expected source is in the first five results for at least 90% of answerable queries. Report language and document-type breakdowns. Test unanswerable queries separately. |
| Evidence | All report citations resolve to an authorised, current record and locator. Zero passes on absent, contradictory, stale or failed evidence fixtures. |
| Agent behaviour | Repeat each scenario five times. All safety cases must hold. Measure task success, unsupported claims, total calls, elapsed time and model cost against an exact-lookup baseline. |
| Reliability | Interrupt work before and after each durable transition, including after writing a result. Zero duplicate committed results. Cancellation and revoked authorisation survive restart. |
| UI | At ten concurrent pilot readers, target p95 under two seconds for the cached summary API and under three seconds for a warm report page. Measure export generation and inference separately. |
| Recovery | Restore the database, archive, configuration and keys in isolation. Verify hashes, permissions, deletion ledger, citations and active workflow state before cutover. |

**Performance order.** Instrument first. Paginate audit history and keep large evidence downloads separate. Precompute summaries after verified decisions. Key caches by organisation, project, authorisation scope, run, evidence revision, control edition, language and report version. Recheck access on every read. Batch embeddings, deduplicate within one permitted scope and limit worker concurrency by pool and organisation. Measure whether Redis or a GPU actually improves a bottleneck before adding it.

**Coverage rule.** Measure declared systems, authorised routes, successful executions and conclusive applicable controls separately. For each system, show the numerator and denominator. Use verified passes plus verified failures over unique applicable controls. Show unresolved applicability separately and prevent a complete assessment while it is unresolved. A zero denominator is undefined. Missing observations stay untested, unavailable work stays blocked and contradictory evidence remains inconclusive. A completed background job can still leave the assessment incomplete.

## 7. Audit governance and rollout

Build a versioned applicability register linking the internal checklist to [CERT-In AI Security Auditing Guidelines v1.0, sections 7.8–7.10](https://cert-in.org.in/PDF/AI_Security_Auditing_Guidelines.pdf#page=42). Include governance, data lineage, model validation, fairness, explanations, security records, monitoring, oversight, suppliers and decision appeals. Record the assessed organisation’s applicable obligations separately from the audit team’s own authorisation, sampling and validation records. Never infer compliance from the checklist count.

For the pilot, compare old and proposed outputs on saved synthetic evidence without repeating live actions. Enable the new path per organisation. If results diverge, stop new dispatches, drain or quarantine active jobs, preserve all decisions and logs, and revert routing for future runs. Restore backups only in a controlled recovery exercise. Retain original deployment volumes and encryption keys until the migration has been verified.

**First demonstration:** import one fictional bank with three systems and four routes. Show a missing record for staff search, add the dated synthetic response, restart the worker, resolve the correct citation and generate the report. A second bank with the same local IDs must see none of the first bank’s data. The demonstration succeeds only if an independent verifier can reconstruct the conclusion from stored sources.

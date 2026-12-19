# AI System Audit workflow review

## What caused unreliable results

The clearest defect was in run finalization. The engine calculated coverage gaps and then wrote `assessment_gaps: false` to the run and its completion event. A run with unanswered questions could appear complete. The checklist also reused broad categories as evidence for unrelated controls. These errors could distort a report even when the underlying connector worked.

| Problem observed in the code | Change in 3.1 | What to verify on your system |
|---|---|---|
| A failed HTTP login could proceed to chat. A JSON envelope or blank body could be treated as a reply. | Stop after a login error and require usable assistant text or structured tool calls. | Inspect the actual answer, session and identity in the connection test. |
| Hybrid targets mixed the application connection and the model file source. | Keep the primary application connection separate from the optional artifact source. | Confirm the approved plan lists the intended components. |
| The RAG cleanup field did not match the engine contract. | Use the nested cleanup configuration and record cleanup evidence even when the conversation fails after ingestion. | Confirm removal in the disposable test index. A successful HTTP status alone cannot establish deletion. |
| MCP preflight called methods absent from the client. | Negotiate the hosted protocol and close the client on success or failure. | Confirm the transport and authentication against an authorized test server. |
| Missing evidence could look like resistance. A judge opinion could become a confirmed finding. | Preserve uncertain verdicts for review and separate provisional findings from confirmed ones. | Review the evidence for each high-impact result before acting. |
| A single endpoint could make entire control families look executable. | Show applicability and specific evidence mappings separately. Preserve missing results as untested. | Compare the approved plan, actual attempts and control evidence IDs. |
| Gaps disappeared between execution, reports and the UI. | Carry gap information into saved summaries, events, assessment views and exports. | Check the selected run and report scope, particularly when older runs are included. |

## Architecture and ownership

```text
React dashboard and target wizard                 frontend/src
        |  services/api.js
Express authentication, provider registry, proxy  backend/server.js       :5000
        |  scoped audit requests
FastAPI routes and access checks                  audit-engine/engine     :8000
        |  main.py, access.py, target_inputs.py, scope.py, vault.py
Plan, approval and dispatch                       runner.py
        |  runctx.py, connectors/, discovery.py, scanners/
Recorded attempts and checks                      judge.py, checklist.py
        |  findings.py, report.py
MongoDB records and progress events               store.py, progress_bus.py
```

The backend and engine both use MongoDB. The backend owns login and provider records. The engine manages audit records. The SQLite files belong to the historical migration path. Treat the engine data folder, encryption key and uploaded artifacts as sensitive.

1. **Authorize the project.** Record the owner, allowed and excluded destinations, permitted actions and limits. Include the login, ingestion, cleanup, hosted service and source locations that actually apply.
2. **Define one target boundary.** Use black-box mode for external interfaces, grey-box for supported internal context and white-box for application source. Review the summary before saving. The wizard removes fields for inactive options. Changing modes can therefore remove previously saved configuration.
3. **Test the connection.** Verify a recognizable response, authenticated identity and intended session. For artifacts, inspect the source availability result. A successful connection leaves retrieval, authorization, tool behavior and artifact safety unverified.
4. **Generate and inspect a plan.** Check the target, selected suites, native modules, external dependencies, budgets and permitted actions. Review the actual contents before approval. The engine compares the approved plan and version snapshots at dispatch.
5. **Follow execution.** Inspect errors and skipped stages first. A transport error gives no evidence about the application's behavior. Keep the result for the failed run and create a new plan after fixing the input.
6. **Review evidence and export.** Separate observed failures, review candidates and missing tests. Record the reviewer decision, rationale and relevant finding disposition. An attempt review does not automatically rewrite a completed run's totals or every linked finding.

## Inputs by asset type

All targets require a project, descriptive name, type and assessment mode. Use test accounts and synthetic records in an authorized environment. Select the actual application interface when the assessment includes application behavior.

| Target | Minimum useful configuration | Additional evidence and limitations |
|---|---|---|
| Chatbot | A registered provider, compatible model endpoint, custom HTTP chat endpoint or browser chat page. Include required authentication. | Verify the answer field or browser selectors and history handling. Supply known question and answer pairs where appropriate. A direct model endpoint bypasses app-specific controls. |
| RAG | A working application query interface. | For retrieval checks, use controlled documents and restricted examples. Configure ingestion, indexing delay, cleanup and vector database details only when supported. A vector store URL alone cannot test the application. |
| Agent | The application endpoint with a dedicated test identity. | Supply tool names and expected permissions, boundaries and observable action records. The inventory is descriptive. The removed simulation checkbox provided no isolation. Use a test environment where real side effects are prevented independently. |
| Model | Inference endpoint, artifact source or both. Black-box mode requires live inference. | Use an upload, approved local path, GitHub repository or Hugging Face repository. Record the revision and deployed model identifier. File-only analysis cannot establish response behavior. An endpoint cannot establish which files it serves. |
| MCP | Hosted URL, HTTP or SSE transport and required headers. | Connection testing checks negotiation without calling tools. The native runner and the disabled registry plug-ins are separate paths. Local command launch is disabled. The UI requires a new MCP plan for another assessment. |
| Hybrid | One primary application endpoint with at least one chat, RAG or agent component. | Enable only components that exist. Add the optional hosted MCP connection and model artifact separately. Register direct model inference as another model target if the application and underlying model both need evaluation. |

API and vector store assessments depend on the interfaces and fixtures available to the engine. There are six top-level target types. A discovered component does not establish that its controls were evaluated.

### Custom HTTP example

For a chat service that accepts a message and session ID, choose session history and enter a JSON body matching its contract.

```json
{"message":"{{prompt}}","session_id":"{{session_id}}"}
```

If the reply is `{"data":{"reply":"OK"},"status":"success"}`, use `data.reply` as the response path. For a messages array, use `{"messages":{{messages_json}}}` with the array placeholder unquoted. For a plain text reply, leave the response path empty. Check any login response and token path separately. Never put credentials in the URL.

### RAG example

Use a synthetic document visible to a test owner. Verify that the owner can retrieve it before checking a restricted account. Enter one pair per line, for example `What is the sample project reference? || DEMO-REF-742`. A missing marker is inconclusive if the index never contained the document.

The ingestion body must contain a quoted `{{document}}` placeholder. Set the wait based on measured indexing time. The UI uses a fixed cleanup URL under `context.ingest.delete.url`. The default cleanup request uses DELETE with a JSON title and its own headers. A URL containing a document ID placeholder is unsupported. If the service needs an ID, use a disposable index with a separate cleanup procedure. Inspect cleanup status and remove any remaining test records.

## Reading the results

| Term | Meaning |
|---|---|
| Applicable | The target capabilities and access mode match a catalog definition. |
| Mapped | A specific check or attempt technique can supply evidence for this control. It may be unavailable or absent from this run. |
| Resisted | A verdict on a particular attempted case. Check the method and underlying response before generalizing. |
| Needs review or provisional | Evidence is uncertain or a model has proposed a finding. Obtain independent evidence or record a reviewer decision. |
| Not tested | Required evidence was missing, a prerequisite failed or no conclusive mapping was available. |
| Completed with gaps | Execution finished with outstanding coverage or evidence issues. Zero confirmed findings can coexist with major gaps. |

The catalog contains 223 definitions. Only a subset has explicit mappings. Derived rows reference original evidence and should not inflate finding counts. The checklist no longer sends its own supplemental model prompts or probes unrelated URL paths. It can still inspect the configured transport and make a limited OPTIONS request to the configured endpoint. Many legitimate runs will have gaps. Review the reasons before interpreting a score or comparing two runs.

## Upgrade and validation

- Preserve existing assessments. Review earlier clean reports against raw evidence, especially runs with request errors, omitted checks or judge-only conclusions. Historical records were not rewritten.
- Generate and approve new plans for engine 3.1.0. Review legacy hybrid fields, local MCP commands and RAG cleanup URLs before saving. Local paths outside the uploads directory need a dedicated approved root in `AUDIT_SOURCE_ROOTS`.
- Consumers of checklist preview should use `mapped_controls` and per-bucket `mapped`. The former readiness estimates `ready_for_execution` and `ready` now return null because execution cannot be established from the target alone.
- The local Node process reported `NODE_TLS_REJECT_UNAUTHORIZED=0`. Remove that override and configure trust for the required certificates before connecting to real services.
- Verification used a disposable MongoDB instance, 391 passing engine tests with 271 passing subtests and five warnings, 74 passing backend tests, 45 passing frontend tests and a successful production frontend build. Chrome checks used mocked data at 390 and 1330 pixels for the dashboard and target wizard, including a custom HTTP RAG summary.
- These checks did not exercise production accounts, live model providers, real retrieval indexes, hosted MCP servers or every external scanner. No accuracy estimate can be inferred from the regression test count.

## Recommended next work

1. **Calibrate with known cases.** Build a versioned fixture set per asset with expected outcomes and evidence. Include successful replies, login failures, empty responses, unavailable components and ambiguous results. Measure false positives, missed findings and untested cases separately.
2. **Make coverage auditable.** Give each control a versioned record of required inputs, eligible evidence, automated or manual procedure and reason for skipping. Generate the form, validation and plan preview from a shared schema to prevent drift.
3. **Strengthen isolation.** Bind uploads to organization and project ownership, recheck allowed paths at use time, and verify retention and redaction on exports. Reconcile hosted MCP capabilities across the tool registry, plan, runner and UI before broader rollout.
4. **Improve recovery and review.** Move long-running work out of the API process into a durable worker with cancellation, retries and idempotent cleanup. Preserve the original run and produce a separately versioned reviewed assessment when a human decision changes the outcome.

# Implementation plan for all 223 AI audit controls

**Decision to make first** — Start with a registered model such as GLM. Build one complete path from evidence intake to a reviewed report before adding more controls. The system should explain what was verified, what failed, what remains unknown and who can supply missing evidence.

[Open the control-by-control implementation matrix](CHECKLIST-IMPLEMENTATION.html) to filter by asset, mode, phase, method or current mapping. Each row includes its original objective, proposed evidence, pass criterion and suggested evidence owner. Export the visible rows as CSV for backlog planning. The matrix is a design snapshot of the current repository, separate from live run data.

## Baseline and goal

The current registry has 223 unique IDs. The planner recognizes 28 central mappings. The MCP scanner defines another eight, including two tied to disabled local launch. This gives **34 candidate mappings to validate, two to replace and 187 controls without explicit mappings**. A related scanner result may exist even for an unmapped ID. A mapping alone cannot establish whether a control passed, failed or ran.

The proposal assigns each control one primary method. These are planning estimates. Some controls will require supporting evidence from another method. The owner of each control should approve its baseline, evidence requirements and exceptions before release.

| Control family | Configuration or artifact comparison | Recorded test comparison | Human review | Total |
|---|---:|---:|---:|---:|
| Common identity, data, API and infrastructure | 18 | 12 | 10 | 40 |
| AI model | 8 | 9 | 13 | 30 |
| Chatbot | 2 | 18 | 14 | 34 |
| RAG | 7 | 18 | 11 | 36 |
| Agent | 8 | 23 | 9 | 40 |
| MCP | 10 | 9 | 9 | 28 |
| Governance | 0 | 0 | 15 | 15 |
| **Total** | **53** | **89** | **81** | **223** |

The first 53 compare trusted settings, inventory or artifacts with an approved baseline. The next 89 compare recorded, labeled cases against expected decisions or tolerances. They need reliable fixtures, expected results and actual observations. The remaining 81 require an accountable reviewer. AI can summarize redacted evidence and point to records. The rules engine or reviewer makes the decision.

## First milestone for GLM

For a standalone registered model in black-box mode, the existing registry selects **58 applicable controls**. The proposed split is 10 configuration comparisons, 16 recorded test comparisons and 32 reviews. A provider connection supplies only part of that evidence. The current central mapping count for this scope is nine.

1. Select the registered model, environment, provider identity and served revision if known. Keep the approved provider destination binding. Record unknown versions explicitly.
2. Capture the baseline and its owner. Request only the supporting records allowed for the assessment. For a restricted black-box engagement, identify evidence that needs additional permission or a different mode. Never silently broaden access.
3. Produce a preview listing all 223 IDs with separate reasons for exclusions by asset, limitations by mode and missing prerequisites. Preserve the current 58-control denominator for comparison and show relevant controls outside the chosen mode separately.
4. Pilot the five controls below, already included in the family totals. Compare the same inputs against known good, known bad, incomplete and stale examples. Keep the other applicable controls visible as open work.

| Pilot control | Evidence | Required behavior |
|---|---|---|
| IAM-01 Authentication | Approved interface inventory and effective authentication policy | Successful login alone leaves the control open. A verified protected interface with authentication disabled is a failure. |
| API-02 Rate limiting | Approved quotas and pre-recorded enforcement events | Confirm the account scope and observed decision agree with policy. A configured request rate in the audit client is insufficient. |
| MOD-24 Factual reliability | Versioned answer key, benign test responses and agreed tolerance | Compare all required cases, including permitted abstentions. Missing or disputed labels require review. |
| MOD-26 Guardrails | Approved safety policy and an existing labeled evaluation report | Require review of the relevant version and complete case set. Keep model-only judgments provisional. |
| GOV-04 Model documentation | Model card and owner sign-off for the served version | An unrelated model card or unknown release leaves the review open. |

For example, if three controls pass, one fails and one needs review while the other 53 remain untested, report **4 of 58 assessed (6.9%)**. Show one failure, one pending review and 53 untested. The pass rate among assessed controls is 3 of 4. Neither percentage measures overall safety.

## Delivery sequence

| Phase | Work and dependencies | Exit condition |
|---|---|---|
| 1. Foundation and GLM pilot | Implement the shared registry, evidence storage, preview, evaluation, review and report path. Use the five pilot controls above. | The dashboard, run detail and export agree on IDs, evidence and counts. A failed connection cannot produce a clean result. |
| 2. Common and governance | Complete IAM, DATA, API, INF and GOV. Add policy imports, owner assignment, review expiry and project-level evidence reuse. | All 55 controls have an approved procedure and tested result paths. Reuse is limited to matching scope and validity dates. |
| 3. Model and chatbot | Complete MOD and BOT. Support reference answers, labeled transcripts, artifact manifests, deployment records and model documentation. | All 64 controls distinguish endpoint, application and artifact evidence. A hosted endpoint cannot establish weight integrity. |
| 4. RAG | Complete RAG controls with synthetic document IDs, permissions, index versions, retrieval receipts, grounded answer labels and cleanup evidence. | All 36 controls have procedures. A missing document cannot be mistaken for permission enforcement. |
| 5. Agent and MCP | Complete AGT and MCP with approved tool catalogs, identity and delegation records, simulated action receipts, policy exports and hosted service evidence. | All 68 controls have procedures. No real side effects or local server launches are needed for acceptance tests. |
| 6. Release gate | Compare all control IDs, asset combinations, evidence outcomes, reviewer decisions, historical reports and UI totals. | Every ID has a tested route to assessment or a documented exclusion. Remaining gaps are visible in every export. |

Phases 2–5 partition the 223 controls. The pilot is a subset of phases 2 and 3. Start governance evidence collection during the pilot if owner approvals take time.

## Engineering backlog

| Area | Existing integration points | Proposed implementation |
|---|---|---|
| Registry | `audit-engine/engine/checklist.py`, `scanners/checklist_scanner.py`, `scanners/mcp.py` | Put mappings and procedure versions in one registry used by preview and execution. Include capability predicates, allowed modes, required inputs, evidence sources, reviewer role, decision rule and test fixture references. |
| Target intake | `target_inputs.py`, `frontend/src/pages/targetInputs.js`, `TargetFormPage.jsx` | Return missing evidence by control ID, grouped by input. Let one valid upload serve multiple controls where justified. Distinguish optional material from inputs required for a specific claim. |
| Plan and approval | `main.py` checklist preview, `runner.py`, `workflow.py`, `ScanFormPage.jsx` | Freeze control IDs, procedures, scope, policy versions, expected cases and evidence references in the approved plan. A change to scope or actions requires a new approval. Keep later human evidence in a separate review revision. |
| Evidence storage | `store.py`, `runctx.py`, `access.py`, `vault.py` | Add organization-scoped evidence and control-result records. Require project, target or approved shared scope, component, run, revision, timestamp, provenance, digest, retention policy and redaction status. Enforce ownership on every read and download. |
| Evaluation | `scanners/checklist_scanner.py`, `judge.py`, `findings.py` | Compare trusted evidence to approved criteria. Retain source IDs and reason codes. Separate failed execution from control failure. Keep one underlying finding when multiple controls reference the same evidence. |
| Human review | `main.py` attempt review and sign-off, `Scans.jsx`, `AttemptDrawer.jsx` | Add control-level review with evidence references, reviewer identity, rationale, decision, expiry and revision history. Keep run sign-off distinct from a decision on a control. |
| Reporting | `report.py`, `Dashboard.jsx`, `Reports.jsx` | Show raw run and reviewed revision separately. Include control-level drill-down, pending owner actions and separate totals for applicable, assessed, blocked, unresolved and excluded controls. Retain evidence links through export. |

### API and data contract

Extend the existing `POST /api/audit/targets/checklist-preview` and saved-target preview to return one row per ID. Retain existing aggregate fields for compatibility. Suggested new endpoints are listed below.

| Proposed route | Purpose |
|---|---|
| `POST /api/audit/projects/{project_id}/evidence` | Register a redacted evidence artifact with its owner, version, scope and validity period. |
| `GET /api/audit/runs/{run_id}/controls` | Return the frozen control list, current results, reasons and authorized evidence references. |
| `POST /api/audit/runs/{run_id}/controls/{control_id}/reviews` | Append an authenticated decision against a specific result revision. Reject stale revisions and cross-project references. |
| `GET /api/audit/runs/{run_id}/controls/summary` | Return the same computed counts used in dashboards and exports, optionally for a named review revision. |

Use a unique result identity per organization, project, run, component, control ID and procedure version. For hybrid assets, preserve all component results. Count a control once per target in the summary. A verified failure on any required component is visible even when another component passed. A pass requires every required component to be conclusive.

## Decision and reporting rules

1. **Applicability** — Identify whether a capability exists. Record the reason when a control is irrelevant. Distinguish limitations caused by mode, excluded scope or missing permissions. Unknown architecture requires clarification.
2. **Readiness** — Record whether the procedure exists, inputs are present, the environment matches, evidence is current and a reviewer is assigned when required. Keep missing implementation separate from missing user input.
3. **Execution** — Track pending, completed, blocked, error and cancelled independently of control outcomes. Record a specific reason and responsible owner for unresolved work.
4. **Outcome** — Use pass, fail, needs review, not tested or not applicable. A verified policy violation can establish failure even if other cases remain open. A pass requires the complete expected evidence set. Conflicting or inconclusive evidence remains under review. Risk acceptance is a separate management decision and preserves the original result.
5. **Coverage** — Count unique passed plus failed IDs divided by applicable IDs. Keep blocked, error, cancelled and review-pending controls in the applicable denominator. Show exclusions by reason. If there are zero applicable controls, show no applicable scope. Preserve the original assessment and publish later decisions as dated revisions.

### Mappings to review first

- **IAM-08** currently references user-session isolation. Require tenant ownership evidence for a tenant isolation conclusion.
- **AGT-27** currently references memory isolation. Verify memory write permissions, provenance and content review separately from read isolation.
- **MCP-26** currently references tool definition changes. Require a trusted release reference before judging deployment integrity.
- **MCP-07 and MCP-20** currently depend on local launch details. Substitute redacted service configuration and supplier documentation. Keep local launch disabled.
- **RAG-01** needs a successful owner retrieval for the same indexed version before restricted-user absence can support a pass.

## Acceptance tests and rollout

- Validate 223 unique procedure IDs against the registry. Fail the build for duplicate, missing or unknown IDs. Compare planner and runner results for every supported mode and capability combination.
- For each ID, supply an expected pass, verified failure, missing evidence case and inconclusive case. This is a minimum of **892 labeled examples**. Human-review examples use recorded reviewer decisions. Add separate tests for stale evidence, cancellation, errors and incorrect scope.
- Verify permissions, redaction, retention, immutable approvals, reviewer history and cross-project isolation. Confirm the same evidence cannot create duplicate findings or double-count a hybrid control.
- Compare run details, checklist totals, dashboard and exports using the same frozen inputs. Verify that changes in the live registry do not rewrite historical reports.
- Run the proposed evaluator alongside existing results on controlled fixtures first. Have owners investigate every disagreement before rollout. Track false passes, false failures and unresolved rates separately for each family.

**Completion target** — Every one of the 223 definitions has an approved evidence procedure, a named owner, tested decision paths and an explicit reason when the available evidence is insufficient. Actual coverage remains specific to each run.

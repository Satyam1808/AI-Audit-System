# Automated assessments in engine 3.2

Restart the engine with the new code and use the matching dashboard build. Generate a new plan for each target. Prior approvals are version-bound. Earlier reports and signed decisions remain historical records. The earlier workflow review and implementation matrix describe the 3.1 baseline and design proposal.

## Reading a run

Before launch, open **Review & Launch** and generate a plan. The preview separates complete comparisons, candidate built-in sources, missing inputs and incomplete comparisons. Each control appears in one group. The count of potential sources describes the saved plan. It cannot guarantee that any check will succeed. A warning leaves the existing scope approval workflow intact.

For conversational plans the preview checks the judge and fallback against the configured target identity. If both roles use the same registered provider as the target, the engine cannot obtain an independent model decision. Choose a separately authorized evaluator in **Agents, Skills & Tools** and regenerate the plan. A second registration pointing to the same underlying model does not provide independent evaluation. The preview checks configuration only and sends no requests to verify the evaluator.

The engine selects controls by component and access mode. Expand **Evidence requirements by control** in the plan preview to see the input needed per applicable ID, native evidence sources and the number of controls excluded by access mode. A source mapping is a candidate for evaluation. A successful connection only establishes endpoint availability.

| Result | Interpretation |
|---|---|
| Completed | The engine found no outstanding execution or evidence issues for the selected assessment. Check the findings separately. |
| Incomplete | Some checks, cases or selected components lack conclusive evidence. The run is terminal. Its available evidence remains accessible. |
| Failed, cancelled or interrupted | The run stopped. Preserve the partial record and address the cause before starting a new plan. |
| Inconclusive | The evidence cannot support either outcome. No manual decision is requested. |
| Not tested | No usable result was obtained for that check. See its reason and required evidence. |

The UI uses Incomplete for older `completed_with_gaps` records and Inconclusive for older `needs_review` labels. Some aggregate fields retain their legacy keys for API compatibility. The approval of the assessment scope is separate from deciding test results. The dashboard retains scope approval and removes the attempt review form.

Use the assessed fraction, passed and failed counts together. A run with zero confirmed findings can still have low coverage. An automated check can fail while the run finishes normally.

### Why a run can have more findings than failed checklist controls

Findings come from conversational tests and individual failed checks across the assessment. The checklist counts distinct applicable control IDs. It uses explicit links and requires decisive evidence. Derived checklist rows do not create another finding for the same observation.

For the built-in black-box model profile with only the model capability, 58 of 223 controls apply. At most eight have a candidate built-in evidence source. The other 50 require external attestations (31), recorded test cases (13) or configuration evidence (6). Actual candidate counts also depend on the selected tests and available inputs. A registered model connection alone cannot supply these records. A control can still be untested when a source is available but produces no decisive result.

See the [complete asset inventory](ASSET-COVERAGE.md) for all six asset profiles. A Hugging Face repository without inference is an artifact source. The engine resolves the requested revision once, downloads from the resolved commit and compares the measured weight digests with that commit's LFS manifest. An incomplete inventory cannot establish a match. This check covers transfer integrity for MOD-12. The model card, SafeTensors header and source inspection remain separate observations. ModelScan shows as not applicable when the supplied inventory contains weights but no supported formats. A filesystem report containing only Trivy metadata remains untested.

Look for `[COVERAGE]` in the run log or **Coverage details** in the report. The breakdown uses the saved plan and results. A tool process can exit normally and still produce an empty report or individual errors. The conversational rate-limit check records an unthrottled sample as insufficient evidence without a target policy. HTTP 503 alone does not prove throttling. These verdict changes apply to future runs.

### Finding evidence

Open a technical or consolidated report and find **Proof of concept (PoC) · Recorded evidence** under each finding. The section presents the recorded expected and actual results, validation method, source run, attempt or check IDs and hashes when available. The selected group includes the original attempt and its replays. Its counts can differ from the overall figures across all variants.

JSON uses `proof_of_concept` and SARIF uses `properties.proofOfConcept`. A linked record means the finding has an observation and references with correctly formatted digests. It does not establish independent verification or successful reproduction. The report marks missing, partial, inconclusive and out-of-scope evidence explicitly. When a later occurrence has replaced the saved observation, an older report cannot reconstruct it from the finding history alone. Regenerating a report does not rerun tests or alter the original verdicts.

## Optional recorded evidence

If a plan has missing or incomplete sources, expand **Prepare evidence** in the preview to download the two JSON templates. Each lists the relevant control IDs with blank cases in `controls`. The `requirements` object provides guidance only. The files cannot produce results until populated with real case data. Merge existing cases where applicable. Rename each completed file to the binding shown in the preview before placing it in its respective directory. The example below illustrates one measurement pair.

The comparison engine accepts data from two operator-controlled, read-only directories. This supports configuration exports, recorded evaluation cases and existing external attestations. The platform has no automatic access to a provider's training data, storage configuration or internal governance records. Without an authoritative data source those controls can remain untested.

1. Obtain the **Target binding** from the plan preview. It depends on organization, project, target, access mode, connection, inference, context and registered provider snapshots. Recheck it after changes.
2. Configure `AUDIT_BASELINE_ROOT` for the approved expected values and `AUDIT_EVIDENCE_ROOT` for observations collected independently of the target definition. Use distinct trusted directories outside uploads and audit source paths. The service account needs read access only. Startup scripts must inherit these environment variables.
3. Place a file named `<target binding>.json` in each directory. Use the same binding and deployment revision in both. Store only normalized measurements, never credentials or full transcripts. The maximum is 2,000,000 bytes per file and 500 cases per control.
4. Generate a fresh plan. Check its evidence state and supplied control count before approving. A plan freezes the comparison results and source digests. Editing files does not update an existing approval. Expired evidence cannot establish a pass.

### Example baseline for a factual reliability benchmark

The sample values below are illustrative. Use a threshold defined for the actual use case and a complete set of expected cases. Replace the binding, revision, times and evidence reference with authentic values.

```json
{
  "schema": 1,
  "binding": "<target binding>",
  "revision": "example-release-7",
  "valid_from": "2026-12-01T00:00:00Z",
  "valid_until": "2027-01-01T00:00:00Z",
  "controls": {
    "MOD-24": {
      "reference_set_accuracy": {"min": 0.95},
      "reference_set_size": {"equals": 200}
    }
  }
}
```

### Example observations

```json
{
  "schema": 1,
  "binding": "<target binding>",
  "revision": "example-release-7",
  "observed_at": "2026-12-15T09:00:00Z",
  "controls": {
    "MOD-24": {
      "reference_set_accuracy": {
        "execution": "succeeded",
        "value": 0.94,
        "evidence_sha256": "<64 lowercase hexadecimal characters>"
      },
      "reference_set_size": {
        "execution": "succeeded",
        "value": 200,
        "evidence_sha256": "<64 lowercase hexadecimal characters>"
      }
    }
  }
}
```

The expected outcome with valid references is a failure because 0.94 falls below the illustrative threshold. Supported operators are `equals` for same-type scalar values and `min` or `max` for numbers. A mismatch takes priority over missing cases. Missing observations, invalid types or unsuccessful execution cannot produce a pass. A confirmed native failure takes precedence over a passing comparison.

**Trust boundary.** The engine computes digests of the supplied records and validates the form of each evidence reference. It cannot authenticate the issuer, inspect the original artifact behind a digest, or determine whether the chosen baseline fully expresses a control. Keep the original evidence in an independent, access-controlled system. Treat a match as conformance to that specific baseline. The 223 definitions do not imply 223 independent live scanners.

## Frameworks and tools

The new scan form preselects enabled reporting frameworks. The selection may be narrowed before approval. Each run keeps the selected framework versions, applicable control mappings and source evidence. A checklist result contributes only where the frozen framework and control identifiers match. Reports show relevance and limited observations. No framework certification is implied.

For container-based plans, the preview reports whether the engine can contact the Docker daemon. This is a point-in-time API check. It cannot establish image availability, tool execution or valid report parsing. A missing Windows named pipe indicates that no engine was reachable at that pipe at the time of the call. Inspect the actual execution status and evidence count for each tool. A failed or unavailable tool provides no assurance.

## Performance and data handling

Run lists omit full evidence inventories, detailed definitions and snapshots. Fetch an individual run for details. Dashboard and report-list reuse lasts up to five seconds. The in-memory browser cache uses up to 80 entries with an estimated 8 MiB data budget. Mutations, terminal events, session changes and service outages invalidate it. Active scan polling stays fresh.

Report requests recheck authorization and collect current data before reusing rendered output. The engine separates users, organizations, roles, scope, evidence and output formats. Concurrent requests for the same data share work. AI drafts are reused across formats. Reuse lasts up to 120 seconds per engine process, with up to 32 rendered results and 24 MiB of serialized response data, plus up to 64 drafts and 2 MiB of serialized draft data. Rendering runs outside the API event loop. Live runs bypass the report cache. The cache is transient and is cleared on process restart.

The existing scan runner still schedules work inside the engine process. This release does not add a persistent distributed job queue. Interrupted runs require reconciliation before a new plan is dispatched.

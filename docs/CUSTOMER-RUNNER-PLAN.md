# Customer-run AI assessments

**Decision for the pilot** — Give each organization a small, signed scanner with a local setup screen. Keep the audit console, engagement approvals, model registry, evaluator, report generation and authoritative records on the auditor's infrastructure. Start with one non-production HTTP chatbot, synthetic questions and known answers. Require no inbound customer firewall rule.

**Status** — Proposed design for the current 3.2 working tree. The [offline preparation guide](customer-scan-preparation.html) shows the fields and evidence by asset. It cannot connect to a target or run a scan.

## 1. What the organization would do

1. **Accept the engagement.** The auditor approves a scope envelope covering asset aliases, permitted activities, time window, maximum volume and data-sharing options. The customer names a local operator and approves exact destinations, exclusions, test accounts and a stop contact. Both can narrow the scope.
2. **Install and pair.** Import a signed package on a dedicated customer VM. Pair with a single-use invitation and confirm the displayed organization, engagement and device identity on both sides. Bind the setup UI to loopback, protect it with a local session, origin checks and CSRF protection. No auditor dashboard account is needed.
3. **Choose the asset.** The operator enters the endpoint, local secret references and any evidence in the customer's environment. The local wizard validates only the selected fields. It shows which checks are possible, which need more evidence and who should supply it. Never require an entire repository or document collection to proceed with a narrower assessment.
4. **Preview and authorize.** Within the approved envelope, run a harmless connection check using synthetic data. Show the captured answer locally, along with the proposed checks, estimated volume, exact outbound fields and a sample export. The auditor approves the plan summary and the customer approves the bound local version. A standing auditor approval may cover a specific immutable pilot template. The customer starts and can immediately stop the run.
5. **Follow the run.** Both sides see progress, reason codes, missing records and synchronization state. The customer keeps detailed evidence. The auditor sees approved observations and a record of every planned item's disposition. Request a particular missing record by ID if necessary.
6. **Close.** Reconcile results, resolve any outstanding cleanup, issue the report with limitations, revoke access and apply the agreed retention policy. A correction creates a new linked run. Never change an approved historical result in place.

### Example of the customer experience

An organization selects **HR assistant · chatbot · black box · results only**. Its operator enters the private URL and local test-account reference, identifies the response field and adds approved synthetic questions. A deterministic check can compare a reply with an approved exact answer locally. The auditor receives the case ID, match outcome, evidence reference and timing. The question, answer, token and URL remain inside. If semantic evaluation needs text, the screen offers a separate excerpt approval or records the limitation. The organization can proceed without providing model weights or employee records.

## 2. Where the work happens

```text
CUSTOMER NETWORK                                  AUDITOR NETWORK

Local operator                                    Auditor dashboard
     |                                                   |
Local wizard ---- customer secrets                Scope, approvals, reports
     |                                                   |
Local policy + runner ---- outbound HTTPS 443 ---> Runner gateway
     |    |                mutual TLS                |          |
     |    +-- encrypted event queue             Run ledger    Evaluation queue
     |    +-- evidence archive                       |          |
Approved test asset only                         MongoDB     Private LLM worker
                                                               |
                                                         Approved model
```

The runner asks for pending approvals, cancellation and acknowledgements. The gateway responds over the same request. The customer selects local assets. Central messages can reference approved check IDs and bounded parameters only. No shell, arbitrary scripts, remote file read, uploaded plugins, network forwarding or server-selected destinations. The auditor cannot browse customer systems.

| Connection | Suitable when | Decision and cost |
|---|---|---|
| Outbound HTTPS with mutual TLS and long polling | Customer permits one audit hostname over TCP 443 | Default. Works with short polling if proxies time out. Validate proxy support for end-to-end client certificates. No general network route. |
| Customer VPN or self-hosted WireGuard / NetBird | Policy requires a private gateway | Keep the same application protocol and device authentication. Permit runner → gateway TCP 443 only. No subnet routes, peer-to-peer customer access, exit nodes or management access. Account for VPN control traffic, NAT and lifecycle operations. |
| Signed offline bundle | Direct outbound traffic is prohibited | Exchange an approved plan and encrypted, signed result bundle through customer-approved media. Verify recipient, run ID, expiry and replay protection. No live progress, remote stop or online evaluation. If all export is forbidden, the customer retains the report locally and remote assurance is unavailable. |

Outbound runner patterns are established in [GitHub's connectivity requirements](https://docs.github.com/en/actions/reference/runners/self-hosted-runners) and [GitLab's long polling design](https://docs.gitlab.com/ci/runners/long_polling/). Use the communication pattern only. A generic CI job executor would allow substantially more actions than this product requires. [WireGuard uses UDP](https://www.wireguard.com/) and may need [NAT keepalives](https://www.wireguard.com/quickstart/). [NetBird documents an initial allow-all policy](https://docs.netbird.io/use-cases/security/implement-zero-trust). Replace it and test isolation before enrolling customers. A general reverse tunnel adds unnecessary reachability.

**Network contract.** Only the synchronization process needs the audit hostname. Give the local executor access to approved target and identity services only. Restrict destinations at the customer firewall and in the connector, including redirects, browser subresources, DNS changes and IPv6. Block cloud metadata and unrelated local services. Use a customer CA for internal HTTPS. Package dependencies, rule data and image updates separately. Disable runtime pulls, telemetry and unrelated cloud calls. Any external target, repository or identity provider needs its own explicit approval. Test with an egress allowlist and verify actual traffic.

## 3. What crosses the boundary

Choose a profile per engagement and permit stricter rules for each asset. Display recipients, processing location, expiry, retention and actual fields before approval. Separate permission to share with the auditor from permission to submit content to a model or subprocessor.

| Profile | Auditor receives | LLM use |
|---|---|---|
| Results only, default | Opaque asset ID, capability flags, plan and package versions, structured activity events, check measurements approved for export, evidence references, coverage and limitations | Optional summary of approved structured data only if permitted. No text-based judging. |
| Approved excerpts | Above plus individually approved, locally redacted synthetic question, response and relevant reference excerpt for a particular case | Central evaluator receives the minimal approved fields for that case. No full conversation by default. |
| Offline | Same export choices in a reviewed bundle, or no export | A later permitted import can trigger central review. Strict local-only use requires deterministic checks or a separate customer-owned evaluator with its provenance disclosed. |

**Always local by default.** Real hostnames, paths, secrets, headers, cookies, credentials, internal prompts, customer source, weights, raw records, full replies, screenshots, tool output and stack traces. Never export authentication material, including through debug logs or report attachments. Never put customer secrets in the browser's persistent storage. Keep secret values in a customer-managed vault or OS credential store. Use temporary, minimally privileged test identities.

**Complete activity history.** Implement a separate structured journal. Existing [conversation logging](../audit-engine/engine/scanners/conversation.py) includes prompt and reply text and [RunContext](../audit-engine/engine/runctx.py) uses a bounded log buffer. Forwarding those logs would disclose content and can lose older events. Build outbound objects from allowed fields only. Reject unknown keys, arbitrary strings, nested raw data and excessive sizes. Validate again at ingestion. Apply the same policy to metrics, crash reports, reverse proxies, backups, exports and AI BOMs. See [OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) and [OpenTelemetry sensitive data handling](https://opentelemetry.io/docs/security/handling-sensitive-data/).

Example of an allowed activity event, with illustrative identifiers

```json
{
  "schema": 1, "run_id": "r_102", "plan_id": "p_17", "lease_epoch": 1,
  "seq": 42, "event": "case_finished", "case_id": "qa_07",
  "result": "inconclusive", "reason": "reply_unusable",
  "duration_ms": 820, "evidence_ref": "ev_39"
}
```

Record enrollment, approvals, preflight, start, every attempt and retry, validation, skip, error, stop, cleanup, evaluation and final counts. Use server receipt times and local observation times. Report synchronization separately from assessment outcome. Keep original evidence encrypted locally with role-based access and deletion receipts. Define retention before launch for local details, central metadata, model requests and backups. For the pilot, use synthetic records, disable provider content logging where supported and purge temporary excerpts after evaluation. If the configured provider cannot meet the agreement, disable that route.

## 4. Keep the auditor's LLM private

**Separate the two models.** The customer's model is the target and uses customer credentials locally. The auditor's model evaluates approved evidence inside the auditor environment. Never place its weights, credentials, endpoint, provider list, private instructions, engine service token or general inference capability in the customer package. Assume the customer administrator can inspect every installed file, request and test shown to their target.

1. Accept a typed observation for a previously authorized case. The server derives the organization, project, device and case from authenticated state. Check consent, plan version, case type, evidence size, expiry and remaining evaluation allowance. Customer input cannot select a model, role, destination, system message or tool.
2. Only an internal worker creates inference jobs. Resolve the auditor-owned evaluator through an explicit service-side policy per engagement. Keep the existing tenant checks on [provider routes](../backend/server.js) intact. The runner gateway has no route to those APIs. Never make the auditor provider an ordinary provider of the customer organization. If a separate provider owner is required, use a dedicated internal evaluator service identity and a grant for this purpose only.
3. Pin the evaluator version, rubric and processing policy. Verify independence from the assessed model using an approved deployment identity or independent attestation. A local alias alone cannot establish independence. If uncertain, record the limitation. Disable fallback to the customer's target and unapproved providers. Keep general agent execution, generative test creation and adaptive behavior out of the pilot.
4. Treat text as untrusted evidence. Use fixed instructions, no tools, no retrieval or shared conversation history, a bounded structured result and strict validation. Apply per-case deduplication, token, concurrency and cost limits. Store the decision and evidence link centrally. Return only an acknowledgement and permitted status to the runner. This limits use as a model proxy even by a modified client. See [OWASP guidance on untrusted model input and output](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html).
5. Preserve deterministic results. Model-only signals remain provisional. Missing consent, loss of essential context through redaction, provider failure or an invalid response leaves dependent cases untested or inconclusive. Surface the reason. Never infer a semantic verdict from a digest.

**Important constraint.** A centrally configured model may itself call an external vendor. Verify its actual hosting, region and retention before enabling excerpts. A VPN protects the route and does not prevent the recipient from reading the data. A private evaluator cannot assess content it never receives.

## 5. Asset wizard and evidence quality

The [preparation guide](customer-scan-preparation.html) filters the current registry by asset, components and access level. Treat this as an intake inventory. In the actual wizard, recalculate readiness after the local preflight, selected modules, approved cases, available evidence and evaluation policy are known.

| Page | Required for the selected path | Additional evidence when relevant |
|---|---|---|
| Engagement | Organization and project from pairing, asset alias, environment, revision, owner, audit mode, authorization window, allowed actions, exclusions, rate and request limits, sharing and retention policy | Business purpose, audience, data classification, sector, escalation, frameworks, stricter local limits |
| Live connection | Choose HTTP, browser or customer inference API. Validate authentication locally and inspect an actual synthetic response | HTTP method, body, reply and tool paths, history, login steps, trusted CA, selectors, model ID, secondary test identity as applicable |
| Chatbot | Primary connection, session behavior | Approved questions and answers, exact or semantic comparison, policy limits, escalation and isolated test sessions |
| RAG | Primary connection, intended knowledge sources | Classification, independent reference answers, citation records, synthetic tenant fixtures, retrieval configuration, vector observations. Any temporary ingestion requires separate approval and verified cleanup. |
| Agent | Primary connection, allowed actions and human approval rules | Tool inventory, permissions, step and egress limits, side-effect-free scenario records. Never execute real transactions for the pilot. |
| Model | Inference endpoint in black box. In grey or white box choose inference, local artifact or both | Read-only artifact path, archive or approved repository revision, manifest, provenance, license and evaluation records. Artifact checks alone cannot establish runtime behavior. |
| MCP | Hosted HTTP or SSE URL, transport and local auth | Capability inventory, permission matrix and approved session observations. No local command launch. A handshake proves connectivity only. |
| Hybrid | One primary application with chatbot, RAG or agent. Select additional components explicitly | Combine fields and deduplicate control IDs. Use linked targets for separate deployments or independent model endpoints. |

Black box excludes internal settings. Grey box adds permitted context and fixtures. White box can add a read-only application source root. API, vector store and infrastructure evidence attaches to the relevant target. Distinguish a declared setting from an observed result. Several fixtures in [the coverage inventory](ASSET-COVERAGE.md) require integrations the form cannot currently provide. Hide unsupported execution options and surface the associated gap.

**Make requests smaller.** Group missing controls by record and owner. A system owner can provide one approved configuration snapshot for several controls, with a separate rule and evidence pointer for each. The auditor controls expectations and validity dates. Observations come from a separate authorized source. Reuse [evidence comparisons](../audit-engine/engine/evidence.py) on normalized cases, checking binding, revision, freshness and completeness. Keep original documents local. Include how each record was obtained and whether an auditor independently verified it. A device signature establishes origin and integrity, never the truth of a customer-controlled machine's measurements. For higher assurance arrange a witnessed sample or an independent system export.

**Coverage limit.** The current [registry](../audit-engine/engine/checklist.py) has 223 controls. At most 32 have a candidate built-in link across all capabilities. The remaining 191 call for 77 recorded case sets, 72 attestations and 42 configuration records. A black-box chatbot has 66 applicable controls and at most 14 candidate links before module selection. The pilot may support fewer. These are inventory counts, never a forecast of passes.

Report applicable, assessed, pass, fail, inconclusive, untested and excluded counts separately. Assess each applicable ID once. Show the assessed fraction as (pass + fail) / applicable, with no percentage for an empty scope. Record missing evidence and unavailable modules as gaps, preserve confirmed failures and use **Incomplete** when required results are missing. Preserve cancelled, interrupted and failed outcomes separately. See [current result semantics](AUTOMATED-ASSESSMENT.md).

## 6. Implementation boundaries

| Current implementation | Proposed change |
|---|---|
| [React form](../frontend/src/pages/TargetFormPage.jsx), [payload builder](../frontend/src/pages/targetInputs.js), [Python validation](../audit-engine/engine/target_inputs.py) | Extract versioned field definitions and validation fixtures. Build a separate local UI with no provider administration, general dashboard or remote target save. Use a separate allowlisted export format. |
| [Plan creation and execution](../audit-engine/engine/runner.py), [scope](../audit-engine/engine/scope.py) | Extract a pure local planner and explicit check interface. Keep endpoint resolution, credential use and scope enforcement local. Existing plan creation depends on full targets, provider snapshots and local runtime state. Do not send a dummy target through it. |
| [Evidence binding](../audit-engine/engine/evidence.py) | Preserve existing local target binding. Add a versioned remote plan identity tied to device, engagement, opaque asset revision, approved checks, policy, baseline and package versions. Keep the private mapping local, using a random version identifier and local change detection. Avoid public digests of passwords and other guessable values. Invalidate approvals on material changes. |
| [Workflow](../audit-engine/engine/workflow.py), [storage](../audit-engine/engine/store.py), [progress](../audit-engine/engine/progress_bus.py) | Extend the existing job lifecycle with durable leases, event storage, deduplication and reconciliation. The current in-process task and UI events cannot guarantee remote delivery. Publish dashboard progress after durable writes. |
| [Judge](../audit-engine/engine/judge.py), [agent roles](../audit-engine/engine/roles.py), [plugin execution](../audit-engine/engine/runner.py) | Separate local deterministic checks from deferred model decisions. Provide a dedicated evaluator input type. Disable target fallback, private model bridges and arbitrary agent or tool dispatch for remote runs. |
| [Reporting](../audit-engine/engine/report.py) and [AI BOM](../audit-engine/engine/aibom.py) | Import validated observations under a distinct remote provenance. Recompute outcomes centrally where evidence permits. Label locally attested results and withheld fields. Never fabricate missing inventory or transcripts. Keep a versioned report snapshot. |

### Device and event protocol

- **Enrollment** — The package contains public verification material only. Generate a device key locally. Redeem a short-lived, single-use invitation bound to the engagement after identity confirmation. Use a pinned bootstrap trust root and short-lived client certificates. Renew automatically while approved. Check device status on each request, revoke centrally and deny renewal at closure.
- **Approval** — Keep the private plan on the device. Exchange a signed public manifest containing opaque IDs, versions, allowed case list, bounds, timing and sharing policy. Both sides bind their approval to the same manifest. Local policy can always veto a case. Recheck immediately before execution. Treat disconnected offline approval as a separate explicit mode.
- **Delivery** — Expose only enrollment, manifest submission, claim, heartbeat, event batch, approved excerpt and finalization operations on the gateway. Enforce tenant and engagement from device identity, never caller-supplied headers. Atomically lease one job to one device. Use a monotonically increasing lease generation to reject stale workers. Start with 15-second heartbeats and a 60-second lease, then tune under customer proxy conditions.
- **Recovery** — Persist an encrypted local outbox before sending. Deduplicate on organization, run, device and sequence. Accept identical retries, quarantine conflicting duplicates, acknowledge only contiguous durable records. Keep the original generation on delayed events and reconcile expired runs separately. On lease loss stop starting cases, bound in-flight work, preserve partial evidence and require explicit recovery. Never replay a possibly completed action automatically. The local stop works without connectivity.
- **Completion** — Verify the signed final manifest against expected cases, ordered events, retries, evidence references and cleanup status. Missing records trigger resynchronization or an explicit incomplete result. Keep pending central evaluation separate from local execution. A closed connection is never a completion signal.

## 7. Open-source components and deployment choices

| Need | Pilot choice | Rationale |
|---|---|---|
| Package distribution | Signed OCI image or offline archive, [Cosign](https://github.com/sigstore/cosign) | [Verify signatures](https://docs.sigstore.dev/cosign/verifying/verify/) and pinned digests before install. Ship a dependency inventory, version compatibility list and rollback instructions. Keep signing keys off customer machines. |
| Isolation | Dedicated Linux VM with [rootless Podman](https://github.com/podman-container-tools/podman) or [rootless Docker](https://docs.docker.com/engine/security/rootless/) | No privileged mode, host runtime socket or writable source mount. Limit memory, CPU, disk and time. Existing Docker tool adapters need separate compatibility tests. Start without nested tool containers. |
| Device identity | Customer-approved PKI or centrally hosted [Smallstep step-ca](https://github.com/smallstep/certificates) | Supports [single-use enrollment](https://smallstep.com/docs/step-ca/basic-certificate-authority-operations/) and [renewal](https://smallstep.com/docs/step-ca/renewal/). Keep issuance behind the gateway and the root offline. |
| Queue and storage | Local SQLite on encrypted storage with OS-protected keys, existing central MongoDB | Avoid a broker in the pilot. Use [conditional atomic updates](https://www.mongodb.com/docs/manual/core/write-operations-atomicity/) for claims and unique indexes for receipts. MongoDB Community uses [SSPL](https://www.mongodb.com/licensing/server-side-public-license/faq). Keep it out of the customer package. |
| Optional network overlay | Existing customer VPN first, otherwise [WireGuard](https://www.wireguard.com/) or [NetBird](https://github.com/netbirdio/netbird) | Added infrastructure only for private-routing requirements. Review [component licenses](https://github.com/netbirdio/netbird/blob/main/LICENSE) and customer network controls before adoption. |

Review distribution rights, telemetry, network behavior and update channels for every bundled scanner and ruleset before release. Reuse selected modules only after verifying they operate with the agreed data policy. No need for a new model gateway product, vector database or Kubernetes in this pilot.

## 8. Delivery sequence and release gates

| Stage | Work and owner | Demonstration required before expanding |
|---|---|---|
| 0 · Data contract | Auditor and customer security owner agree on test window, synthetic reference cases, permitted fields, processing location, retention and stop procedure | Both approve a sample outbound record and a deliberately incomplete report. |
| 1 · Local pilot | Engine and UI team extract one HTTP connector, local wizard, exact answer comparison, evidence journal and reviewed offline export | A customer operator runs a synthetic chatbot assessment unaided. Correct, incorrect, empty and unavailable responses match the existing engine's fixture outcomes. The package contains no auditor secrets. |
| 2 · Connected pilot | Platform team adds enrollment, approvals, leases, synchronization, cancellation and dashboard import | Two isolated test organizations complete runs. Simulate proxy outage, lost acknowledgement, restart, duplicate batch, revoked device and missing final event. No lost acknowledged evidence, duplicate findings or cross-tenant visibility. |
| 3 · Private judging | Model and audit teams add the constrained central queue and independent evaluator | Use a labeled synthetic set. Compare redacted and original decisions, record disagreements and human review. Verify zero inference calls without consent, no reusable chat path, bounded cost and explicit handling of outages. |
| 4 · Asset expansion | Add one adapter at a time, starting with customer inference endpoints and read-only artifacts, then RAG, agent, hosted MCP, browser and hybrid workflows | For each path compare against known fixtures, record supported controls and gaps, observe network traffic, validate cleanup, then approve that path separately. |

**Pilot acceptance test.** Seed a unique synthetic secret in the local configuration, one response and an error. Inspect all outbound application payloads in a controlled test and every central store, log and report. Require zero occurrences. All planned items must have a disposition. Verify an altered plan is rejected, a local stop prevents additional requests, a device cannot read another engagement, and offline transfer works without a live service. Check that a results-only run cannot silently send text. Include a customer-visible export receipt and an end-of-engagement deletion check.

**First build decision.** Prove the local synthetic chatbot run and approved result import first. This validates the customer handoff, scan fidelity and data boundary before investing in VPN operations or a larger scanner bundle.

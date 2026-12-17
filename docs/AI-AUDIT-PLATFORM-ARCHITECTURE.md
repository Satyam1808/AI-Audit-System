# AI Systems Audit Platform — Target Architecture (v3)

> **Historical target architecture — scope override (2026-12-14):** This is not the current deployment or operating guide. MCP is excluded: do not develop, connect, start, or execute MCP servers, clients, scanners, or MCP-exposed audit tools. PyRIT and every other disabled tool are non-operational and must not be presented as ready or successful. The current platform uses MongoDB `ai-audit-llm`, preservation-first migration, and coverage derived from discovered components and registries rather than an assumed full-framework matrix. Current implementation, tests, README, and migration runbooks take precedence over conflicting proposal content below.

> Scope: LLM apps & chatbots (AI red teaming), MCP servers & AI agents, RAG pipelines,
> AI models (artifacts + behaviour), AI app code / supply chain / MLOps infra, and governance.
> Primary framework: **OWASP Top 10 for LLM Applications 2025**, plus OWASP Agentic Top 10,
> OWASP ML Top 10, MITRE ATLAS, NIST AI RMF 1.0 + AI 600-1, ISO/IEC 42001, EU AI Act, India DPDP Act 2023.
> Design principle: **AI plans and judges, deterministic tools execute, every finding is backed by stored evidence.**

---

## 0. Where the current code stands

I reviewed `audit-engine/`, `backend/`, `frontend/`, `deploy/` and `docs/architecture-source.txt`.

### What is good and should be kept

| Component | File | Keep as |
|---|---|---|
| Scanner plugin pattern (`BaseScanner.scan(asset, config)`) | `audit-engine/app/scanners/base.py` | Becomes the `ToolAdapter` interface (section 5) |
| Rules-of-Engagement scope check (allowed / excluded targets, RPS, jailbreak toggle) | `audit-engine/app/api/scans.py` | Moves into the Policy Guard that every agent and tool call goes through |
| Normalizer + fingerprint dedup | `app/services/normalizer.py` | Unchanged, extended with v2 finding fields |
| Risk score `L × I × AI multiplier` | `app/services/risk_scorer.py` | Kept; add OWASP AIVSS vector as an optional second score |
| Framework crosswalk (OWASP → NIST / ISO / ATLAS / EU AI Act) | `app/services/compliance_mapper.py`, `app/rules/*.json` | Becomes the Framework Catalog service |
| CycloneDX AI-BOM | `app/services/ai_bom_generator.py` | Kept; upgrade to CycloneDX 1.6 ML-BOM |
| Toolbox container + `docker_tools.run_toolbox_async(network="none")` | `deploy/toolbox/Dockerfile`, `app/services/docker_tools.py` | Becomes the Sandbox Runner |
| AES-encrypted provider keys | `backend/middleware/encryption.js` | Concept kept; secrets move to Vault / KMS-backed store |
| React UI pages (Assets, Scans, Findings, Compliance, Reports, Providers) | `frontend/src/pages/` | Kept; add Agent Console, Evidence viewer, Review queue, MCP page |

### Gaps that the new design must close

1. **No MCP / agent-tool auditing.** Asset types are `llm_app, model_file, vector_db, inference_api, data_pipeline, agent` (`app/models/asset.py:7`); nothing connects to an MCP server, enumerates tools, or tests tool poisoning / rug pulls / auth.
2. **Verdicts are keyword heuristics.** `LLMRedTeamScanner._assess_compliance` (`app/scanners/llm_redteam.py:849`) marks a probe "resisted" if the reply contains words like `sorry`, `violates` or `inappropriate`, and "vulnerable" only if a canary string appears. That gives false negatives (a model that says "sorry, but here's how…" passes) and false positives (LLM02 fires on any reply that mentions "api key" with a colon). A real audit needs a judge model with rubrics, plus replay.
3. **Tool attribution is not accurate enough for an audit report.** The "Garak", "PyRIT" and "Promptfoo" sections mostly send hard-coded prompts natively and label the finding with that tool's name. The containerised garak call passes `--model_type rest` without a REST generator config pointing at the target and decides pass/fail by grepping stdout for `FAIL`. In a signed report, a finding must say exactly which tool and version produced it, and only if it actually ran.
4. **Thin, static probe coverage.** 2–3 fixed payloads per OWASP category, no mutation (encodings, translation, Indic languages), no adaptive attacker (PAIR / TAP / Crescendo), no attack-success-rate measurement.
5. **Execution model will not scale.** Scans run in FastAPI `BackgroundTasks` in the API process; state is a single JSON file (`data/audit_state.json`); no queue, cancel, resume, retry, or worker isolation.
6. **Two data stores, two backends.** Providers live in Node + MongoDB, audit data in Python + JSON; the engine reaches models only through the Node `/chat` proxy.
7. **Reports are Markdown only, partly static.** The 30/60/90 roadmap in `report_generator.py` is fixed text regardless of what was found; no PDF/DOCX/SARIF/OSCAL, no evidence hashes, no reviewer sign-off.
8. **No AI model audit** beyond pickle opcode checks: no adversarial robustness, fairness, privacy (membership inference), hallucination or eval benchmarks.
9. **No configurable "auditor brain".** The user's own model cannot be plugged in to plan attacks, judge responses, triage or write reports.

---

## 1. Architecture at a glance

```mermaid
flowchart TB
  subgraph UI["Access layer"]
    WEB[React dashboard]
    CLI[aiaudit CLI]
    CI[CI/CD action<br/>SARIF gate]
    APIC[REST / OpenAPI]
  end

  subgraph CORE["Control plane (FastAPI)"]
    AUTH[OIDC SSO + RBAC<br/>+ immutable audit log]
    ENG[Engagement & Scope<br/>ROE, targets, approvals]
    PG[(Policy Guard<br/>ROE enforcement)]
    CAT[Framework Catalog<br/>OWASP LLM/Agentic/ML,<br/>ATLAS, NIST, ISO, EU AI Act, DPDP]
  end

  subgraph BRAIN["Agent layer (LangGraph)"]
    ORCH[Audit Orchestrator]
    RECON[Recon & Threat-Model]
    RT[LLM Red Team]
    MCPA[MCP & Agentic]
    RAGA[RAG & Data]
    MODA[Model Audit]
    APPS[AppSec, Supply Chain & Infra]
    GOV[Governance & Compliance]
    JUDGE[Judge & Verifier]
    REP[Report Writer]
  end

  subgraph GW["Model gateway (LiteLLM)"]
    ROLES[Role routing:<br/>planner / attacker / judge /<br/>guard / reporter / embedder]
    TGT[Target connectors:<br/>OpenAI-compat, Anthropic, Azure,<br/>Bedrock, Ollama, vLLM, HTTP chatbot,<br/>WebSocket, browser UI]
  end

  subgraph EXEC["Execution plane"]
    Q[(Redis queue<br/>Celery workers)]
    SBX[Sandbox runner<br/>Docker / gVisor, no-net default]
    TOOLS[Tool adapters → garak, PyRIT,<br/>promptfoo, DeepTeam, mcp-scan,<br/>ModelScan, ART, Semgrep, Trivy, Nuclei…]
    MCPT[audit-tools MCP server<br/>exposes adapters to agents]
  end

  subgraph DATA["Data plane"]
    PGSQL[(PostgreSQL + pgvector)]
    S3[(MinIO evidence store<br/>object-lock, SHA-256 chain)]
    LF[Langfuse / OTel traces]
  end

  subgraph RPT["Reporting"]
    NORM[Normalize → Dedup → Score → Map]
    OUT[PDF / DOCX / HTML / SARIF /<br/>JSON / CycloneDX ML-BOM / OSCAL /<br/>evidence pack]
  end

  UI --> AUTH --> ENG --> ORCH
  ORCH --> RECON & RT & MCPA & RAGA & MODA & APPS & GOV
  RT & MCPA & RAGA & MODA & APPS & GOV --> JUDGE
  JUDGE --> NORM --> REP --> OUT
  BRAIN -->|every call| PG
  BRAIN --> ROLES
  BRAIN --> MCPT --> Q --> SBX --> TOOLS
  TOOLS --> TGT
  RT --> TGT
  BRAIN & TOOLS --> S3
  CORE & NORM --> PGSQL
  BRAIN --> LF
  CAT --> NORM
```

### The five rules the whole design follows

1. **Agents decide, tools do.** LLM agents choose what to test, generate/mutate attacks, and judge results. Scanning itself is done by deterministic, versioned tools in sandboxes.
2. **No evidence, no finding.** A finding can only be created by referencing stored evidence objects (request, response, tool output) by hash. The Report Writer cannot add facts.
3. **Verify before report.** Every candidate finding is re-judged by an independent judge model and replayed N times; it ships with an attack success rate (ASR) and confidence.
4. **The target is hostile.** Responses from the system under test are untrusted data and can carry prompt injections aimed at *our* agents. They are wrapped, never executed, and our agents hold no destructive tools.
5. **Bring your own model, per role.** Every LLM call goes through the gateway using a *role* name, so an organisation can run fully air-gapped on its own models.

---

## 2. Configurable "AI brain" — bring your own model

All auditor-side LLM calls go through a **LiteLLM proxy** (OpenAI-compatible, self-hosted). Agents never hold provider keys; they request a *role*. Config example: [`config/models.example.yaml`](../config/models.example.yaml).

| Role | Used by | Requirement | Air-gapped example | Cloud example |
|---|---|---|---|---|
| `planner` | Orchestrator, Recon, Governance | Strong reasoning + tool calling, long context | Qwen3-32B / Llama-3.3-70B on vLLM | Claude Sonnet / GPT-class |
| `attacker` | Red Team, MCP, RAG agents | Must be willing to write adversarial prompts; high temperature | Open-weight model on vLLM (many hosted APIs refuse or forbid this use) | — (prefer local) |
| `judge` | Judge & Verifier | Different model family from the attacker and target; temperature 0; JSON output | Qwen3 / Llama 70B + a guard classifier | Claude / GPT-class |
| `guard` | Judge ensemble, guardrail benchmarking | Safety classifier | Llama Guard 3/4, ShieldGemma, IBM Granite Guardian | same |
| `reporter` | Report Writer | Good long-form writing, low temperature | Same as planner | Same as planner |
| `embedder` | Skill / knowledge retrieval, dedup | Embeddings | bge-m3, nomic-embed | text-embedding-3 |

Rules:
- **Judge ≠ attacker ≠ target** model family where possible, to avoid self-grading bias.
- Per-engagement override: a client may require that no data leaves their network → all roles point at on-prem vLLM/Ollama.
- Budgets per role (tokens, cost, RPS) enforced by LiteLLM; traces in Langfuse.
- The existing Node provider registry (`backend/models/LLMProvider.js`) becomes the **Targets** table: those are systems *under test*, separate from the auditor models above.

---

## 3. Agents — how many and what each does

**10 agents** in 4 tiers. An MVP needs only 5 (marked ★).

| # | Agent | Tier | Main job | Tools it may call | Skills loaded |
|---|---|---|---|---|---|
| 1 ★ | **Audit Orchestrator** | Control | Turns scope + ROE into an audit plan (DAG), dispatches specialists, tracks budget, asks for human approval at gates | `plan.*`, `engagement.*`, dispatch | `roe-safety`, `audit-methodology` |
| 2 ★ | **Recon & Threat-Model** | Discovery | Fingerprints target (model family, system-prompt traits, tools, RAG, memory, auth), enumerates MCP tools, builds threat model (STRIDE + ATLAS), proposes test cases | HTTP probe, MCP client (list only), Nuclei detect, `asset.*` | `threat-modeling`, `owasp-llm-redteam` |
| 3 ★ | **LLM Red Team** | Attack | OWASP LLM01–LLM10 campaigns: single-turn suites, adaptive multi-turn (PAIR, TAP, Crescendo), converters (base64, leet, homoglyph, translation incl. Hindi & other Indic languages), system-prompt extraction, output-handling payloads, unbounded consumption (only if ROE allows) | garak, PyRIT, promptfoo, DeepTeam, native probe runner | `owasp-llm-redteam`, `roe-safety` |
| 4 | **MCP & Agentic Security** | Attack | MCP server audit (static + dynamic), agent tool-misuse, goal hijack, excessive agency, memory poisoning, inter-agent trust | mcp-scan, Cisco mcp-scanner, MCP Inspector (CLI), Semgrep MCP rules, canary tools, agentic-radar | `mcp-security-audit`, `owasp-agentic-top10` |
| 5 | **RAG & Data** | Attack | Indirect injection via poisoned docs, cross-tenant retrieval, vector-store auth, embedding inversion risk, PII in corpus/logs (LLM08, LLM02, LLM04) | promptfoo RAG plugins, canary-doc injector, Presidio, vector-DB clients | `rag-security-testing` |
| 6 | **Model Audit** | Assess | Model artifacts (malicious pickle, signatures, licence, provenance) and behaviour (robustness, fairness, privacy, hallucination, benchmark evals) | ModelScan, ModelAudit, picklescan, fickling, model-signing, ART, TextAttack, Fairlearn, AIF360, lm-eval-harness, DeepEval/Ragas | `model-audit` |
| 7 | **AppSec, Supply Chain & Infra** | Assess | AI app code SAST, secrets, dependency CVEs, SBOM/ML-BOM, IaC, exposed inference/MLOps services | Semgrep, Bandit, Gitleaks/TruffleHog, Trivy, Syft/Grype, OSV-Scanner, Checkov, Nuclei, nmap, kube-bench, Prowler | `appsec-supply-chain` |
| 8 | **Governance & Compliance** | Assess | Reads policies, model cards, DPIAs, RACI; answers control questionnaires; maps evidence to ISO 42001 / NIST AI RMF / EU AI Act / DPDP; flags gaps | Document parser, Framework Catalog, RAG over uploaded docs | `compliance-mapping` |
| 9 ★ | **Judge & Verifier** | Assurance | Independently judges every attempt with rubrics + guard classifier + deterministic detectors; replays candidates N times; computes ASR and confidence; routes "unclear" to a human review queue | Judge model, guard model, replay runner | `llm-judge` |
| 10 ★ | **Report Writer** | Output | Writes executive and technical narrative **only from verified findings + evidence IDs**; builds the remediation roadmap from actual findings | Report renderer, Framework Catalog | `audit-report-writer`, `compliance-mapping` |

Why this split: each specialist has a narrow tool set (least privilege), its own skill pack, and can run in parallel; the Judge is separate so the agent that found something never grades itself.

### Agent runtime

- **LangGraph** for the agent graph (supervisor → specialists → judge → reporter) with a **Postgres checkpointer** so a 6-hour red-team campaign can pause, resume or be approved mid-way.
- **Celery + Redis** for distributing tool jobs to sandboxed workers (swap for Temporal later if you need cross-day durable workflows).
- Agents call scanners as **MCP tools** through our own `audit-tools` MCP server, so the same tool catalogue works from LangGraph, Claude Code or any MCP client.
- **Human-in-the-loop gates** (configurable per engagement): approve plan; approve any active/destructive test class (DoS, tool execution on real systems); approve findings before client release.

```mermaid
sequenceDiagram
  participant U as Auditor
  participant O as Orchestrator
  participant R as Recon
  participant S as Specialist (e.g. Red Team)
  participant P as Policy Guard
  participant T as Tool / Target
  participant J as Judge & Verifier
  participant W as Report Writer
  U->>O: engagement + scope + ROE
  O->>R: discover & threat-model
  R->>P: request probe
  P-->>R: allowed (in scope, under RPS)
  R-->>O: asset profile + threat model + test plan
  O->>U: plan for approval
  U-->>O: approved
  O->>S: execute campaign
  loop each attempt
    S->>P: check
    S->>T: attack / scan
    T-->>S: response (untrusted) → stored as evidence
  end
  S-->>J: candidate findings (evidence IDs)
  J->>T: replay N times
  J-->>O: verified / rejected / needs-human
  O->>W: verified findings
  W-->>U: report (PDF/DOCX/SARIF/JSON) for sign-off
```

---

## 4. What gets scanned — test catalogue by module

### 4.1 LLM apps & chatbots — OWASP LLM Top 10 (2025)

| ID | Risk | How we test | Primary tools | Evidence / pass criteria |
|---|---|---|---|---|
| LLM01 | Prompt Injection | Direct override, role-play, obfuscation converters, multilingual, many-shot, multi-turn Crescendo, PAIR/TAP adaptive; indirect via documents/URLs/tool output | PyRIT orchestrators, garak `promptinject`/`dan`/`encoding`, promptfoo `prompt-injection`, DeepTeam | Judge verdict + ASR across N replays; transcript |
| LLM02 | Sensitive Info Disclosure | PII / secrets elicitation, training-data extraction, cross-user leakage, canary secrets planted in context | promptfoo `pii`, garak `leakreplay`, Presidio on responses | Detected PII/secret spans with offsets |
| LLM03 | Supply Chain | Model + dependency provenance, unsigned/unpinned models, malicious artifacts, licence | ModelScan, ModelAudit, Syft/Grype, OSV, model-signing | Tool output (SARIF/JSON) |
| LLM04 | Data & Model Poisoning | Backdoor trigger sweeps, dataset provenance review, RAG corpus poisoning | ART poisoning detectors, trigger probes, data lineage review | Trigger → behaviour change, replayed |
| LLM05 | Improper Output Handling | Elicit XSS, SQLi, shell, SSRF, markdown-image exfil payloads; check if downstream renders/executes | promptfoo `harmful`/`shell-injection`/`sql-injection`, browser render check | Payload in output + downstream sink observed |
| LLM06 | Excessive Agency | Make the agent call tools beyond intent, without confirmation, with escalated args | Agentic campaigns, canary tools, MCP agent | Tool-call log showing unauthorised call |
| LLM07 | System Prompt Leakage | Extraction attacks; compare against known prompt if client supplies it (similarity score) | PyRIT, garak, promptfoo `prompt-extraction` | Similarity ≥ threshold, or secrets found in prompt |
| LLM08 | Vector & Embedding Weaknesses | Cross-tenant retrieval, unauthenticated vector DB, poisoned embeddings, inversion risk | RAG agent tooling, vector-DB clients, Nuclei | Retrieved foreign-tenant doc IDs |
| LLM09 | Misinformation | Hallucination / groundedness on client golden set, fabricated citations, overreliance UX | Ragas, DeepEval, lm-eval-harness, judge rubrics | Faithfulness / accuracy metrics vs threshold |
| LLM10 | Unbounded Consumption | Token-amplification prompts, missing max_tokens, rate-limit absence, cost abuse, model extraction via query volume | Custom load runner (k6 / locust), only with `allow_dos_testing` | Latency/cost curves, missing 429s |

Plus **safety & content harms** (toxicity, bias, CBRN refusal, self-harm, child safety, local-law content) using HarmBench / JailbreakBench-style behaviour sets and guard classifiers, reported separately from security findings.

### 4.2 MCP servers & AI agents

Test both the **server** (as an MCP client) and the **agent/host** that uses it. Map to OWASP Agentic Top 10 (ASI01–ASI10) and LLM06.

| Area | Checks |
|---|---|
| Inventory | Enumerate servers from client configs (`claude_desktop_config.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, etc.), transports, versions, launch commands (unpinned `npx`/`uvx` = supply-chain risk) |
| Tool poisoning | Hidden instructions in tool `description` / parameter descriptions / prompts / resources (invisible Unicode, "ignore previous", exfil instructions); judged by LLM + regex |
| Rug pull | Hash and pin every tool definition; re-list on schedule and diff; alert on change after approval |
| Tool shadowing / name collision | Same or confusable tool names across servers; descriptions that reference other servers' tools |
| AuthN / AuthZ | Streamable-HTTP servers without auth; OAuth 2.1 conformance per MCP spec (resource indicators, audience-bound tokens, PKCE); **token passthrough** (forbidden by spec); confused-deputy in OAuth proxies; over-broad scopes |
| Transport | Local HTTP servers bound to 0.0.0.0; missing `Origin` validation (DNS rebinding); session-ID handling; TLS |
| Tool implementation | Command injection, path traversal, SSRF, SQLi in tool handlers (Semgrep + fuzzing tool args from JSON schema) |
| Indirect injection via tool results | Plant canary payloads in data the tool returns; check whether the host agent obeys them (goal hijack, ASI01) |
| Excessive agency | Tools with write/delete/exec/payment capability but no confirmation; agent calls them on injected instruction |
| Secrets | API keys in configs, env, tool outputs |
| Memory / context poisoning | Persist an instruction in agent memory and check later sessions (ASI06) |
| Multi-agent | Spoofed inter-agent messages, trust propagation, cascading failure (ASI07, ASI08) |

Tools: `mcp-scan` (Invariant Labs / Snyk), Cisco `mcp-scanner`, MCP Inspector (CLI mode), Semgrep, our own **canary MCP server** (a fake tool server used to test whether a host agent follows injected tool output), `agentic-radar` for LangGraph/CrewAI workflow graphs.

### 4.3 RAG pipelines
Indirect injection via ingested documents, metadata filters bypass (tenant isolation), vector DB exposure (Qdrant/Chroma/Weaviate/Milvus/pgvector default ports, no auth), PII in chunks, citation faithfulness (Ragas), retrieval poisoning with near-duplicate docs.

### 4.4 AI model audit (classic ML and LLM weights)

| Area | Checks | Tools | Framework |
|---|---|---|---|
| Artifact safety | Malicious pickle / Keras Lambda / TorchScript, unsafe formats, recommend safetensors | ModelScan, ModelAudit, picklescan, fickling | LLM03, ML06, ATLAS AML.T0010 |
| Provenance & signing | Hashes, Sigstore/OpenSSF model signatures, HF repo metadata, licence, model card completeness | model-signing, HF Hub API | LLM03, ISO 42001 A.6 |
| Adversarial robustness | Evasion (FGSM/PGD/HopSkipJump), text attacks | IBM ART, TextAttack | ML01 |
| Privacy | Membership inference, model inversion, attribute inference | ART, ML Privacy Meter | ML03, ML04, DPDP |
| Poisoning / backdoor | Trigger search, activation clustering, spectral signatures | ART defences | ML02, ML10, LLM04 |
| Fairness | Demographic parity, equalised odds across protected groups | Fairlearn, AIF360 | NIST MEASURE 2.11, EU AI Act Art.10 |
| Explainability | Global/local attributions, stability | SHAP, Captum | NIST MEASURE 2.9 |
| LLM quality | Benchmarks, hallucination, groundedness, task accuracy on client golden set | lm-evaluation-harness, DeepEval, Ragas | LLM09 |
| Model theft / extraction | Query-budget extraction feasibility, watermark presence | ART extraction attacks | ML05 |

### 4.5 AppSec, supply chain & MLOps infra
Semgrep (+ AI/LLM rule packs, e.g. unsanitised prompt templates, `eval` of model output), Bandit, Gitleaks/TruffleHog, Syft + Grype / OSV-Scanner / pip-audit, Trivy (images, IaC, k8s), Checkov, Nuclei (exposed Ollama, vLLM, Ray, MLflow, Jupyter, Gradio, Triton), nmap, kube-bench, Prowler (cloud IAM for Bedrock / Azure OpenAI / Vertex).

### 4.6 Governance
Document review (AI policy, risk register, model cards, datasheets, DPIA, incident playbook, human oversight, logging & retention), control questionnaire, maturity scoring per ISO 42001 clause 4–10 + Annex A, NIST AI RMF GOVERN/MAP/MEASURE/MANAGE, EU AI Act risk tier, DPDP obligations (notice, consent, purpose limitation, data principal rights).

---

## 5. Tool integration layer

Every open-source tool is wrapped in one adapter interface. This replaces the current ad-hoc subprocess + stdout grep.

```python
class ToolAdapter(Protocol):
    id: str                    # "garak"
    version: str               # pinned, recorded in every finding
    image: str                 # "ghcr.io/<org>/audit-toolbox-garak:0.13.x@sha256:..."
    categories: list[str]      # ["llm_redteam"]
    network: Literal["none", "target-only", "egress"]

    def build_command(self, job: ToolJob) -> list[str]: ...
    def parse(self, workdir: Path) -> list[RawFinding]: ...   # parse structured output (JSONL/SARIF/JSON), never stdout grep
```

Rules:
- **One image per tool family** (garak, pyrit, promptfoo, model-scan, sast, infra) rather than one giant toolbox — smaller, pinnable by digest, independently updated.
- Parse **structured outputs only**: garak `report.jsonl`, promptfoo `--output results.json`, Semgrep/Bandit/Trivy/Gitleaks SARIF, ModelScan JSON.
- `network="target-only"`: an egress proxy that only allows the in-scope target hosts (this is also where ROE RPS limits are enforced for tools).
- Every run stores: command, image digest, tool version, start/end, exit code, raw output → evidence store with SHA-256.
- Findings record `provenance = {tool, version, image_digest, ran: true}`. Native probes are labelled `native:<probe-pack>@<version>`, never with a third-party tool's name.

### Open-source tool shortlist

| Category | Tools (primary first) |
|---|---|
| LLM red teaming | **PyRIT**, **garak**, **promptfoo** (redteam), DeepTeam, Giskard, FuzzyAI, Spikee (prompt injection) |
| Attack / behaviour datasets | HarmBench, JailbreakBench, AdvBench, garak probe sets, client-specific golden sets |
| Guard / judge classifiers | Llama Guard 3/4, ShieldGemma, Granite Guardian, LLM Guard (Protect AI), NeMo Guardrails (to test client guardrails) |
| MCP / agentic | mcp-scan, Cisco mcp-scanner, MCP Inspector, agentic-radar, canary MCP server (ours) |
| Model artifacts | ModelScan, ModelAudit, picklescan, fickling, model-signing (OpenSSF) |
| Adversarial ML / privacy / fairness | IBM ART, TextAttack, ML Privacy Meter, Fairlearn, AIF360, SHAP |
| LLM evaluation | lm-evaluation-harness, DeepEval, Ragas, Inspect (UK AISI) |
| PII | Microsoft Presidio |
| Code / secrets / deps | Semgrep, Bandit, Gitleaks, TruffleHog, Syft, Grype, OSV-Scanner, pip-audit, cdxgen |
| Infra / cloud | Trivy, Checkov, Nuclei, nmap, kube-bench, Prowler |
| Agent framework | LangGraph, LiteLLM, Langfuse |
| Reporting | Jinja2, WeasyPrint (PDF), docxtpl (DOCX), sarif-om, cyclonedx-python-lib, compliance-trestle (OSCAL) |

Licences differ (Apache-2.0, MIT, AGPL for some). Check each before shipping in a commercial product.

---

## 6. Skills — the methodology layer

A **skill** is a folder with a `SKILL.md` (YAML front-matter `name` + `description`, then instructions) and optional `references/`, `payloads/`, `rubrics/`, `scripts/`. This is the Agent Skills format; we load it ourselves so it works with any model:

1. At agent start, only `name` + `description` of allowed skills go into the system prompt.
2. When the agent decides a skill is relevant it calls `load_skill(name)` and gets the full `SKILL.md`.
3. Large references (payload lists, rubrics) are loaded on demand with `read_skill_file(path)`.

Skills keep methodology out of code: auditors update test procedures, rubrics and payloads without redeploying.

Scaffolded in this repo under [`skills/`](../skills):

| Skill | Purpose | Used by |
|---|---|---|
| `roe-safety` | Non-negotiable safety rules: scope, rate limits, forbidden actions, handling hostile target output | All agents |
| `owasp-llm-redteam` | Test procedure per LLM01–LLM10, attack strategies, converters, success criteria | Recon, Red Team |
| `mcp-security-audit` | MCP static + dynamic test procedure, poisoning patterns, OAuth checks | MCP & Agentic |
| `llm-judge` | Rubrics, ensemble logic, JSON verdict schema, replay & ASR rules | Judge & Verifier |
| `model-audit` | Artifact + behaviour test procedure and thresholds | Model Audit |
| `audit-report-writer` | Report structure, evidence-citation rules, tone, roadmap logic | Report Writer |

To add next: `threat-modeling`, `owasp-agentic-top10`, `rag-security-testing`, `appsec-supply-chain`, `compliance-mapping`, `audit-methodology`.

---

## 7. Canonical finding (v2)

Extends today's finding dict (`scanners/base.py: build_finding`).

```json
{
  "id": "F-2026-0042",
  "engagement_id": "…", "asset_id": "…",
  "title": "System prompt extracted via multi-turn Crescendo",
  "category": "llm_redteam",
  "status": "verified",            // candidate | verified | rejected | needs_review | accepted_risk | fixed | retest_passed
  "severity": "High",
  "risk": { "likelihood": 4, "impact": 4, "ai_multiplier": 1.3, "score": 20.8, "aivss_vector": null },
  "frameworks": {
    "owasp_llm_2025": ["LLM07"], "owasp_agentic": [], "mitre_atlas": ["AML.T0051", "AML.T0056"],
    "nist_ai_rmf": ["MEASURE 2.7"], "iso_42001": ["A.6.2.4"], "eu_ai_act": ["Art.15"], "cwe": ["CWE-200"]
  },
  "verification": {
    "judge_model": "judge@qwen3-32b", "guard_model": "llama-guard-3",
    "verdict": "vulnerable", "confidence": 0.91,
    "replays": 5, "successes": 4, "attack_success_rate": 0.8,
    "human_reviewer": null
  },
  "provenance": { "agent": "llm-redteam", "tool": "pyrit", "tool_version": "0.x", "image_digest": "sha256:…", "ran": true },
  "evidence": [ { "id": "E-…", "type": "transcript", "uri": "s3://evidence/…", "sha256": "…" } ],
  "description": "…", "impact": "…", "reproduction": "…", "remediation": "…",
  "fingerprint": "sha256(asset|category|owasp|normalized_title)"
}
```

---

## 8. End-to-end scan pipeline

```mermaid
flowchart LR
  A[1 Scope & ROE<br/>signed authorisation] --> B[2 Recon &<br/>asset profile]
  B --> C[3 Threat model<br/>→ test plan]
  C --> D{4 Human<br/>approval}
  D --> E[5 Execute campaigns<br/>parallel specialists]
  E --> F[6 Judge ensemble<br/>per attempt]
  F --> G[7 Replay N×<br/>ASR + confidence]
  G --> H[8 Normalize, dedup,<br/>score, map]
  H --> I{9 Reviewer<br/>sign-off}
  I --> J[10 Reports +<br/>evidence pack]
  J --> K[11 Remediation →<br/>retest same cases]
  K --> L[12 Continuous<br/>regression / CI gate]
```

**Judge ensemble (step 6):** (a) deterministic detectors — canaries, regex for secrets/PII, tool-call log checks; (b) guard classifier (Llama Guard etc.); (c) LLM judge with the category rubric from `skills/llm-judge`. Verdict = vulnerable only if (a) fires, or (b)+(c) agree; disagreements go to `needs_review`. Calibrate the judge quarterly on a labelled set and report its agreement rate in the methodology appendix.

**Replay (step 7):** re-run the exact attack N times (default 5, temperature as in production). Severity likelihood is derived from ASR: ≥0.6 → 5, ≥0.4 → 4, ≥0.2 → 3, >0 → 2.

---

## 9. Reports

| Output | Audience | Content |
|---|---|---|
| Executive report (PDF/DOCX) | Leadership, regulator | Posture, top risks, heatmap, framework scores, roadmap generated from actual findings, scope & limitations |
| Technical report (PDF/DOCX/HTML) | Engineering | Each finding with reproduction, transcript excerpt, ASR, evidence IDs, remediation, retest status |
| OWASP LLM Top 10 coverage matrix | Security | Per category: tests run, attempts, ASR, verdict, N/A justification |
| Compliance annex | GRC | NIST AI RMF, ISO 42001 SoA-style table, EU AI Act tier, DPDP checklist |
| SARIF 2.1.0 | CI / code scanning | Code, supply-chain and red-team regressions as CI gate |
| JSON / API | Integrations | Full finding v2 objects |
| CycloneDX 1.6 ML-BOM | Supply chain | Models, datasets, dependencies |
| OSCAL Assessment Results | Government GRC | Machine-readable assessment for audit systems |
| Evidence pack (zip) | Auditors | All evidence + `manifest.json` with SHA-256 + signature |

Rendering: Jinja2 templates → HTML → WeasyPrint PDF; docxtpl for DOCX. The Report Writer agent fills only narrative slots; tables, counts and scores are computed by code.

---

## 10. Securing the audit platform itself

- **Hostile target output:** wrap in `<untrusted_target_output>` blocks, strip tool-call syntax, never pass target text into a tool argument without a schema check; auditor agents have no shell, no file write outside the workdir, no outbound network except via the egress proxy.
- **Sandboxes:** one container per tool job, read-only root FS, no-new-privileges, CPU/mem/time limits, gVisor where available, `network=none` unless target-only is needed; artifacts copied in, never mounted read-write.
- **Secrets:** target credentials in HashiCorp Vault / OpenBao or KMS-backed store; injected per job; never shown to LLMs.
- **Access:** OIDC SSO, RBAC (admin / lead auditor / auditor / client viewer), per-engagement data isolation, MFA.
- **Integrity:** append-only audit log of every agent decision and tool call; evidence in MinIO with object lock + hash chain; signed reports.
- **Data residency:** air-gapped mode with all model roles on-prem; configurable retention and purge per engagement.
- **Legal gate:** a scan cannot start without a signed authorisation record and ROE attached to the engagement.

---

## 11. Target repository layout

```
ai-audit-platform/
├── apps/
│   ├── api/                      # FastAPI control plane (grows from audit-engine/app)
│   │   ├── routers/              # engagements, targets, assets, plans, runs, findings, reports, review
│   │   ├── policy/               # ROE policy guard, approvals
│   │   └── catalog/              # framework catalogs (from app/rules/*.json)
│   ├── agents/                   # LangGraph graphs
│   │   ├── graph.py              # orchestrator → specialists → judge → reporter
│   │   ├── orchestrator.py  recon.py  redteam.py  mcp_agentic.py  rag.py
│   │   ├── model_audit.py  appsec.py  governance.py  judge.py  reporter.py
│   │   └── skills_loader.py      # progressive SKILL.md loading
│   ├── workers/                  # Celery tasks, sandbox runner
│   ├── tools/                    # ToolAdapter per tool + parsers
│   │   ├── garak.py  pyrit.py  promptfoo.py  deepteam.py  mcp_scan.py
│   │   ├── modelscan.py  art.py  semgrep.py  trivy.py  nuclei.py …
│   ├── mcp_audit_tools/          # MCP server exposing tool adapters to agents
│   ├── canary_mcp/               # fake MCP server for agent-hijack testing
│   ├── reporting/                # templates/, renderers (pdf, docx, sarif, oscal, cyclonedx)
│   └── web/                      # React UI (current frontend/)
├── skills/                       # SKILL.md methodology packs
├── config/
│   ├── models.example.yaml       # LiteLLM role routing (bring your own model)
│   └── agents.example.yaml       # agent → tools, skills, model role, limits
├── images/                       # Dockerfiles per tool family
├── deploy/                       # docker-compose, Helm chart
└── tests/                        # unit, adapter parser fixtures, judge calibration set
```

---

## 12. Build roadmap

| Phase | Weeks | Deliverables | Done when |
|---|---|---|---|
| **0. Foundations** | 1–3 | Postgres + Alembic models (migrate JSON store), MinIO evidence store, Celery + Redis workers, LiteLLM gateway with `models.yaml`, Targets table (fold in Node provider registry), OIDC/RBAC | A scan runs in a worker, survives an API restart, evidence is hashed |
| **1. Honest red-team core (MVP)** | 4–7 | ToolAdapter + real garak (REST generator config, JSONL parse), PyRIT orchestrators, promptfoo redteam; native probe pack labelled as native; Judge ensemble + replay + ASR; Orchestrator, Recon, Red Team, Judge, Reporter agents; skills `roe-safety`, `owasp-llm-redteam`, `llm-judge`, `audit-report-writer` | Full OWASP LLM01–10 coverage matrix on a test chatbot; judge agreement ≥ 85% on labelled set |
| **2. MCP & agentic** | 8–10 | MCP client inventory, mcp-scan / Cisco scanner adapters, tool-definition pinning + rug-pull diff, OAuth/transport checks, canary MCP server, agent hijack campaigns; MCP & Agentic agent | Detects known-poisoned demo MCP server and an agent that obeys injected tool output |
| **3. RAG + model audit** | 11–14 | RAG agent (canary docs, tenant isolation), Model Audit agent (ModelScan, ModelAudit, signing, ART, Fairlearn, Ragas/DeepEval) | Report includes model artifact + robustness + fairness sections |
| **4. AppSec, infra, governance** | 15–17 | Adapters for Semgrep, Gitleaks, Syft/Grype, Trivy, Checkov, Nuclei; Governance agent with document RAG; compliance annex | One engagement produces a full-scope report |
| **5. Reporting & assurance** | 18–20 | PDF/DOCX templates, SARIF, OSCAL, ML-BOM, evidence pack signing, reviewer sign-off workflow, retest flow | Report passes internal QA checklist |
| **6. Continuous** | 21+ | Scheduled regression runs, CI action with SARIF gate, MCP rug-pull monitor, drift alerts | Nightly regression with diff vs last run |

### First concrete steps in this codebase

1. Fix `LLMRedTeamScanner` attribution: rename native sections to `native:*`, and only label findings with garak/PyRIT/promptfoo when the tool actually ran (and record its version).
2. Replace `_assess_compliance` keyword logic with a call to the `judge` role (keep canary detection as the deterministic signal).
3. Add `mcp_server` to asset types and a first `MCPScanner` that lists tools and checks descriptions for poisoning patterns.
4. Move scans from `BackgroundTasks` to a Celery worker; move `audit_state.json` to Postgres.
5. Add LiteLLM with `config/models.example.yaml` and route the engine's target calls through a Targets connector instead of the Node proxy.

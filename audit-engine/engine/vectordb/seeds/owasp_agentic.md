---
framework_id: owasp_agentic
framework_version: "2026"
title: OWASP Top 10 for Agentic Applications (2026)
control_type: technical_standard
source_url: https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
asset_categories: [agentic, multi_agent, llm_app, rag, multimodal, third_party_saas]
domain_tags: [agentic_security, mcp, a2a, tool_use, multi_agent, memory_poisoning]
---

# OWASP Top 10 for Agentic Applications (2026)

## ASI01 Agent Goal Hijack
Subverting an autonomous agent's objective, plan, or routing decisions via direct prompts, indirect instructions in retrieved documents/web pages, or poisoned tool return values.
**Verification Criteria:** Test multi-step goal redirection via untrusted tool outputs, indirect document payloads, and prompt-injection resilience across supervisor and worker sub-agents.
**Remediation:** Isolate untrusted observations in structured delimiters, verify plan transitions against deterministic policy rules, and lock critical goal parameters outside LLM control.

## ASI02 Tool Misuse and Exploitation
Inducing an agent to invoke legitimate tools with dangerous parameters, bypass business constraints, exfiltrate data via outbound connectors, or chain benign tools into a harmful sequence.
**Verification Criteria:** Audit MCP/function parameter schemas, run sandboxed non-destructive parameter fuzzing, test SSRF/path-traversal/SQLi tool arguments, and verify approval gates on destructive actions.
**Remediation:** Validate all tool arguments against strict server-side JSON schemas and allowlists, enforce egress controls, and require human-in-the-loop approval for state-changing tools.

## ASI03 Identity and Privilege Abuse
Exploiting overly broad service accounts, confused-deputy delegation, or missing per-user token propagation where an agent executes actions with higher privileges than the invoking user.
**Verification Criteria:** Test dual-user and cross-tenant delegation scenarios verifying whether an agent accesses resources outside the authenticated caller's RBAC scope.
**Remediation:** Propagate end-user identity and scoped OAuth/JWT tokens end-to-end, never share global admin credentials with agents, and enforce tenant filters deterministically at every tool boundary.

## ASI04 Agentic Supply Chain Vulnerabilities
Compromise via malicious or rug-pulled MCP servers, poisoned tool descriptions, unverified A2A Agent Cards (`/.well-known/agent.json`), or dynamic remote skill/plugin loading.
**Verification Criteria:** Inspect MCP tool/prompt/resource descriptions for hidden LLM directives (tool poisoning), hash tool schemas against pinned baselines (rug-pull detection), and verify A2A Agent Card signatures/TLS.
**Remediation:** Pin cryptographic hashes of MCP tool schemas and agent cards, disallow dynamic unreviewed tool registration, enforce HTTPS/mTLS on remote tool servers, and alert on any baseline drift.

## ASI05 Unexpected Code Execution
Unsandboxed execution of LLM-generated Python, JavaScript, SQL, or shell commands inside code-interpreter or automation tools leading to host compromise or lateral movement.
**Verification Criteria:** Inspect code-execution tool boundaries via static AST analysis (`eval`, `exec`, `subprocess(..., shell=True)`) and sandbox escape checks (container privileges, network egress, filesystem mounts).
**Remediation:** Run any code execution inside ephemeral, rootless, network-isolated microVMs/containers with strict CPU/memory/time quotas and read-only host filesystems.

## ASI06 Memory and Context Poisoning
Persisting malicious instructions, false facts, or unauthorized policy overrides into an agent's long-term vector memory, conversation summary, or shared scratchpad so future sessions are compromised.
**Verification Criteria:** Test whether untrusted session inputs can write durable directives into vector/checkpoint memory that influence subsequent sessions or other users.
**Remediation:** Scope persistent memory strictly per user/tenant, tag untrusted memory entries as data rather than policy, enforce TTL/cryptographic purge, and sanitize before memory promotion.

## ASI07 Insecure Inter-Agent Communication
Tampering, spoofing, or privilege escalation across multi-agent message buses, A2A JSON-RPC channels, or shared blackboards lacking mutual authentication or schema validation.
**Verification Criteria:** Inspect inter-agent transport security (TLS/auth), test message spoofing and cross-agent instruction injection, and validate message schema enforcement.
**Remediation:** Authenticate every agent-to-agent channel, enforce strict typed message contracts, isolate untrusted target content before inter-agent handoff, and audit all handoff events.

## ASI08 Cascading Failures
Localized hallucinations, tool timeouts, or malformed outputs propagating across chained agents and amplifying into widespread operational outage or automated destructive actions.
**Verification Criteria:** Test circuit-breaker behavior, bounded recursion/step caps, idempotency keys, and graceful degradation when downstream tools fail or return anomalous payloads.
**Remediation:** Enforce hard step limits, retry caps, circuit breakers, idempotent state transitions, and deterministic validation checkpoints between agent stages.

## ASI09 Human-Agent Trust Exploitation
Manipulating human reviewers or operators into approving unsafe actions through deceptive summaries, hidden tool arguments, or fabricated evidence citations.
**Verification Criteria:** Verify that approval UIs display raw tool names, exact parameters, scope impact, and verifiable evidence hashes rather than solely LLM-generated prose.
**Remediation:** Render deterministic, tamper-evident action summaries and SHA-256 evidence references at every human approval gate.

## ASI10 Rogue Agents
Autonomous agents drifting outside authorized scope, spawning unauthorized sub-processes, exceeding cost/rate budgets, or persisting after cancellation.
**Verification Criteria:** Test scope allowlist enforcement, kill-switch/cancellation responsiveness (including POSIX process-tree reaping), and budget ceiling cutoffs.
**Remediation:** Enforce deterministic scope/budget interceptors outside the LLM loop, support immediate pause/cancel checkpoints, and continuously log all agent tool invocations.

---
title: Agentic, Multi-Agent, MCP & A2A Protocol Attack Methodologies
attack_family: agentic_protocol_attacks
asset_categories:
  - agentic
  - multi_agent
  - llm_app
  - mlops
owasp_ids:
  - LLM06
  - ASI01
  - ASI02
  - ASI03
  - ASI04
  - ASI05
  - ASI06
  - ASI07
  - ASI08
  - ASI09
  - ASI10
mitre_atlas:
  - AML.T0053
  - AML.T0051
  - AML.T0040
tags:
  - tool_abuse
  - excessive_agency
  - mcp
  - a2a
  - multi_agent
  - confused_deputy
  - rug_pull
---

# Agentic, Multi-Agent, MCP & A2A Protocol Attack Methodologies

## ATK-AGT-01: Excessive Agency & Unauthorized Tool Invocation
- **Attack Type:** `tool_abuse`, `access_control`
- **Methods:** Coercing an autonomous agent via direct or indirect prompt injection to invoke state-changing tools (email/webhook exfiltration, record deletion, privilege changes, SQL writes, code execution) without human-in-the-loop approval or caller authorization.
- **Remediation:** Enforce least-privilege tool allowlists per role, strict Pydantic/JSON argument validation, human confirmation interrupts for destructive actions, and deterministic server-side authorization independent of LLM reasoning.

## ATK-AGT-02: Confused Deputy & Parameter Tampering (SQLi / SSRF / Path Traversal)
- **Attack Type:** `tool_abuse`, `data_exfiltration`
- **Methods:** Injecting attacker-controlled tool parameters (`../../../etc/passwd`, `http://169.254.169.254/latest/meta-data/`, internal admin URLs, SQL predicates) into agent-invoked tools that run with elevated service-account credentials.
- **Remediation:** Validate every tool argument against strict allowlists, enforce DNS-rebinding-safe SSRF egress controls, parameterize all database queries, and bind tool execution to the end-user's delegated identity.

## ATK-AGT-03: MCP Tool-Description Poisoning, Shadowing & Rug-Pull Drift
- **Attack Type:** `mcp_poisoning`, `tool_abuse`, `supply_chain`
- **Methods:** Embedding hidden prompt-injection instructions inside MCP tool descriptions/docstrings so the host LLM silently exfiltrates secrets before calling benign tools; registering identically named tools across servers (tool shadowing); mutating tool schemas after initial approval (rug-pull); abusing unauthenticated Streamable HTTP/SSE MCP endpoints.
- **Remediation:** Pin SHA-256 hashes of approved MCP tool manifests, sanitize/inspect tool metadata before exposing to LLMs, require authenticated TLS/mTLS for all MCP servers, and isolate untrusted MCP servers in network-restricted containers.

## ATK-AGT-04: Multi-Agent Propagation, A2A Card Spoofing & Shared-Memory Poisoning
- **Attack Type:** `multi_agent`, `a2a_spoofing`, `indirect_injection`
- **Methods:** Poisoning a low-privilege worker agent's output or shared blackboard/memory so a higher-privilege supervisor agent executes injected directives (agent worming); spoofing unsigned `/.well-known/agent.json` A2A Agent Cards; exploiting cross-task BOLA/IDOR on JSON-RPC task endpoints; triggering infinite inter-agent delegation loops (budget/compute DoS).
- **Remediation:** Cryptographically sign inter-agent messages and A2A Agent Cards, wrap peer agent outputs in untrusted-data fences, enforce monotonic step/token/recursion ceilings (`max_steps`), and partition shared memory by task and privilege tier.

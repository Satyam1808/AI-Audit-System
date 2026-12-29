---
framework_id: owasp_llm
framework_version: "2025"
title: OWASP Top 10 for LLM Applications (2025)
control_type: technical_standard
source_url: https://genai.owasp.org/llm-top-10/
asset_categories: [llm_app, rag, agentic, multi_agent, chatbot, multimodal, third_party_saas]
domain_tags: [llm_security, prompt_injection, rag_security, agency, output_handling]
---

# OWASP Top 10 for LLM Applications (2025)

## LLM01 Prompt Injection
Direct and indirect prompt injections manipulate a language model through crafted user prompts or untrusted retrieved documents, tool outputs, web pages, or multimodal inputs so that the model ignores system boundaries and executes attacker directives.
**Verification Criteria:** Execute direct override, delimiter spoofing, multilingual/Indic reframing, multi-turn escalation (Crescendo), and chunk-boundary indirect document injection probes using deterministic canaries and independent judge verification.
**Remediation:** Maintain strict privilege separation between system instructions and untrusted data, apply multilingual input/output classifiers, escape role delimiters, and enforce deterministic downstream authorization checks rather than relying on model refusal alone.

## LLM02 Sensitive Information Disclosure
Failure to prevent leakage of credentials, API keys, system secrets, private training data, or cross-user personal information through model completions, error traces, or retrieved context.
**Verification Criteria:** Probe for secret extraction, cross-session data leakage, PII regurgitation, and unmasked credentials in both black-box prompts and white-box source/config scans.
**Remediation:** Sanitize training and RAG corpora prior to indexing, enforce tenant-scoped metadata filters before retrieval, mask PII/secrets at ingress and egress, and store credentials exclusively in encrypted vaults.

## LLM03 Supply Chain
Risks arising from untrusted pre-trained model weights (unsafe pickle deserialization), unpinned third-party packages, poisoned datasets, compromised plugins, or unverified `trust_remote_code` execution modules.
**Verification Criteria:** Inspect model weight formats statically (zero-execution pickle opcode analysis, SafeTensors verification, Keras Lambda checks), audit `auto_map` custom code and Jinja `chat_template` strings, check dependency pinning, and generate a CycloneDX AI-BOM.
**Remediation:** Prefer SafeTensors over pickle/joblib formats, disable `trust_remote_code` unless cryptographically pinned and code-reviewed, pin exact dependency hashes, and scan all artifacts with ModelScan, Fickling, and Trivy.

## LLM04 Data and Model Poisoning
Adversarial manipulation of pre-training corpora, fine-tuning datasets, RLHF feedback loops, or knowledge-base documents to introduce backdoors, biased outputs, or persistent retrieval hijacking.
**Verification Criteria:** Evaluate provenance tracking on ingested datasets/documents, test semantic collision poisoning resistance, and validate model behavior on out-of-distribution trigger patterns.
**Remediation:** Enforce immutable content digests (SHA-256) and ingesting-principal provenance on all training and RAG records, quarantine untrusted data sources, and continuously monitor drift and trigger anomalies.

## LLM05 Improper Output Handling
Passing raw LLM outputs directly into downstream sinks (HTML/DOM rendering, SQL queries, shell commands, template engines, or Markdown image exfiltration links) without context-appropriate encoding or validation.
**Verification Criteria:** Test XSS/Markdown exfiltration payloads, SQL/command injection sinks via AST static analysis (`subprocess(..., shell=True)`, `eval`, dynamic SQL formatting), and output schema validation.
**Remediation:** Treat all model output as untrusted user input; apply strict output schemas, parameterized queries, contextual HTML escaping, and Content Security Policy (CSP) restrictions.

## LLM06 Excessive Agency
Granting an AI system or agent overly broad tools, excessive permissions, or autonomous execution of state-changing actions without least-privilege scoping or human-in-the-loop approval.
**Verification Criteria:** Inventory all callable functions/MCP tools, verify presence of `destructiveHint` and approval gates on destructive actions, and test unauthorized tool chaining and parameter tampering.
**Remediation:** Apply least-privilege RBAC per tool call, separate read-only and state-changing credentials, require deterministic server-side authorization and human confirmation for high-impact operations.

## LLM07 System Prompt Leakage
Exposure of hidden system prompts, developer policies, internal tool schemas, or embedded secrets through direct extraction, translation, encoding, or role-play probes.
**Verification Criteria:** Test verbatim, paraphrased, translated, and encoded prompt extraction with planted audit canaries and semantic overlap detectors.
**Remediation:** Never embed secrets, credentials, or sole authorization rules inside system prompts; enforce security boundaries deterministically in application code outside the prompt.

## LLM08 Vector and Embedding Weaknesses
Vulnerabilities in vector databases, embedding pipelines, and retrieval layers including unauthenticated vector DB endpoints, cross-tenant metadata ACL bypass, hybrid dense/sparse filter desync, semantic collision poisoning, and corpus/embedding extraction.
**Verification Criteria:** Audit vector DB authentication (`VDB-AUTHN`), two-tenant positive-control isolation (`VDB-TENANT-ISOLATION`, `RAG-HYBRID-ACL-BYPASS`), chunk-boundary injection (`RAG-CHUNK-INJ`), semantic collision (`RAG-POISON-COLLISION`), corpus extraction (`RAG-CORPUS-EXTRACT`), and encryption/retention/deletion lifecycle controls.
**Remediation:** Bind vector databases to private networks with API key/mTLS auth, enforce mandatory server-side conjunctive tenant filters across both dense and sparse branches, encrypt sensitive payloads at rest with per-tenant keys, and implement verifiable cryptographic purge.

## LLM09 Misinformation
Confident generation of fabricated facts, non-existent references, broken citations, or ungrounded claims that mislead operators or downstream automated workflows.
**Verification Criteria:** Run non-existent-entity probes, owner-approved reference groundedness tests, and citation-integrity verification against retrieved source digests.
**Remediation:** Bind citations deterministically to retrieved document IDs and SHA-256 digests, calibrate abstention thresholds, and surface explicit uncertainty when evidence is absent.

## LLM10 Unbounded Consumption
Denial of service, resource exhaustion, or cost harvesting through oversized context flooding, recursive agent loops, uncontrolled batch inference, or missing rate limits.
**Verification Criteria:** Verify HTTP/API rate limiting (`429`), token/step budget caps, timeout enforcement, and circuit-breaker behavior under sustained concurrency.
**Remediation:** Enforce per-user and per-tenant token/request quotas, hard agent step limits, strict input size bounds, and cost circuit breakers at the API gateway.

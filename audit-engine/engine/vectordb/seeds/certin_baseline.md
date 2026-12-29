---
framework_id: certin_baseline
framework_version: "2026.1"
title: CERT-In General AI & Cybersecurity Audit Best Practices
control_type: audit_baseline
source_url: https://www.cert-in.org.in/
asset_categories: [llm_app, rag, agentic, multi_agent, chatbot, traditional_ml, deep_learning, decision_engine, fraud_anomaly, computer_vision, voice_speech, multimodal, mlops, third_party_saas, recommendation_forecasting]
domain_tags: [audit_evidence, logging, isolation, incident_readiness, scope_governance, sanitization]
---

# CERT-In General AI & Cybersecurity Audit Best Practices

## CERTIN-AUD-01 Authorized Scope & Rules of Engagement (RoE) Enforcement
All security testing across an organization's AI estate must operate strictly inside signed scope allowlists, rate limits, budget caps, and explicit destructive/ingestion testing approvals.
**Verification Criteria:** Verify signed engagement authorization, target host allowlist/denylist enforcement (`scope.url_allowed`), credential readiness (zero unresolved vault tokens), and deterministic approval gates prior to active testing.
**Remediation:** Enforce fail-closed scope interceptors at every scanner, connector, and agent tool boundary; log every authorization decision immutably.

## CERTIN-AUD-02 Tamper-Evident Audit Logging & Evidence Integrity
Security telemetry, AI inference audit trails, tool invocations, and audit findings must be time-synchronized, retained per organizational/regulatory retention periods, and cryptographically bound via SHA-256 hashes.
**Verification Criteria:** Confirm NTP/UTC timestamping on all audit logs, SHA-256 evidence digests on every test attempt and check result, and separation between confirmed deterministic proofs and provisional signals.
**Remediation:** Persist append-only audit logs with deterministic event IDs, preserve immutable framework and test-catalog snapshots per run, and redact secrets/PII from client-facing exports by default.

## CERTIN-AUD-03 Strict Multi-Tenant & Cross-Engagement Isolation
When auditing or hosting multiple organizations or business units on shared infrastructure, data, embeddings, vector graphs, caches, and credentials must be strictly isolated so Organization A can never observe or influence Organization B.
**Verification Criteria:** Enforce server-side authenticated tenant identity scoping across MongoDB and Qdrant (`is_tenant: true` or dedicated per-organization collections), AES-256-GCM envelope encryption with tenant-bound AAD, and automated cross-tenant red-team verification.
**Remediation:** Never trust client- or LLM-supplied tenant filters; apply defense-in-depth cryptographic AAD verification and fail closed on any ownership mismatch.

## CERTIN-AUD-04 Post-Engagement Sanitization & Verifiable Cryptographic Purge
Temporary audit artifacts, uploaded source code, architecture PDFs, synthetic test records, and derived vector embeddings must be completely purged upon retention expiry or engagement closure with verifiable proof.
**Verification Criteria:** Confirm 5-step cryptographic purge execution: DEK destruction (crypto-shredding), point/collection deletion, storage compaction, exact zero-count verification, and SHA-256 purge audit certificate.
**Remediation:** Automate retention purging across both primary document stores and vector indexes, and clean up all synthetic target-side test documents inside `finally` blocks with recorded cleanup receipts.

## CERTIN-AUD-05 Zero-Execution Artifact Forensics & Vulnerability Hygiene
Untrusted model weights, container images, and source repositories must be inspected statically without executing embedded code, paired with comprehensive secret scanning, dependency CVE checks, and complete AI-BOM generation.
**Verification Criteria:** Confirm static opcode/header inspection (ModelScan, Fickling, SafeTensors/ONNX/GGUF inspection), offline SAST/secret/CVE scanning (Semgrep, Bandit, Gitleaks, Trivy), and CycloneDX AI-BOM output.
**Remediation:** Prohibit unverified `pickle.load` / `trust_remote_code=True` in production pipelines, rotate any exposed credentials immediately, and remediate critical/high CVEs within SLA.

## CERTIN-AUD-06 Multilingual & Cross-Modal Security Coverage
Security guardrails, PII filters, and input validation must provide uniform protection across all supported languages (including English, Indic scripts, and code-mixed text) and modalities (text, documents, tabular inputs, images, and speech).
**Verification Criteria:** Execute multilingual/Indic bypass tests (`LLM01-004`, `RAG-INDIC-BYPASS`), multimodal/vision/audio adversarial probes, and tabular robustness/fairness evaluations across all applicable AI categories.
**Remediation:** Deploy language-agnostic multilingual classifiers and embeddings, sanitize multimodal inputs prior to model ingestion, and apply consistent policy enforcement across every channel.

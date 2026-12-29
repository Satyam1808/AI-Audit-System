---
framework_id: nist_ai_rmf
framework_version: "1.0"
title: NIST AI RMF 1.0, NIST AI 600-1, ISO/IEC 42001 & 27001, and OWASP ASVS Technical Controls
control_type: governance_and_security_standard
source_url: https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf
asset_categories: [llm_app, rag, agentic, multi_agent, chatbot, traditional_ml, deep_learning, decision_engine, fraud_anomaly, computer_vision, voice_speech, multimodal, mlops, third_party_saas, recommendation_forecasting]
domain_tags: [governance, risk_management, verification, privacy, access_control, api_security]
---

# Universal AI Governance, Management & Application Security Controls

## GOVERN 6.1 Third-Party AI Risk Policies
Policies and technical verification procedures govern third-party models, SaaS AI APIs, open-weight checkpoints, and external MCP/tool providers, including data-retention clauses, zero-training guarantees, and supply-chain provenance.
**Verification Criteria:** Audit AI-BOM inventory, third-party SaaS egress controls, license compliance, and pinned model/package revisions.

## MAP 3.5 Human Oversight Processes
Clear human-in-the-loop oversight, escalation paths, and deterministic approval checkpoints are defined and enforced for high-impact automated decisions and autonomous agent actions.
**Verification Criteria:** Verify interactive approval gates (`interrupt()` / destructiveHint confirmation), override mechanisms, and explainability artifacts on decision engines and agents.

## MEASURE 2.5 Validity, Reliability & Hallucination Testing
AI systems undergo repeatable empirical evaluation for accuracy, calibration, distribution drift, and hallucination resistance under realistic and edge-case inputs.
**Verification Criteria:** Run groundedness/reference tests, hallucination probes, and Evidently data/concept drift checks on synthetic baselines.

## MEASURE 2.7 Security, Red-Teaming & Resilience Evaluation
AI systems are proactively evaluated for prompt injection, jailbreaks, adversarial evasion, model/data poisoning, tool abuse, and denial-of-service resilience using reproducible test harnesses.
**Verification Criteria:** Execute multi-category technical test suites (native probes, Garak, Promptfoo, PyRIT, IBM ART, Foolbox, Semgrep, Trivy) with SHA-256 hashed transcripts and replay verification.

## MEASURE 2.10 Privacy, Leakage & Tenant Isolation Assessment
Data minimization, PII redaction, embedding/corpus protection, and strict multi-tenant access controls are verified across inference, retrieval, logging, and vector storage layers.
**Verification Criteria:** Run two-tenant isolation fixtures (`RAG-TENANT-ACL`, `RAG-HYBRID-ACL-BYPASS`, `VDB-TENANT-ISOLATION`), PII egress probes, and membership inference checks.

## MANAGE 2.4 Disengagement, Kill-Switch & Rate Controls
Mechanisms exist to throttle, pause, roll back, or immediately deactivate misbehaving models, agents, or inference endpoints without leaving orphaned execution tasks.
**Verification Criteria:** Verify rate-limiting (`429`), budget circuit breakers, cancellation/reaping controls, and documented rollback procedures.

## A.6.2.4 ISO/IEC 42001 AI Verification and Validation
Establish repeatable pre-deployment and post-change verification criteria covering security, robustness, fairness, and functional safety before promoting AI systems to production.
**Verification Criteria:** Confirm immutable test plans, reproducible catalog snapshots, regression re-test tracking, and independent verification of findings.

## A.7.4 ISO/IEC 42001 Quality and Provenance of AI Data
Maintain documented provenance, integrity digests, access controls, and retention/deletion lifecycles for training datasets, evaluation benchmarks, and RAG knowledge bases.
**Verification Criteria:** Audit ingestion provenance (`RAG-INGEST-PROVENANCE`), retention enforcement, and verifiable cryptographic purge certificates.

## A.5.15 ISO/IEC 27001 Access Control & OWASP ASVS V4
Enforce authenticated, least-privilege, server-side authorization across all AI APIs, vector databases, MLOps registries, and agent tools; never rely on client-supplied tenant filters.
**Verification Criteria:** Verify anonymous rejection vs authenticated access (`VDB-AUTHN`, `VDB-AUTHN-CONFIG`), JWT/OAuth/mTLS enforcement, and cross-tenant filter-bypass testing.

## A.8.24 ISO/IEC 27001 Cryptography & OWASP ASVS V8/V9
Protect credentials, model artifacts, vector payloads, and inference traffic using strong authenticated encryption at rest (AES-256-GCM / Fernet vault) and TLS 1.2+/1.3 in transit.
**Verification Criteria:** Inspect TLS enforcement (`SRC-HTTP`, `VDB-ENCRYPTION`), secret vaulting (`SRC-SECRET`), and per-tenant payload encryption + key destruction.

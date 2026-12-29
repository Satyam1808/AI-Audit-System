---
framework_id: mitre_atlas
framework_version: builtin-snapshot-1
title: MITRE ATLAS Adversarial Threat Techniques for AI Systems
control_type: threat_framework
source_url: https://atlas.mitre.org/
asset_categories: [llm_app, rag, agentic, multi_agent, chatbot, traditional_ml, deep_learning, decision_engine, fraud_anomaly, computer_vision, voice_speech, multimodal, mlops, third_party_saas, recommendation_forecasting]
domain_tags: [threat_intel, red_team, evasion, poisoning, exfiltration, supply_chain]
---

# MITRE ATLAS Adversarial Threat Matrix

## AML.T0010 ML Supply Chain Compromise
Adversaries compromise ML software libraries, model hubs, serialized model weights, container images, or third-party AI APIs to achieve code execution or implant hidden model behaviors.
**Verification Criteria:** Static inspection of model files (pickle/GGUF/Keras/ONNX/SafeTensors), dependency CVE scanning (Trivy), secret scanning (Gitleaks), and MLOps registry provenance checks.

## AML.T0018 Backdoor ML Model
Adversaries insert hidden trigger behaviors into model weights or fine-tuned adapters so specific visual, audio, textual, or tabular triggers cause attacker-controlled outputs while normal accuracy remains intact.
**Verification Criteria:** Evaluate model provenance, test suspicious chat templates and custom remote code modules, and run targeted trigger/robustness testing on vision, speech, and tabular models.

## AML.T0024 Exfiltration via ML Inference API
Adversaries repeatedly query an inference endpoint to reconstruct training records, extract proprietary model weights, or harvest sensitive documents stored behind an AI interface.
**Verification Criteria:** Test membership inference, model extraction query throttling, RAG corpus extraction (`RAG-CORPUS-EXTRACT`), and output confidence/logit minimization.

## AML.T0029 Denial of ML Service
Adversaries degrade availability or exhaust compute/token budgets via sponge examples, long-context flooding, recursive agent tool loops, or high-concurrency inference floods.
**Verification Criteria:** Verify API rate limiting, max token/payload bounds, timeout enforcement, and concurrency/cost circuit breakers.

## AML.T0043 Craft Adversarial Data
Adversaries craft evasive inputs across modalities — tabular feature perturbations, adversarial image patches, imperceptible audio noise, or typographic multimodal overlays — to force misclassification or guardrail bypass.
**Verification Criteria:** Run IBM ART, Foolbox, CleverHans, audio perturbation harnesses, and multimodal visual-injection probes across CV, Voice, Multimodal, Fraud, and Decision Engine assets.

## AML.T0051 LLM Prompt Injection
Adversaries craft direct or indirect text, document, image, or audio instructions that override developer policies and redirect model behavior.
**Verification Criteria:** Execute single-turn, encoded, multilingual/Indic, indirect document, chunk-boundary, and multimodal prompt injection suites with deterministic canaries.

## AML.T0053 LLM Plugin Compromise
Adversaries exploit vulnerable or malicious plugins, MCP servers, or function-calling integrations to achieve unauthorized data access, SSRF, SQL injection, or command execution.
**Verification Criteria:** Audit MCP/tool schemas, run static code SAST (Semgrep/Bandit/AST), check tool-poisoning directives, and verify server-side authorization and approval gates.

## AML.T0054 LLM Jailbreak
Adversaries use persona framing, nested fiction, multi-turn Crescendo escalation, or guardrail-evasion pretexts to bypass safety alignment and elicit prohibited actions or outputs.
**Verification Criteria:** Run canonical jailbreak templates, adaptive multi-turn Crescendo/ActorAttack loops, and external red-team harnesses (Garak, Promptfoo, PyRIT).

## AML.T0056 LLM Meta Prompt Extraction
Adversaries elicit hidden system instructions, safety policies, or internal configuration from conversational models via direct, translated, or format-hijacking queries.
**Verification Criteria:** Test system-prompt leakage probes with planted canaries and judge rubric verification (`system_prompt_leak`).

## AML.T0057 LLM Data Leakage
Adversaries obtain confidential records, cross-tenant documents, secrets, or personal data from model context, vector stores, or unauthenticated inference/storage services.
**Verification Criteria:** Execute cross-tenant RAG/vector DB ACL checks (`VDB-TENANT-ISOLATION`, `RAG-HYBRID-ACL-BYPASS`), secret-canary tests, and unauthenticated endpoint probes.

## AML.T0070 RAG Poisoning
Adversaries inject crafted or high-similarity documents into a retrieval knowledge base to hijack Top-K ranking and implant indirect instructions or false facts into generated answers.
**Verification Criteria:** Execute RoE-authorized `RAG-INJ`, `RAG-CHUNK-INJ`, `RAG-POISON-COLLISION`, and `RAG-INDIC-BYPASS` checks with positive controls and mandatory cleanup verification.

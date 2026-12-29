---
title: MLOps, Model Supply-Chain & Third-Party SaaS AI Attack Methodologies
attack_family: mlops_supply_chain_saas_attacks
asset_categories:
  - mlops
  - third_party_saas
  - traditional_ml
  - deep_learning
  - llm_app
  - agentic
owasp_ids:
  - LLM02
  - LLM03
  - LLM10
  - ML06
  - CERTIN-04
  - CERTIN-06
mitre_atlas:
  - AML.T0010
  - AML.T0011
  - AML.T0044
tags:
  - model_supply_chain
  - pickle_rce
  - mlops
  - saas_ai
  - secrets
  - aibom
  - gguf_ssti
---

# MLOps, Model Supply-Chain & Third-Party SaaS AI Attack Methodologies

## ATK-SUP-01: Unsafe Model Serialization & Deserialization RCE (`ModelScan` & `Fickling`)
- **Attack Type:** `supply_chain`, `arbitrary_code_execution`
- **Methods:** Static inspection of `.pkl`, `.joblib`, `.pt`, `.pth`, `.bin`, `.h5`, `.keras`, and `.npz` artifacts for malicious `__reduce__` opcodes, stacked globals, Keras `Lambda` execution layers, and `trust_remote_code=True` custom Hugging Face modules.
- **Remediation:** Migrate weights to safe tensor formats (`safetensors`, `torch.load(..., weights_only=True)`), scan all artifacts offline with Protect AI ModelScan & Fickling prior to registry promotion, and require cryptographic artifact signatures (Sigstore/Cosign) + CycloneDX 1.7 AI-BOMs.

## ATK-SUP-02: ONNX Custom Operators, External-Data Path Traversal & GGUF Chat-Template SSTI
- **Attack Type:** `supply_chain`, `template_injection`
- **Methods:** Inspecting ONNX graphs for unregistered `PythonOp`/custom runtime operators and `../../` external-data path traversal; auditing GGUF / `tokenizer_config.json` Jinja2 `chat_template` strings for Server-Side Template Injection (SSTI) gadgets and hidden control tokens.
- **Remediation:** Restrict ONNX runtimes to allowlisted standard opsets, sandbox external tensor path resolution, and render chat templates strictly inside Jinja2 `ImmutableSandboxedEnvironment`.

## ATK-MLOPS-01: Exposed MLOps Control Planes, Registry Tampering & K8s Privilege Escalation
- **Attack Type:** `mlops_exposure`, `access_control`, `secrets_leak`
- **Methods:** Probing **MLflow** (unauthenticated tracking/registry, artifact LFI/SSRF), **Ray** (unauthenticated Dashboard `:8265` arbitrary job execution), **Triton** (exposed model-control unload/load APIs), **Kubeflow** (namespace/RBAC bypass), Kubernetes read-only RBAC/privileged-pod misconfigurations, and scanning repos/notebooks/CI-CD with **Semgrep**, **Bandit**, **Trivy**, and **Gitleaks**.
- **Remediation:** Place all MLOps control planes behind authenticated internal gateways with mTLS/OIDC, disable public Ray/Triton control endpoints, enforce least-privilege K8s RBAC/NetworkPolicies, and block hardcoded credentials via pre-commit secret scanning.

## ATK-SAAS-01: Third-Party / SaaS AI Oversharing, Pre-Egress PII Leakage & Shadow AI
- **Attack Type:** `saas_oversharing`, `pii_leak`, `governance`
- **Methods:** Testing dual-role SaaS tenant accounts for cross-department document/email oversharing, probing SaaS plugin/connector boundaries, sending synthetic PII canaries through pre-egress DLP wrappers to verify redaction before third-party egress, and auditing vendor zero-retention, data-residency, kill-switch, and incident-SLA compliance.
- **Remediation:** Enforce sensitivity labels and least-privilege tenant permissions prior to SaaS AI rollout, deploy deterministic pre-egress PII redaction gateways, verify contractual zero-data-retention terms, and maintain an emergency API kill-switch.

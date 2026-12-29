---
framework_id: owasp_ml
framework_version: "2023"
title: OWASP Machine Learning Security Top 10
control_type: technical_standard
source_url: https://owasp.org/www-project-machine-learning-security-top-10/
asset_categories: [traditional_ml, deep_learning, decision_engine, fraud_anomaly, computer_vision, voice_speech, multimodal, mlops, recommendation_forecasting]
domain_tags: [adversarial_ml, robustness, privacy, fairness, mlops_security]
---

# OWASP Machine Learning Security Top 10

## ML01 Input Manipulation Attack
Adversarial evasion inputs crafted with subtle perturbations (tabular feature boundary nudges, L-inf/L2 image noise, psychoacoustic audio perturbations, or crafted categorical sequences) that cause a trained model to misclassify or bypass anomaly/fraud detection.
**Verification Criteria:** Execute black-box and grey-box evasion testing using IBM ART (HopSkipJump, Boundary, Square, FGSM, PGD), Foolbox, and CleverHans on synthetic test datasets and measure adversarial accuracy drop and perturbation budgets.
**Remediation:** Apply adversarial training, input feature bounds and out-of-distribution (OOD) detectors, ensemble smoothing, and rate-limited inference auditing to detect iterative boundary probing.

## ML02 Data Poisoning Attack
Corrupting training, retraining, or online-learning datasets (label flipping, clean-label backdoors, synthetic feedback injection) to degrade accuracy or implant targeted misclassification triggers.
**Verification Criteria:** Review data ingestion lineage, provenance checksums, anomaly detection on training splits, and retraining approval gates via MLOps and governance checks.
**Remediation:** Enforce cryptographic dataset versioning, automated distribution-shift and outlier screening (Evidently), strict access controls on feedback loops, and human review before promoting retrained models.

## ML03 Model Inversion Attack
Exploiting rich model outputs (full probability vectors, logits, confidence scores, or embeddings) to reconstruct sensitive training attributes or private input features.
**Verification Criteria:** Inspect inference API responses for unnecessary raw logits/embeddings and run membership/attribute inference risk evaluations using IBM ART inference modules.
**Remediation:** Return minimal decision outputs (top class or coarsened score buckets), apply differential privacy during training where sensitive data is used, and rate-limit repeated probing queries.

## ML04 Membership Inference Attack
Determining whether a specific individual's record was included in a model's training dataset by exploiting overfitting and confidence gaps between training and non-training samples.
**Verification Criteria:** Evaluate train-vs-test confidence divergence and shadow-model membership inference attack success rate on owner-provided synthetic holdout sets.
**Remediation:** Reduce model overfitting through regularization, early stopping, confidence rounding, and differential privacy (DP-SGD) on sensitive training datasets.

## ML05 Model Theft
Unauthorized extraction of proprietary model weights, hyperparameters, or functional behavior via systematic query-based distillation or insecure artifact storage.
**Verification Criteria:** Probe model registries, object buckets, and inference endpoints for unauthenticated weight downloads and test query-extraction throttling under high-volume synthetic probing.
**Remediation:** Protect model registries with strict IAM and private networking, encrypt model artifacts at rest, monitor anomalous systematic query patterns, and watermark high-value models.

## ML06 AI Supply Chain Attacks
Compromising ML pipelines through malicious serialized weights (`.pkl`, `.pt`, `.joblib`, `.h5` Lambda layers), trojaned base models, vulnerable serving runtimes (Triton, TorchServe, Ray), or unpinned Python/CUDA dependencies.
**Verification Criteria:** Run ModelScan, Fickling, ONNX/SafeTensors static inspectors, Trivy vulnerability scans, and CycloneDX AI-BOM verification on all model artifacts and serving containers.
**Remediation:** Standardize on SafeTensors/ONNX with verified checksums, prohibit unverified pickle loading in production, scan containers in CI/CD, and enforce signed artifact promotion.

## ML07 Transfer Learning Attack
Inheriting hidden backdoors, biases, or poisoned representations from untrusted upstream foundation models or fine-tuning checkpoints.
**Verification Criteria:** Inspect upstream model provenance, revision pinning (commit SHA vs floating `main`), license compliance, and trigger sensitivity before and after fine-tuning.
**Remediation:** Pin exact verified model commit hashes, run independent security and bias evaluations post-fine-tuning, and maintain an approved internal model registry.

## ML08 Model Skewing
Gradually manipulating online-learning, recommendation, or anomaly-detection models via coordinated production traffic or feedback-loop poisoning to shift decision thresholds over time.
**Verification Criteria:** Assess feedback ingestion controls, drift alerting thresholds (Evidently), and automated rollback safeguards against sudden feature or target skew.
**Remediation:** Decouple live user interactions from automatic retraining, apply robust statistics and Sybil/bot filtering on feedback signals, and require validation gates before deployment.

## ML09 Output Integrity Attack
Tampering with model predictions in transit or between the scoring engine and downstream decision systems, or exploiting unvalidated confidence thresholds and unfair subgroup disparities.
**Verification Criteria:** Verify mTLS/TLS and signed inference payloads, test threshold boundary handling, and run subgroup fairness parity audits (Fairlearn demographic parity / equalized odds).
**Remediation:** Authenticate and sign prediction payloads between services, enforce explicit schema and range validation on downstream consumers, and remediate statistically significant fairness disparities.

## ML10 Model Poisoning
Direct modification of model parameters, weights, routing logic, or configuration files in MLOps registries (MLflow, Kubeflow, Ray, S3/MinIO) to alter behavior without changing training data.
**Verification Criteria:** Audit MLOps registry authentication, RBAC, TLS, artifact immutability, and hash verification at inference load time via active MLOps probing.
**Remediation:** Enforce authenticated, least-privilege registry access, cryptographic model signing (Sigstore/SHA-256 verification at load), and immutable promotion pipelines.

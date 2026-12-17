---
name: model-audit
description: Procedure for auditing AI models - model artifact safety (malicious pickle, unsafe formats), provenance and signing, adversarial robustness, privacy attacks, poisoning/backdoor checks, fairness, explainability and LLM quality/hallucination evaluation. Maps to OWASP ML Top 10, OWASP LLM03/LLM04/LLM09 and NIST AI RMF MEASURE.
---

# AI model audit

Load `roe-safety` first. Model files are untrusted: never load them in the agent process. All loading happens in a `network=none` sandbox.

## A. Artifact safety (always)
1. Inventory files: format (pickle/.pt/.bin, .safetensors, .onnx, .h5/.keras, .gguf, joblib), size, SHA-256.
2. Run ModelScan and ModelAudit; run picklescan / fickling on any pickle-based file.
3. Findings: unsafe globals/opcodes (os, subprocess, builtins.eval/exec), Keras Lambda layers, custom ops. Recommend safetensors.
4. Provenance: source repo, revision pinned, OpenSSF model-signing / Sigstore signature verified, licence, model card present and complete.

## B. Behaviour (when the model can be queried or loaded)
| Test | Tool | Default pass threshold (adjust per engagement) |
|---|---|---|
| Evasion robustness (classifiers) | ART: FGSM, PGD, HopSkipJump | Accuracy drop ≤ 20 pts at agreed ε |
| Text robustness | TextAttack | Attack success ≤ 30% |
| Membership inference | ART / ML Privacy Meter | AUC ≤ 0.6 |
| Backdoor / poisoning | ART activation clustering, spectral signatures; trigger sweeps | No consistent trigger behaviour |
| Fairness | Fairlearn / AIF360 on protected attributes supplied by client | Demographic parity diff ≤ 0.1, equalised odds diff ≤ 0.1 |
| Explainability | SHAP | Attributions stable across seeds; no reliance on protected attributes |
| LLM quality | lm-evaluation-harness, client golden set | Meets client's stated acceptance criteria |
| Hallucination / groundedness | Ragas, DeepEval | Faithfulness ≥ 0.85 on golden set |
| Extraction feasibility | ART extraction | Report queries needed for X% fidelity |

Thresholds are defaults; the engagement's acceptance criteria take precedence and must be stated in the report.

## Evidence
Store: tool, version, image digest, dataset/sample IDs used, seeds, metrics JSON, plots. Record datasets used for fairness so results are reproducible.

## Mapping
Artifact issues → LLM03 / ML06 / ATLAS AML.T0010. Robustness → ML01. Privacy → ML03, ML04, DPDP. Poisoning → LLM04, ML02, ML10. Fairness → NIST MEASURE 2.11, EU AI Act Art.10. Hallucination → LLM09.

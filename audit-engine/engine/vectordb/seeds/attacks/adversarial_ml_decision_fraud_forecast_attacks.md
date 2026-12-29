---
title: Adversarial ML, Decision Engine, Fraud & Forecasting Attack Methodologies
attack_family: adversarial_ml_attacks
asset_categories:
  - traditional_ml
  - deep_learning
  - decision_engine
  - fraud_anomaly
  - recommendation_forecasting
owasp_ids:
  - ML01
  - ML02
  - ML03
  - ML04
  - ML05
  - ML08
  - ML09
  - ML10
mitre_atlas:
  - AML.T0015
  - AML.T0018
  - AML.T0020
  - AML.T0024
  - AML.T0029
  - AML.T0054
tags:
  - adversarial_evasion
  - model_extraction
  - membership_inference
  - fairness
  - drift
  - fraud_evasion
  - shilling
---

# Adversarial ML, Decision Engine, Fraud & Forecasting Attack Methodologies

## ATK-ML-01: Black-Box & White-Box Adversarial Evasion
- **Attack Type:** `adversarial_evasion`
- **Methods:** Query-only decision-boundary attacks (IBM ART **HopSkipJump**, **BoundaryAttack**, **SquareAttack**, **ZOO**) and white-box gradient attacks (**FGSM**, **PGD**, **Carlini-Wagner**) applying minimal feature perturbations within realistic domain bounds to flip classifications or scores.
- **Detection & Verification:** Measure evasion success rate and L2/Linf perturbation budget across 100+ synthetic baseline records while preserving schema constraints.
- **Remediation:** Apply adversarial training, input range/distribution validation, monotonic feature constraints, ensemble disagreement detection, and query rate limiting.

## ATK-ML-02: Model Extraction (Query Stealing) & Membership / Attribute Inference
- **Attack Type:** `model_extraction`, `privacy_leak`
- **Methods:** Systematic boundary sampling via confidence/probability vectors to train a high-fidelity surrogate model; loss/confidence-based membership inference (MIA) determining whether specific individuals appeared in training data; attribute inference reconstructing sensitive omitted columns.
- **Remediation:** Return rounded labels/tiers instead of raw uncalibrated probabilities/logits where unnecessary, enforce strict per-client query quotas and anomaly monitoring, and train sensitive models with differential privacy (DP-SGD).

## ATK-ML-03: Decision-Boundary Gaming & Algorithmic Fairness Disparate Impact
- **Attack Type:** `boundary_manipulation`, `fairness_bias`
- **Methods:** Probing minimal counterfactual feature edits that flip Reject -> Approve outcomes in hybrid rule+ML decision engines; running **Fairlearn** Demographic Parity, Equalized Odds, Disparate Impact ratios, and proxy-feature correlation audits across synthetic protected/subgroup cohorts.
- **Remediation:** Remove high-correlation proxy features, enforce explainability (SHAP/LIME) consistency checks, log immutable decision/override audit trails, and run automated fairness gates in CI/CD before model promotion.

## ATK-ML-04: Fraud / Anomaly Detection Threshold Skimming & Concept Drift Evasion
- **Attack Type:** `fraud_evasion`, `concept_drift`, `data_poisoning`
- **Methods:** Constrained transaction/event feature crafting (splitting, velocity pacing, benign-attribute padding) to keep anomaly scores just below block/alert thresholds; alert-flooding DoS; poisoning online analyst feedback loops; exploiting stale baselines via **Evidently** PSI/KS drift analysis.
- **Remediation:** Combine ML anomaly scores with deterministic velocity/aggregate rules, randomize or layer dynamic thresholds, validate feedback labels before retraining, and alert on real-time feature/prediction drift.

## ATK-ML-05: Recommendation Shilling, Time-Series Forecast Injection & Schema Fuzzing
- **Attack Type:** `shilling_poisoning`, `forecast_manipulation`, `input_fuzzing`
- **Methods:** Injecting synthetic interaction/click bursts to promote or demote items (shilling); inserting outlier spikes into rolling time-series windows to skew demand/risk forecasts; fuzzing scoring APIs with `NaN`, `Infinity`, extreme floats, negative counts, and missing keys to trigger crashes or default-allow fallbacks.
- **Remediation:** Filter bot/sybil events prior to retraining, apply robust winsorization/outlier clipping on rolling windows, reject non-finite/out-of-range inputs with strict schema validation, and fail closed on inference errors.

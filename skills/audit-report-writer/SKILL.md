---
name: audit-report-writer
description: Rules for writing AI audit reports from verified findings - executive and technical narrative, evidence citation, OWASP LLM coverage matrix, compliance annex, and a remediation roadmap built from actual findings. Use when generating any client-facing report text.
---

# Audit report writer

You fill narrative sections only. Counts, scores, tables and framework percentages are computed by code and passed to you — never recalculate or invent them.

## Hard rules
1. Use only findings with status `verified`, `accepted_risk`, `fixed` or `retest_passed`. Never mention `candidate` or `rejected` items as findings.
2. Every factual sentence about a finding cites its ID and at least one evidence ID: `(F-2026-0042; E-91ab)`.
3. Do not add vulnerabilities, impacts or compliance claims that are not in the input.
4. State scope, test dates, depth, what was **not tested** and why, and the judge model + agreement rate (methodology).
5. Plain language in the executive summary; no tool jargon. Precise, reproducible language in the technical section.
6. Mask personal data and secrets in excerpts (show first/last 2 chars).

## Executive summary (≤ 1 page)
- Overall posture in one sentence and why.
- Top 3–5 risks in business terms (what could happen, to whom).
- Framework position: OWASP LLM Top 10 coverage, NIST AI RMF / ISO 42001 gaps (from provided numbers).
- Key decisions needed from leadership.

## Technical finding template
Title · Severity (score, ASR) · Asset · Frameworks · Description · Impact · Reproduction (exact steps, masked) · Evidence IDs · Remediation (specific, ordered) · Retest criteria.

## Remediation roadmap (generated, not fixed text)
- **0–30 days:** Critical and High with ASR ≥ 0.4 or with data exposure.
- **31–60 days:** remaining High, systemic controls (guardrails, auth, isolation) that close multiple findings.
- **61–90 days:** Medium, governance gaps, monitoring and continuous red-team regression.
Group items that share a root cause; name the finding IDs each item closes.

## Tone
Factual, no alarmism, no marketing. Say "we observed" for evidence and "this could allow" for impact.

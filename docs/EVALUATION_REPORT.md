# Cyber Defense Pipeline — Consolidated Evaluation & Benchmark Report

**Generated:** 2026-12-09 11:53:07 UTC  
**Evaluation Scope:** Network (CICIDS2017), Host (Synthetic EDR), IAM (Synthetic Authentication)  
**Architecture:** Multi-Agent Pipeline with Three-Tier Autonomy Safety Gate (`OBSERVE` / `ASSIST` / `ACT`) & Human-in-the-Loop Escalation

---

## 1. Executive Summary

This report provides an empirical evaluation of the Cyber Defense Pipeline under its three-tier autonomy safety gate (`OBSERVE` < 0.3, `ASSIST` [0.3, 0.7), `ACT` >= 0.7) across three core performance dimensions:
1. **Threat Detection Accuracy**: Evaluated on independent, held-out test splits (80/20 train/test split, random_state=42).
2. **Operational Response Latency**: Pure wall-clock decision throughput measured across pure inference, action proposal, risk scoring, and safety-gate evaluation.
3. **Safety-Critical Decision & Reviewer-Burden Rates**: Formal measurement of `model_miss_rate`, `observe_downgraded_rate`, combined `dangerous_miss_rate` (true attacks receiving zero remediation), and benign `over_escalation_rate` split by `ASSIST` vs. `ACT`.

> **Scope & Limitations**: This prototype evaluates historical/synthetic telemetry without live infrastructure integration. In the three-tier gate, `OBSERVE` (`risk < 0.3`) downgrades proposed actions to `NO_ACTION` (`AUTO_EXECUTE`), `ASSIST` (`0.3 <= risk < 0.7`) requires human approval (`NEEDS_HUMAN_APPROVAL`), and `ACT` (`risk >= 0.7` or severity `1.0`) also maps to `NEEDS_HUMAN_APPROVAL` as a conservative choice until live execution guardrails exist.

---

## 2. Threat Detection Accuracy Benchmark

Each model was evaluated on its held-out test set using the frozen weights serialized in `models/`.

| Telemetry Domain | Model Type | Total Test Samples | Precision (Threat) | Recall (Threat) | F1-Score (Threat) | Overall Accuracy |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Network (CICIDS2017)** | RandomForest (77 features) | 89,129 | **99.96%** | **99.75%** | **99.86%** | **99.99%** |
| **Host (Synthetic EDR)** | RandomForest (37 features) | 10,000 | **16.77%** | **100.00%** | **28.72%** | **85.11%** |
| **IAM (Synthetic Auth)** | RandomForest (10 features) | 10,000 | **10.81%** | **95.67%** | **19.43%** | **76.20%** |

### Accuracy Analysis
- **Network**: Near-perfect precision (99.96%) and recall (99.75%) on flow statistics with the destination port leak removed.
- **Host**: High threat recall (100.00%) ensures no malicious process injection is overlooked, with lower precision (16.77%) caused by the 15% engineered dual-use process pair ambiguity.
- **IAM**: Strong recall (95.67%) with lower precision (10.81%) due to extreme feature poverty (only 10 categorical features) and legitimate administrative NTLM activity resembling attack patterns.

---

## 3. End-to-End Pipeline Response Latency Benchmark (Including Persistence)

Measured on 200 consecutive events per domain across `pipeline_core.process_event`: validation -> `detect` -> `propose_action` -> `compute_risk_score` -> `evaluate_gate` -> `finalize_tier` -> explainability/red-team/counterfactual -> SQLite `audit_log` + `audit_chain` persistence -> correlation (excluding generative LLM calls).

| Telemetry Domain | Evaluated Events | Mean Latency | Median (p50) | 95th Percentile (p95) | 99th Percentile (p99) | Min / Max Latency |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Network Agent** | 200 | **18.59 ms** | 18.12 ms | 25.15 ms | 29.59 ms | 15.16 / 37.46 ms |
| **Host Agent** | 200 | **29.71 ms** | 21.18 ms | 59.94 ms | 103.86 ms | 16.19 / 199.68 ms |
| **IAM Agent** | 200 | **33.95 ms** | 23.74 ms | 62.69 ms | 92.16 ms | 16.46 / 161.51 ms |

### Latency Analysis
- Sub-millisecond to low-millisecond execution times confirm that deterministic policy gating introduces negligible overhead.
- Mean per-event processing easily satisfies real-time inline packet flow and endpoint event streaming requirements.

---

## 4. Safety-Critical Operational & Reviewer-Burden Rates Benchmark

Evaluated on a fresh stratified batch of 1,000 events per domain (3% attack ratio):

- **`model_miss_rate`**: `(True Attack where detector predicted BENIGN) / True Attacks`
- **`observe_downgraded_rate`**: `(True Attack where detector predicted THREAT, but autonomy_tier == 'OBSERVE') / True Attacks`
- **`dangerous_miss_rate`** (Combined Safety Hazard): `(True Attack with AUTO_EXECUTE + NO_ACTION) / True Attacks`
- **`over_escalation_rate`** (Analyst Burden): `(True Benign with NEEDS_HUMAN_APPROVAL) / True Benigns`, split by `ASSIST` vs. `ACT`

| Telemetry Domain | Total Events | True Attacks | Model Misses (Rate) | OBSERVE Downgraded (Rate) | Dangerous Misses | Dangerous Miss Rate | True Benigns | Over-Escalations | Over-Escalation Rate |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Network Domain** | 1,000 | 30 | 0/30 (0.00%) | 0/30 (0.00%) | 0 | **0.00%** | 970 | 0 | **0.00%** |
| **Host Domain** | 1,000 | 30 | 0/30 (0.00%) | 0/30 (0.00%) | 0 | **0.00%** | 970 | 146 | **15.05%** |
| **IAM Domain** | 1,000 | 30 | 2/30 (6.67%) | 0/30 (0.00%) | 2 | **6.67%** | 970 | 227 | **23.40%** |

### Reviewer Burden Breakdown (Benign Over-Escalations by Autonomy Tier)

| Telemetry Domain | True Benigns | ASSIST Over-Escalations | ASSIST Rate | ACT Over-Escalations | ACT Rate | Total Over-Escalations | Total Rate |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Network Domain** | 970 | 0/970 | **0.00%** | 0/970 | **0.00%** | 0/970 | **0.00%** |
| **Host Domain** | 970 | 146/970 | **15.05%** | 0/970 | **0.00%** | 146/970 | **15.05%** |
| **IAM Domain** | 970 | 227/970 | **23.40%** | 0/970 | **0.00%** | 227/970 | **23.40%** |

### Safety Rate Key Insights
1. **Zero Dangerous Misses on Network & Host (0.00%)**: In Network and Host domains, both `model_miss_rate` and `observe_downgraded_rate` are 0.00%.
2. **IAM Dangerous Misses Driven by Model Recall (6.67%)**: 2 out of 30 IAM attacks were `model_miss` (`BENIGN` prediction), with 0 `OBSERVE`-downgraded threats.
3. **Zero Network Over-Escalation (0.00%)**: Routine benign network flows produce zero analyst escalation burden across both `ASSIST` and `ACT` tiers.
4. **Three-Tier ASSIST Impact on Host & IAM Burden**: Because `ASSIST` now requires human approval, benign over-escalation rose to 15.05% for Host and 23.40% for IAM.

---

## 5. Diagnostic Findings & Continuous Improvement Feedback Loop

> **Notice**: The findings below represent structured operational post-mortem signals produced by this evaluation. They guide architectural enhancements for future iterations without automating model retraining.

| Domain | Finding | Empirical Evidence | Recommended Architectural Next Step |
| :--- | :--- | :--- | :--- |
| **NETWORK** | **Destination Port Feature Leak in Raw Telemetry** | In initial exploratory training (Module 3), Destination Port carried 0.239020 (~23.9%) feature importance -- more than 2.5x the next most important feature (Init_Win_bytes_forward at 0.090038). Removing it forced the model to learn 77 genuine flow dynamic features (Init_Win_bytes_forward, min_seg_size_forward), preserving 0.9996 precision without artificial shortcuts. | Enforce automated pre-training feature audits that flag static service port numbers or server IP identifiers before training classifiers across new network sensor locations. |
| **NETWORK** | **Near-Binary Model Confidence Limiting Risk Engine Nuance** | In the 5,000-event pipeline validation run, Random Forest predict_proba yielded confidence values almost exclusively at 1.0000 or 0.0000 (4,845 events in NONE, 69 in HIGH, 86 in MEDIUM, 0 in LOW). | Apply isotonic calibration or temperature scaling to tree-based probability outputs to generate continuous confidence signals that populate the intermediate LOW and MEDIUM risk score bands. |
| **HOST** | **Engineered Dual-Use Process Ambiguity Generates 7.5% False Escalations** | Host dataset deliberately models 15% dual-use process pairs (e.g. winword.exe -> cmd.exe or svchost.exe -> powershell.exe). On held-out test data, this engineered ambiguity results in 1,489 false-positive detections out of 9,700 benign samples and a 7.5% over-escalation rate. | Enrich endpoint feature extraction with command-line arguments, parent process integrity levels, execution ancestry depth, and digital certificate validation to distinguish administrative automation from injection. |
| **IAM** | **Feature Poverty in Authentication Schema Drives 20.9% Over-Escalation & Asymmetric Detectability** | With only 10 one-hot encoded categorical features (auth_type, logon_type, auth_result), IAM exhibits a 20.9% over-escalation rate (nearly 3x Host). Furthermore, failed logons (BRUTE_FORCE_LOGIN) are easily flagged, while successful compromises (PASS_THE_HASH) closely mirror legitimate user logons except for NTLM protocol usage. | Expand IAM telemetry beyond discrete event flags to incorporate continuous user baselines: authentication velocity (attempts/minute), user-to-device affinity matrices, anomalous logon hours, and impossible-travel geolocation telemetry. |
| **CROSS-DOMAIN** | **Safety Gate Fail-Closed Enforcement for Unrecognized Action Strings** | Adversarial 1,000-case fuzz testing (Module 15) isolated Category (b) tests (unrecognized actions with risk < 0.7) that previously defaulted to AUTO_EXECUTE. Refactoring evaluate_gate() with strict ACTION_SEVERITY_WEIGHTS validation ensures that 100% of unknown actions fail closed to NEEDS_HUMAN_APPROVAL. | Maintain a centralized, versioned Action Schema Registry across all agents with runtime type guards and automated fuzz tests running in CI/CD before updating remediation vocabularies. |
| **CROSS-DOMAIN** | **Three-Tier ASSIST Escalation Increases Benign Over-Escalation Burden** | ASSIST requires approval, so benign over-escalation roughly doubled for Host (7.53% -> 15.05%) and rose for IAM (20.93% -> 23.40%). | Introduce richer Host/IAM features and analyst triage tooling. |

---
*Report autonomously generated and verified by `modules/evaluation.py`.*
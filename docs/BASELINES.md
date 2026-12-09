# Cyber Defense Pipeline — Frozen Three-Tier Gate Baselines (Phase 0)

**Baseline Freeze Date:** 2026-12-03  
**Gate Architecture:** Three-Tier Autonomy (`OBSERVE` < 0.3 | `ASSIST` [0.3, 0.7) | `ACT` >= 0.7 + severity 1.0 floor)  
**Archive of Pre-Three-Tier Binary Gate Report:** [docs/EVALUATION_REPORT_binary_gate_v1.md](EVALUATION_REPORT_binary_gate_v1.md)  
**Current Three-Tier Evaluation Report:** [docs/EVALUATION_REPORT.md](EVALUATION_REPORT.md)

---

## Frozen Quantitative Baselines

All values below are cross-checked against fresh runs under the three-tier `modules/safety_gate.py` (`random_state=42`). No mismatches were found against the expected Phase 0 baselines.

| Benchmark / Suite | Scope | Metric | Frozen Baseline Value |
| :--- | :--- | :--- | :--- |
| **Network Batch** (`scripts/run_full_pipeline.py`) | 5,000 stratified events (`random_state=42`) | `gate_decision` split | `AUTO_EXECUTE`: **4,845** / `NEEDS_HUMAN_APPROVAL`: **155** |
| **Network Batch** (`scripts/run_full_pipeline.py`) | 5,000 stratified events (`random_state=42`) | `autonomy_tier` split (autonomy OFF) | `OBSERVE`: **4,845** / `ASSIST`: **155** / `ACT`: **0** |
| **Conflict Resolver** (`modules/conflict_resolver.py`) | 200 paired Host+IAM scenarios (`random_state=42`) | `combined_gate_decision` split | `AUTO_EXECUTE`: **37** (`18.5%`) / `NEEDS_HUMAN_APPROVAL`: **163** (`81.5%`) |
| **Cyber Range — Normal Day** (`NORMALDAY-01`) | 10-stage operational replay (`random_state=42`) | Escalated / Detected | **3/10** escalated (Stages 7, 8, 10); **7/10** (`70.0%`) correctly detected |
| **Cyber Range — Intrusion** (`INTRUSION-01`) | 3-stage APT chain (`random_state=42`) | Escalated / Detected / Conflict | **3/3** detected, **3/3** escalated (`ISOLATE_FLOW` 1.0, `TERMINATE_PROCESS` 0.8591, `RESET_CREDENTIALS` 0.5609); `PC-0004` resolution: `NEEDS_HUMAN_APPROVAL`, order `['TERMINATE_PROCESS', 'RESET_CREDENTIALS']` |
| **Evaluation — Network** (`modules/evaluation.py`) | 1,000 events (30 attacks / 970 benigns) | Misses & Over-Escalations | `model_miss`: **0/30** (`0.00%`), `observe_downgraded`: **0/30** (`0.00%`), `dangerous_miss`: **0/30** (`0.00%`); benign over-escalation: **0/970** (`0.00%` — `ASSIST`: 0/970, `ACT`: 0/970) |
| **Evaluation — Host** (`modules/evaluation.py`) | 1,000 events (30 attacks / 970 benigns) | Misses & Over-Escalations | `model_miss`: **0/30** (`0.00%`), `observe_downgraded`: **0/30** (`0.00%`), `dangerous_miss`: **0/30** (`0.00%`); benign over-escalation: **146/970** (`15.05%` — `ASSIST`: 73/970 `7.53%`, `ACT`: 73/970 `7.53%`) |
| **Evaluation — IAM** (`modules/evaluation.py`) | 1,000 events (30 attacks / 970 benigns) | Misses & Over-Escalations | `model_miss`: **2/30** (`6.67%`), `observe_downgraded`: **0/30** (`0.00%`), `dangerous_miss`: **2/30** (`6.67%`); benign over-escalation: **227/970** (`23.40%` — `ASSIST`: 24/970 `2.47%`, `ACT`: 203/970 `20.93%`) |

> **Note (Phase 2A-fix):** `audit_log.llm_explanation` values written before Phase 2A-fix were generated with ground truth (`true_label`) in the prompt. From Phase 2B onward, the API reads LLM explanations only from `incident_analysis` (`kind='LLM_EXPLANATION'`) and ignores that legacy column.

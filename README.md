# IRIS — Cyber Defense Pipeline & Autonomous Defense Console

> **SIMULATION MODE:** Everything in this repository operates on historical/synthetic telemetry and a local SQLite simulation store (`sim_entities`). No real network, host, or identity infrastructure is ever touched.

**IRIS** is a multi-domain, safety-gated, and cryptographically auditable cyber defense pipeline paired with a single-worker FastAPI control plane and a Next.js defense console.

It ingests **Network (CICIDS2017)**, **Host (Endpoint/EDR)**, and **IAM (Authentication)** telemetry through one deterministic pipeline (`modules/pipeline_core.py`), computes asset-aware operational risk, enforces a fail-closed three-tier safety gate (`OBSERVE` / `ASSIST` / `ACT`), runs deterministic red-team challenges and counterfactuals, links every decision into a SHA-256 tamper-evident audit chain (`audit_chain`), and streams updates live to operators over Server-Sent Events (SSE).

---

## 1. System Architecture

![IRIS System Architecture](docs/images/iris_system_architecture.jpg)

```mermaid
flowchart LR
    subgraph Domains["Telemetry Domains"]
        N["Network Flow<br/>(CICIDS2017 · 77 features)"]
        H["Host Endpoint<br/>(Synthetic EDR · 37 features)"]
        I["IAM Auth<br/>(Synthetic Auth · 10 features)"]
    end

    subgraph Engine["Core Decision Engine (modules/)"]
        PC["pipeline_core.py<br/>process_event()"]
        RG["risk_engine.py + safety_gate.py<br/>+ autonomy.py"]
        EX["explainability.py + red_team.py"]
        CO["correlator.py + triage.py"]
        SE["response_executor.py<br/>+ sim_environment.py"]
        AC["audit_log.py + audit_chain.py<br/>(SHA-256 linked)"]
    end

    subgraph ControlPlane["Control Plane & Console"]
        API["FastAPI Single Worker<br/>(api/main.py + SSE Bus)"]
        WEB["IRIS Cockpit<br/>(Next.js App Router · web/)"]
    end

    N --> PC
    H --> PC
    I --> PC
    PC --> RG --> EX --> AC
    AC --> SE
    AC --> CO
    AC <--> API
    API <-->|"REST + /api/stream (SSE)"| WEB
```

---

## 2. Unified Event Decision Pipeline (`process_event`)

Every event—whether submitted from the API, the background simulator, a campaign, or evaluation benchmarks—passes through the exact same deterministic path in [`modules/pipeline_core.py`](modules/pipeline_core.py) with **zero LLM calls** and **zero ground-truth leakage** in the decision path.

![IRIS 9-Stage Event Decision Pipeline](docs/images/decision_pipeline_flow.jpg)

```mermaid
flowchart TD
    V["1. Validate Event<br/>(Strict schema, finite numbers)"] --> D["2. ML Threat Detection<br/>(RandomForest, n_jobs=1)"]
    D --> P["3. Domain Agent Proposal<br/>(network_agent / host_agent / iam_agent)"]
    P --> R["4. Risk Scoring<br/>(confidence × severity × asset_factor)"]
    R --> G["5. Safety Gate & Autonomy<br/>(OBSERVE / ASSIST / ACT)"]
    G --> E["6. Explainability<br/>(ATT&CK, D3FEND, Feature Weights)"]
    E --> RT["7. Advisory Analysis<br/>(Heuristic Red-Team + Counterfactual)"]
    RT --> LOG["8. Persist & Chain<br/>(audit_log + SHA-256 audit_chain)"]
    LOG --> EXEC["9. Simulated Execution & Correlator<br/>(ACT auto-exec + Incident Grouping)"]
```

### Key Pipeline Guarantees
- **No Ground-Truth Leakage**: Dataset labels (`label`, `true_label`, `is_malicious`) are stripped before inference, proposal, risk, gate, explainability, and prompt construction. MITRE ATT&CK / D3FEND mappings use observable rule hints (`infer_attack_hint`), while true labels are reserved strictly for post-hoc `sim_outcomes` and offline benchmarks.
- **Fail-Closed by Design**: Unknown actions, missing risk scores, or severity `1.0` destructive actions always route to `ASSIST` (`NEEDS_HUMAN_APPROVAL`).
- **Deterministic Core, On-Demand LLM**: Background/autonomous paths never call an LLM; Gemini explanations and LLM red-team challenges run only on-demand via bounded rate-limited workers (`POST /api/decisions/{id}/explain` and `/challenge`) with prompt sanitization (`sanitize_for_prompt`) and groundedness verification.

---

## 3. Safety Tiers, Guardrails & Autonomy

Autonomy (`ALLOW_AUTONOMOUS_ACT`) is **OFF by default**. Destructive containment (`ISOLATE_FLOW`, `TERMINATE_PROCESS`, `RESET_CREDENTIALS`) can never be automated.

![Safety Tiers, Guardrails & Autonomy](docs/images/autonomy_safety_tiers.jpg)

```mermaid
flowchart TD
    IN["Risk Result + Proposed Action"] --> CHK1{"action == NO_ACTION<br/>or risk < 0.30?"}
    CHK1 -->|Yes| OBS["Tier: OBSERVE<br/>Gate: AUTO_EXECUTE (NO_ACTION)<br/>Log only, zero disruption"]
    CHK1 -->|No| GATE["Base Gate: ASSIST<br/>NEEDS_HUMAN_APPROVAL"]
    GATE --> ELIG{"All 7 Autonomy Checks Pass?<br/>1. Master Switch ON<br/>2. Action in REVERSIBLE_ACTIONS<br/>3. Confidence >= 0.90<br/>4. Asset != Critical Tier 2<br/>5. Hourly Cap <= 20/hr<br/>6. Circuit Breaker Closed (<3 FP/hr)<br/>7. Heuristic Red-Team == SUPPORTS"}
    ELIG -->|Yes| ACT["Tier: ACT<br/>AUTO_EXECUTE Reversible Action<br/>(RATE_LIMIT_FLOW / SANDBOX_PROCESS / REQUIRE_MFA_STEPUP)"]
    ELIG -->|No| KEEP["Stay in ASSIST<br/>Record autonomy_blocked_by reasons"]
```

### Protected Policy Invariants (`modules/policy.py`)
Versioned policies in `policy_versions` allow admins to tune thresholds, weights, and notification rules with full diff previews and rollback—while **hard-enforcing invariants** (attempting to weaken any invariant raises `ValueError` / HTTP `422` and logs the attempt):
1. `ISOLATE_FLOW`, `TERMINATE_PROCESS`, and `RESET_CREDENTIALS` remain severity `1.0` (human approval mandatory).
2. Unknown actions and missing risk inputs always fail closed to `ASSIST`.
3. Recorded human decisions (`APPROVED`, `REJECTED`, `OVERRIDDEN`) are immutable (`409 Conflict` on re-decision).

---

## 4. Incident Correlation, Conflict Resolution & Audit Chain

### Cross-Domain Correlation & Triage (`modules/correlator.py`, `modules/triage.py`)
```mermaid
flowchart LR
    EV["Actionable Decision<br/>(final_action != NO_ACTION)"] --> GRP{"Has campaign_id?"}
    GRP -->|Yes| CID["Group by campaign_id"]
    GRP -->|No| COMP["Group by computer<br/>within 10-min window<br/>(max 12 members/incident)"]
    CID --> INC["Incident Record (incidents)"]
    COMP --> INC
    INC --> MULTI{"Has both HOST & IAM?"}
    MULTI -->|Yes| CR["resolve_conflict()<br/>Set combined_decision & execution_order"]
    MULTI -->|No| PRIO["triage.py Priority Score<br/>50·risk + 15·tier + 10·blast + 10·HIGH + age"]
```

### Tamper-Evident Audit Chain & Simulated Execution
```mermaid
sequenceDiagram
    participant P as pipeline_core
    participant DB as audit_log + audit_chain
    participant H as Operator / Autonomy
    participant S as sim_environment (sim_entities)

    P->>DB: Insert audit_log + DECISION chain event (SHA-256 prev_hash)
    alt Tier == ASSIST
        H->>DB: record_human_decision(APPROVED | OVERRIDDEN | REJECTED)
        DB->>DB: Append HUMAN_DECISION event (immutable)
    else Tier == ACT (Autonomy ON)
        H->>DB: maybe_autonomous_execute()
    end
    DB->>S: Apply simulated state (BLOCKED / TERMINATED / SANDBOXED / MFA_STEPUP)
    DB->>DB: Append EXECUTION + OUTCOME chain events
    Note over DB: verify_chain() walks every seq and recomputes SHA-256 hashes
```

---

## 5. Defense Console (`web/`) & Control Plane (`api/`)

![IRIS Defense Console Overview](docs/images/cockpit_ui_overview.jpg)

```mermaid
flowchart LR
    subgraph Client["Next.js 15 App Router (web/)"]
        UI["11 Console Routes<br/>Light (Default) + Dark Theme<br/>Self-Explaining (i) Popovers"]
        SSE["EventStreamProvider<br/>(/api/stream + batched invalidation)"]
    end

    subgraph Server["FastAPI Single Worker (api/)"]
        AUTH["Argon2 + httpOnly JWT Cookie<br/>+ X-Requested-With: cockpit<br/>+ Login Throttle (5/10m)"]
        ROUTERS["9 API Routers (54 routes)<br/>SQL Aggregates + ThreadPool Write Lock"]
        SIM["Background Simulator +<br/>Rate-Limited LLM/Eval Workers"]
    end

    UI <-->|"Typed openapi-fetch"| AUTH --> ROUTERS
    SIM <--> ROUTERS
    ROUTERS -->|"In-process EventBus"| SSE --> UI
```

### Console Pages
| Route | Role | Purpose |
| :--- | :--- | :--- |
| `/` | `VIEWER+` | **Command Center**: 6 KPI cards, 8 ECharts visualizations (activity, Sankey funnel, risk distribution, heatmap, ATT&CK tactics, outcomes, response times, autonomy gauge), live feed |
| `/queue` | `VIEWER+` (`ANALYST+` actions) | **Triage Queue**: Priority-ordered `ASSIST` alerts, incident grouping, keyboard triage (`J/K/A/R/O/X/?`), destructive action confirmation gate, bulk reject |
| `/incidents` & `/incidents/[id]` | `VIEWER+` | **Correlated Incidents**: Member timeline in recommended `execution_order`, conflict-resolution reasoning, ordered incident decisioning |
| `/decisions` & `/decisions/[id]` | `VIEWER+` | **Decisions Audit Trail**: Virtualised cursor-paginated history, URL filters, CSV export, full trace waterfall, red-team & counterfactual cards, print report |
| `/simulator` | `VIEWER+` (`ANALYST+` controls) | **Telemetry Simulator**: Replay mode (`0.2–20` events/s), `INTRUSION-01` & `NORMALDAY-01` live campaign stepper, attack burst, live throughput charts |
| `/assets` | `VIEWER+` (`ADMIN` reset) | **Assets & Simulation State**: 50-node interactive topology graph (blast radius, risk fill, tier ring, sim state), per-asset drawer, simulation state reset |
| `/autonomy` | `VIEWER+` (`ADMIN` edits) | **Autonomy & Policy**: Grouped policy editor with diff preview, locked invariants, version rollback, `ENABLE AUTONOMY` typed confirmation, breaker reset, notification log |
| `/audit` | `VIEWER+` | **Audit Integrity**: One-click SHA-256 chain verification, head receipt JSON export, cursor event explorer, type breakdown charts |
| `/evaluation` | `VIEWER+` (`ADMIN` run) | **Evaluation**: Model accuracy table, latency percentiles (`p50`/`p95`/`p99`), safety miss/over-escalation cards, background benchmark trigger |
| `/users` | `ADMIN` | **User Management**: Create accounts, change roles, disable/enable, reset passwords (with last-active-admin guard) |
| `/settings` | `VIEWER+` | **Workspace Settings**: Light/Dark theme, layout density, UTC/local timestamps, reduced-motion override |

---

## 6. Quick Start (Single-Command Build & Launch)

### Prerequisites
- **Python 3.11+** (`pip install -r requirements.txt`)
- **Node.js 20+** (`cd web && npm install`)
- Set a strong password in `.env` (or pass `--password` on the command line):
  ```ini
  ADMIN_PASSWORD=YourStrongPassword!2026
  # Optional: GEMINI_API_KEY=... (LLM stays disabled by default when DISABLE_LLM=1)
  ```

### Single-Command Activate / Deactivate

**Windows (PowerShell):**
```powershell
# Build frontend (if needed), seed demo DB (if missing), start API + Next.js production server, and verify readiness
./iris.ps1 up

# Check running processes and HTTP health
./iris.ps1 status

# Cleanly stop both API and frontend servers
./iris.ps1 down
```

**macOS / Linux (Bash):**
```bash
./iris.sh up
./iris.sh status
./iris.sh down
```

- **Frontend Cockpit**: `http://localhost:3000` (default demo users synced to `ADMIN_PASSWORD`: `admin`, `analyst1`, `viewer1`)
- **API OpenAPI Docs**: `http://127.0.0.1:8000/docs`
- **Important**: Always run the API with **exactly 1 worker** (`--workers 1`), as the SSE event bus and simulator coordinator run in-process. `iris_ctl.py` handles this automatically.

---

## 7. Benchmarks & Verification

Verified results from [`docs/EVALUATION_REPORT.md`](docs/EVALUATION_REPORT.md) and [`docs/GATE_RECEIPT.md`](docs/GATE_RECEIPT.md):

| Telemetry Domain | Model | Test Samples | Threat Recall | Overall Accuracy | End-to-End Mean / p95 Latency |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Network (CICIDS2017)** | RandomForest (77 features) | 89,129 | **99.75%** | **99.99%** | 16.21 ms / 23.22 ms |
| **Host (Synthetic EDR)** | RandomForest (37 features) | 10,000 | **100.00%** | **85.11%** | 22.78 ms / 47.77 ms |
| **IAM (Synthetic Auth)** | RandomForest (10 features) | 10,000 | **95.67%** | **76.20%** | 28.21 ms / 52.74 ms |

### Unified Verification Gate
Run the complete backend, API contract, production build, Playwright E2E, and `axe` accessibility suite with one command:
```bash
python scripts/gate.py --slow
```
Latest gate receipt:
- **Backend**: `77` fast + `3` slow `pytest` tests passing (`0` warnings)
- **Route Coverage**: `54/54` OpenAPI routes covered (`docs/ROUTE_COVERAGE.md`)
- **Frontend Build**: ESLint, `tsc --noEmit`, OpenAPI type sync (`check:api`), Next.js production budgets (`/login` `122 kB`, `/` `232 kB`)
- **E2E & Accessibility**: `12/12` Playwright end-to-end suites passing, `0` serious/critical `axe` violations

---

## 8. Repository Structure

```text
├── iris.ps1 / iris.sh              # Single-command build, start, status, and stop wrappers
├── scripts/
│   ├── iris_ctl.py                 # Unified lifecycle controller (API + Next.js prod build)
│   ├── gate.py                     # Full verification gate (pytest, OpenAPI, build, Playwright, axe)
│   └── seed_demo.py                # Reproducible multi-domain demo DB seeder
├── modules/                        # Core Python ML, risk, safety, governance, and audit engine
│   ├── pipeline_core.py            # Single process_event() entry point
│   ├── detection.py / host_detection.py / iam_detection.py
│   ├── network_agent.py / host_agent.py / iam_agent.py
│   ├── risk_engine.py / safety_gate.py / autonomy.py / policy.py
│   ├── explainability.py / red_team.py / llm_reasoning.py
│   ├── correlator.py / conflict_resolver.py / triage.py
│   ├── response_executor.py / sim_environment.py
│   ├── audit_log.py / audit_chain.py / notifier.py / evaluation.py
├── api/                            # FastAPI control plane (single worker + SSE EventBus)
│   ├── main.py / auth.py / events.py / simulator.py / schemas.py / settings.py
│   └── routers/                    # 9 domain routers (54 documented routes)
├── web/                            # Next.js 15 App Router TypeScript cockpit
│   ├── src/app/                    # 11 console routes + 403/404/error/login
│   ├── src/components/             # AppShell, InfoPopover ("i" guide), IrisMark/Loader, Charts
│   └── e2e/cockpit.spec.ts         # Full Playwright + axe-core verification suite
├── docs/                           # OpenAPI spec, evaluation/capacity/route reports, diagrams
└── tests/                          # Pytest unit, integration, leakage, and API suites
```

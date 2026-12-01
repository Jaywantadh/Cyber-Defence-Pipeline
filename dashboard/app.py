"""Cyber Defense Pipeline — Security Operations Console.

Provides operational monitoring, decision log auditing, feature explainability,
audited advisory reasoning, and multi-stage campaign replay.
"""

from datetime import datetime
from pathlib import Path
import re
import sqlite3
import sys
import textwrap
from typing import Any, Dict, List, Optional
import joblib
import pandas as pd
import streamlit as st

# Ensure project root is available for imports
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from modules.audit_log import (
    get_connection,
    get_pending_approvals,
    get_recent_decisions,
    record_human_decision,
)
from modules.explainability import (
    explain_feature_contribution,
    format_attck_badge,
)
from modules.guardrails import check_groundedness

DB_PATH = PROJECT_ROOT / "logs" / "audit.db"
EVALUATION_REPORT_PATH = PROJECT_ROOT / "docs" / "EVALUATION_REPORT.md"

# 1. Page Configuration
st.set_page_config(
    page_title="Cyber Defense Operations Console",
    layout="wide",
    initial_sidebar_state="expanded",
)


def render_html(html_str: str) -> None:
    """Renders HTML in Streamlit ensuring no indentation is mistaken for Markdown code blocks."""
    st.markdown(textwrap.dedent(html_str).strip(), unsafe_allow_html=True)


# =============================================================================
# Cached Model & Telemetry Loaders
# =============================================================================

@st.cache_resource
def load_all_domain_models() -> Dict[str, Dict[str, Any]]:
    """Loads and caches trained models and feature columns for all domains."""
    models: Dict[str, Dict[str, Any]] = {}

    net_path = PROJECT_ROOT / "models" / "threat_detector.pkl"
    if not net_path.exists():
        net_path = PROJECT_ROOT / "models" / "rf_model.pkl"
    if net_path.exists():
        try:
            m = joblib.load(net_path)
            cols = list(m.feature_names_in_) if hasattr(m, "feature_names_in_") else []
            models["NETWORK"] = {"model": m, "feature_cols": cols}
        except Exception:
            pass

    host_path = PROJECT_ROOT / "models" / "host_detector.pkl"
    if host_path.exists():
        try:
            m = joblib.load(host_path)
            cols = list(m.feature_names_in_) if hasattr(m, "feature_names_in_") else []
            models["HOST"] = {"model": m, "feature_cols": cols}
        except Exception:
            pass

    iam_path = PROJECT_ROOT / "models" / "iam_detector.pkl"
    if iam_path.exists():
        try:
            m = joblib.load(iam_path)
            cols = list(m.feature_names_in_) if hasattr(m, "feature_names_in_") else []
            models["IAM"] = {"model": m, "feature_cols": cols}
        except Exception:
            pass

    return models


@st.cache_data
def lookup_event_features(source_agent: str, event_id: int) -> Dict[str, Any]:
    """Attempts to look up raw event features from saved synthetic datasets if available."""
    try:
        agent = (source_agent or "NETWORK").upper()
        if agent == "HOST":
            csv_path = PROJECT_ROOT / "data" / "raw" / "synthetic_host_events.csv"
            if csv_path.exists():
                df = pd.read_csv(csv_path)
                match = df[df["event_id"] == event_id]
                if not match.empty:
                    return match.iloc[0].to_dict()
        elif agent == "IAM":
            csv_path = PROJECT_ROOT / "data" / "raw" / "synthetic_iam_events.csv"
            if csv_path.exists():
                df = pd.read_csv(csv_path)
                match = df[df["event_id"] == event_id]
                if not match.empty:
                    return match.iloc[0].to_dict()
    except Exception:
        pass
    return {}


# =============================================================================
# Database Query Helpers
# =============================================================================

def get_full_audit_metrics(db_path: Path) -> Dict[str, int]:
    """Computes summary metrics across the entire audit database."""
    if not db_path.exists():
        return {
            "total_events": 0,
            "needs_approval": 0,
            "auto_execute": 0,
            "high_risk": 0,
            "pending_count": 0,
        }

    try:
        with get_connection(db_path) as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN gate_decision = 'NEEDS_HUMAN_APPROVAL' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN gate_decision = 'AUTO_EXECUTE' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN risk_level = 'HIGH' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN human_decision = 'PENDING' THEN 1 ELSE 0 END), 0)
                FROM audit_log
                """
            )
            row = cursor.fetchone()
            if row:
                return {
                    "total_events": int(row[0]),
                    "needs_approval": int(row[1]),
                    "auto_execute": int(row[2]),
                    "high_risk": int(row[3]),
                    "pending_count": int(row[4]),
                }
    except sqlite3.OperationalError:
        pass

    return {
        "total_events": 0,
        "needs_approval": 0,
        "auto_execute": 0,
        "high_risk": 0,
        "pending_count": 0,
    }


def get_agent_decision_breakdown(db_path: Path) -> pd.DataFrame:
    """Queries audit log for gate_decision counts broken down by source_agent."""
    if not db_path.exists():
        return pd.DataFrame()

    try:
        with get_connection(db_path) as conn:
            query = """
            SELECT
                COALESCE(source_agent, 'NETWORK') as domain,
                gate_decision,
                COUNT(*) as count
            FROM audit_log
            GROUP BY COALESCE(source_agent, 'NETWORK'), gate_decision
            """
            df = pd.read_sql_query(query, conn)
        if df.empty:
            return pd.DataFrame()

        pivoted = df.pivot(index="domain", columns="gate_decision", values="count").fillna(0)
        desired_order = [d for d in ["NETWORK", "HOST", "IAM"] if d in pivoted.index]
        other_domains = [d for d in pivoted.index if d not in desired_order]
        pivoted = pivoted.reindex(desired_order + other_domains)
        cols = [c for c in ["AUTO_EXECUTE", "NEEDS_HUMAN_APPROVAL"] if c in pivoted.columns]
        return pivoted[cols]
    except Exception:
        return pd.DataFrame()


def get_distinct_campaigns(db_path: Path) -> List[str]:
    """Retrieves list of distinct non-null campaign IDs from audit_log."""
    if not db_path.exists():
        return []
    try:
        with get_connection(db_path) as conn:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT DISTINCT campaign_id
                FROM audit_log
                WHERE campaign_id IS NOT NULL AND TRIM(campaign_id) != ''
                ORDER BY campaign_id
                """
            )
            return [r[0] for r in cur.fetchall() if r[0]]
    except Exception:
        return []


def get_campaign_stages(db_path: Path, campaign_id: str) -> pd.DataFrame:
    """Fetches the latest execution sequence of stages for a given campaign."""
    if not db_path.exists():
        return pd.DataFrame()
    try:
        with get_connection(db_path) as conn:
            query = """
            SELECT *
            FROM audit_log
            WHERE campaign_id = ?
            ORDER BY id ASC
            """
            df = pd.read_sql_query(query, conn, params=(campaign_id,))
        if df.empty:
            return pd.DataFrame()

        latest_per_stage = df.sort_values("id").groupby("campaign_stage").last().reset_index()

        def extract_stage_num(s: str) -> int:
            m = re.search(r"Stage\s+(\d+)", str(s))
            return int(m.group(1)) if m else 999

        latest_per_stage["stage_num"] = latest_per_stage["campaign_stage"].apply(extract_stage_num)
        return latest_per_stage.sort_values("stage_num").reset_index(drop=True)
    except Exception:
        return pd.DataFrame()


def load_evaluation_snapshot(report_path: Path) -> Optional[pd.DataFrame]:
    """Parses safety-critical operational rates from docs/EVALUATION_REPORT.md."""
    if not report_path.exists():
        return None
    try:
        content = report_path.read_text(encoding="utf-8")
        lines = content.splitlines()
        table_lines = []
        in_table = False
        for line in lines:
            if "Dangerous Miss Rate" in line and "|" in line:
                in_table = True
                table_lines.append(line)
                continue
            if in_table:
                if line.strip().startswith("|"):
                    table_lines.append(line)
                else:
                    break
        if len(table_lines) >= 3:
            headers = [h.strip() for h in table_lines[0].split("|")[1:-1]]
            rows = []
            for row_line in table_lines[2:]:
                cells = [c.strip().replace("**", "") for c in row_line.split("|")[1:-1]]
                if len(cells) == len(headers):
                    rows.append(cells)
            df = pd.DataFrame(rows, columns=headers)
            desired_cols = [
                c for c in [
                    "Telemetry Domain",
                    "Dangerous Misses",
                    "Dangerous Miss Rate",
                    "Over-Escalations",
                    "Over-Escalation Rate",
                ] if c in df.columns
            ]
            return df[desired_cols] if desired_cols else df
    except Exception:
        pass
    return None


# =============================================================================
# HTML / Badge Formatting Helpers (Clean, Professional, No Emojis, No Indent)
# =============================================================================

def badge_for_risk(level: Optional[str]) -> str:
    lvl = (level or "NONE").upper()
    if lvl in ("HIGH", "CRITICAL"):
        return f'<span class="soc-pill soc-pill-high">{lvl}</span>'
    elif lvl == "MEDIUM":
        return f'<span class="soc-pill soc-pill-medium">{lvl}</span>'
    elif lvl == "LOW":
        return f'<span class="soc-pill soc-pill-low">{lvl}</span>'
    else:
        return f'<span class="soc-pill soc-pill-safe">{lvl}</span>'


def badge_for_gate(decision: Optional[str]) -> str:
    dec = (decision or "AUTO_EXECUTE").upper()
    if dec == "NEEDS_HUMAN_APPROVAL":
        return '<span class="soc-pill soc-pill-high">NEEDS APPROVAL</span>'
    return '<span class="soc-pill soc-pill-safe">AUTO EXECUTE</span>'


def badge_for_agent(agent: Optional[str]) -> str:
    ag = (agent or "NETWORK").upper()
    if ag == "HOST":
        return '<span class="soc-pill soc-pill-host">HOST</span>'
    elif ag == "IAM":
        return '<span class="soc-pill soc-pill-iam">IAM</span>'
    return '<span class="soc-pill soc-pill-network">NETWORK</span>'


def badge_for_human(human_dec: Optional[str]) -> str:
    if not human_dec:
        return ""
    dec = human_dec.upper()
    if dec == "PENDING":
        return '<span class="soc-pill soc-pill-pending">PENDING</span>'
    elif dec == "APPROVED":
        return '<span class="soc-pill soc-pill-safe">APPROVED</span>'
    elif dec == "REJECTED":
        return '<span class="soc-pill soc-pill-high">REJECTED</span>'
    return f'<span class="soc-pill soc-pill-pending">{dec}</span>'


def badge_for_mitre(technique_id: Optional[str], label: Optional[str] = None) -> str:
    if not technique_id:
        return ""
    text = format_attck_badge(technique_id, label)
    return f'<span class="soc-pill soc-pill-mitre">{text}</span>'


def highlight_needs_approval(row: pd.Series) -> List[str]:
    """Applies a subtle tinted background to decisions requiring approval."""
    if row.get("gate_decision") == "NEEDS_HUMAN_APPROVAL":
        return ["background-color: rgba(244, 63, 94, 0.08);"] * len(row)
    return [""] * len(row)


# =============================================================================
# Custom Professional SOC CSS
# =============================================================================

def inject_soc_custom_css() -> None:
    """Injects minimalist, enterprise-grade dark SOC theme styles."""
    render_html(
        """<style>
/* Enterprise SOC Console Theme */
:root {
    --bg-page: #0b0f19;
    --bg-surface: #111827;
    --bg-surface-elevated: #161f30;
    --border-subtle: #1f2937;
    --border-medium: #374151;
    --text-heading: #f9fafb;
    --text-body: #e5e7eb;
    --text-muted: #9ca3af;
    
    --accent-cyan: #38bdf8;
    --accent-emerald: #10b981;
    --accent-amber: #f59e0b;
    --accent-rose: #f43f5e;
    --accent-indigo: #6366f1;
}

/* Monospace elements */
.monospace, code, .soc-mono {
    font-family: 'JetBrains Mono', 'SF Mono', Consolas, monospace !important;
    font-size: 0.88em;
}

/* Professional Header Banner */
.soc-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    background: linear-gradient(90deg, #111827 0%, #161f30 100%);
    border: 1px solid #1f2937;
    border-left: 3px solid #38bdf8;
    border-radius: 6px;
    padding: 16px 20px;
    margin-bottom: 22px;
}
.soc-header-brand {
    display: flex;
    align-items: center;
    gap: 12px;
}
.soc-header-dot {
    width: 9px;
    height: 9px;
    border-radius: 50%;
    background: #10b981;
    box-shadow: 0 0 8px rgba(16, 185, 129, 0.7);
    flex-shrink: 0;
}
.soc-header-title {
    font-size: 1.05rem;
    font-weight: 700;
    color: #f9fafb;
    letter-spacing: 0.05em;
    text-transform: uppercase;
}
.soc-header-subtitle {
    font-size: 0.8rem;
    color: #9ca3af;
    margin-top: 2px;
    letter-spacing: 0.01em;
}
.soc-header-meta {
    display: flex;
    gap: 8px;
}
.soc-meta-pill {
    font-size: 0.7rem;
    font-weight: 600;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    padding: 3px 8px;
    border-radius: 4px;
    background: #1f2937;
    color: #9ca3af;
    border: 1px solid #374151;
}

/* Metric Grid & Cards */
.soc-metric-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 14px;
    margin-bottom: 24px;
}
.soc-metric-box {
    background: #111827;
    border: 1px solid #1f2937;
    border-radius: 6px;
    padding: 16px 18px;
    position: relative;
    transition: border-color 0.15s ease;
}
.soc-metric-box:hover {
    border-color: #374151;
}
.soc-metric-box.accent-blue { border-left: 3px solid #38bdf8; }
.soc-metric-box.accent-slate { border-left: 3px solid #64748b; }
.soc-metric-box.accent-rose { border-left: 3px solid #f43f5e; }
.soc-metric-box.accent-emerald { border-left: 3px solid #10b981; }
.soc-metric-box.accent-amber { border-left: 3px solid #f59e0b; }

.soc-metric-title {
    font-size: 0.72rem;
    color: #9ca3af;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    font-weight: 600;
    margin-bottom: 6px;
}
.soc-metric-val {
    font-size: 1.8rem;
    font-weight: 700;
    color: #f9fafb;
    font-family: 'JetBrains Mono', monospace;
    line-height: 1.1;
}
.soc-metric-subtext {
    font-size: 0.72rem;
    color: #64748b;
    margin-top: 6px;
    font-weight: 500;
}

/* Generic Container Cards */
.soc-card {
    background: #111827;
    border: 1px solid #1f2937;
    border-radius: 6px;
    padding: 16px 18px;
    margin-bottom: 14px;
}
.soc-card-border-rose { border-left: 3px solid #f43f5e; }
.soc-card-border-emerald { border-left: 3px solid #10b981; }
.soc-card-border-cyan { border-left: 3px solid #38bdf8; }
.soc-card-border-amber { border-left: 3px solid #f59e0b; }

/* Minimal Badges & Status Pills */
.soc-pill {
    display: inline-flex;
    align-items: center;
    padding: 2px 7px;
    border-radius: 3px;
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    line-height: 1.3;
    vertical-align: middle;
    border: 1px solid transparent;
}
.soc-pill-high { background: rgba(244, 63, 94, 0.12); color: #fb7185; border-color: rgba(244, 63, 94, 0.28); }
.soc-pill-medium { background: rgba(245, 158, 11, 0.12); color: #fbbf24; border-color: rgba(245, 158, 11, 0.28); }
.soc-pill-low { background: rgba(56, 189, 248, 0.12); color: #38bdf8; border-color: rgba(56, 189, 248, 0.28); }
.soc-pill-safe { background: rgba(16, 185, 129, 0.12); color: #34d399; border-color: rgba(16, 185, 129, 0.28); }
.soc-pill-pending { background: rgba(148, 163, 184, 0.12); color: #94a3b8; border-color: rgba(148, 163, 184, 0.28); }
.soc-pill-network { background: rgba(56, 189, 248, 0.09); color: #7dd3fc; border-color: rgba(56, 189, 248, 0.22); }
.soc-pill-host { background: rgba(168, 85, 247, 0.09); color: #c084fc; border-color: rgba(168, 85, 247, 0.22); }
.soc-pill-iam { background: rgba(245, 158, 11, 0.09); color: #fcd34d; border-color: rgba(245, 158, 11, 0.22); }
.soc-pill-mitre { background: rgba(99, 102, 241, 0.1); color: #a5b4fc; border-color: rgba(99, 102, 241, 0.25); font-family: 'JetBrains Mono', monospace; font-size: 0.74rem; text-transform: none; }

/* Campaign Stepper Visualizer */
.soc-stepper {
    position: relative;
    padding: 8px 0 8px 4px;
    margin-top: 10px;
}
.soc-step-item {
    display: flex;
    position: relative;
    padding-bottom: 20px;
}
.soc-step-item:last-child {
    padding-bottom: 2px;
}
.soc-step-item:last-child .soc-step-line {
    display: none;
}
.soc-step-circle {
    width: 32px;
    height: 32px;
    border-radius: 50%;
    background: #0b0f19;
    border: 2px solid #38bdf8;
    color: #38bdf8;
    display: flex;
    align-items: center;
    justify-content: center;
    font-weight: 700;
    font-size: 0.78rem;
    font-family: 'JetBrains Mono', monospace;
    z-index: 2;
    flex-shrink: 0;
}
.soc-step-line {
    position: absolute;
    left: 15px;
    top: 32px;
    bottom: 0;
    width: 2px;
    background: #1f2937;
    z-index: 1;
}
.soc-step-card {
    margin-left: 16px;
    background: #111827;
    border: 1px solid #1f2937;
    border-radius: 6px;
    padding: 12px 16px;
    flex-grow: 1;
}
.soc-step-header {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 6px;
}
.soc-step-title {
    font-size: 0.95rem;
    font-weight: 600;
    color: #f3f4f6;
}

/* Feature Contribution List */
.feat-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 8px 10px;
    border-bottom: 1px solid #1f2937;
    font-size: 0.82rem;
}
.feat-row:last-child {
    border-bottom: none;
}
.feat-name {
    font-family: 'JetBrains Mono', monospace;
    font-weight: 500;
    color: #e5e7eb;
    width: 42%;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
}
.feat-bar-container {
    width: 30%;
    background-color: #0b0f19;
    border-radius: 3px;
    height: 6px;
    overflow: hidden;
    margin: 0 10px;
}
.feat-bar-fill {
    height: 100%;
    background: #38bdf8;
    border-radius: 3px;
}
.feat-vals {
    width: 28%;
    text-align: right;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.78rem;
    color: #9ca3af;
}
</style>"""
    )


# =============================================================================
# Main Application
# =============================================================================

def main() -> None:
    inject_soc_custom_css()

    # Clean Enterprise Header Banner
    render_html(
        """<div class="soc-header">
<div class="soc-header-brand">
    <div class="soc-header-dot"></div>
    <div>
        <div class="soc-header-title">CYBER DEFENSE OPERATIONS CONSOLE</div>
        <div class="soc-header-subtitle">Multi-Agent Telemetry Analysis & Autonomous Policy Enforcement</div>
    </div>
</div>
<div class="soc-header-meta">
    <div class="soc-meta-pill">ENVIRONMENT: PROTOTYPE</div>
    <div class="soc-meta-pill">POLICY: ENFORCED</div>
</div>
</div>"""
    )

    # Sidebar controls
    with st.sidebar:
        st.markdown("### System Controls")
        st.caption(f"Database: `{DB_PATH.relative_to(PROJECT_ROOT)}`")

        if DB_PATH.exists():
            render_html('<div style="color: #34d399; font-size: 0.85rem; font-weight: 600;">Status: Database Connected</div>')
        else:
            render_html('<div style="color: #fb7185; font-size: 0.85rem; font-weight: 600;">Status: Database Not Found</div>')

        render_html("<div style='height: 8px;'></div>")
        if st.button("Refresh Telemetry", use_container_width=True, type="primary"):
            st.rerun()

        st.markdown("---")
        st.markdown(
            """
            **Subsystem Architecture:**
            - **Domain Agents:** Network, Host, IAM
            - **Gate Policy:** Action Severity vs Risk Score
            - **Escalation:** Fail-Closed Human Approval
            - **Audit Trail:** Immutable Log Storage
            """
        )

    # Guard: check database existence
    if not DB_PATH.exists():
        st.info("No decisions logged yet — execute the pipeline first to generate audit records (`logs/audit.db`).")
        return

    metrics = get_full_audit_metrics(DB_PATH)
    if metrics["total_events"] == 0:
        st.info("No decisions logged yet — execute the pipeline first to populate the audit database.")
        return

    # Preload domain models
    cached_models = load_all_domain_models()

    # Tabbed Interface Layout (Clean, No Emojis)
    tabs = st.tabs(["Overview", "Pending Review", "Audit Trail", "Campaigns"])

    # =========================================================================
    # TAB 1: OVERVIEW
    # =========================================================================
    with tabs[0]:
        st.markdown("#### Operational Overview & Safety Metrics")

        # Metric Cards Grid
        render_html(
            f"""<div class="soc-metric-grid">
<div class="soc-metric-box accent-blue">
    <div class="soc-metric-title">Total Events Processed</div>
    <div class="soc-metric-val">{metrics['total_events']:,}</div>
    <div class="soc-metric-subtext">All telemetry domains</div>
</div>
<div class="soc-metric-box accent-slate">
    <div class="soc-metric-title">Pending Human Review</div>
    <div class="soc-metric-val">{metrics['pending_count']:,}</div>
    <div class="soc-metric-subtext">Action required</div>
</div>
<div class="soc-metric-box accent-rose">
    <div class="soc-metric-title">Needs Human Approval</div>
    <div class="soc-metric-val">{metrics['needs_approval']:,}</div>
    <div class="soc-metric-subtext">Policy escalations</div>
</div>
<div class="soc-metric-box accent-emerald">
    <div class="soc-metric-title">Auto Executed</div>
    <div class="soc-metric-val">{metrics['auto_execute']:,}</div>
    <div class="soc-metric-subtext">Permitted actions</div>
</div>
<div class="soc-metric-box accent-amber">
    <div class="soc-metric-title">High Risk Events</div>
    <div class="soc-metric-val">{metrics['high_risk']:,}</div>
    <div class="soc-metric-subtext">Assessed risk &gt;= 0.70</div>
</div>
</div>"""
        )

        render_html("<div style='height: 12px;'></div>")

        col_chart, col_eval = st.columns([1.1, 0.9])

        with col_chart:
            st.markdown("##### Gate Decisions by Domain")
            st.caption("Distribution of autonomous execution vs human review escalations across agents.")
            agent_breakdown = get_agent_decision_breakdown(DB_PATH)
            if not agent_breakdown.empty:
                st.bar_chart(agent_breakdown, color=["#10b981", "#f43f5e"], use_container_width=True)
            else:
                st.info("No domain breakdown data available.")

        with col_eval:
            st.markdown("##### Evaluation Benchmark Snapshot")
            st.caption("Reproducible validation rates across held-out test splits and attack batches.")

            eval_df = load_evaluation_snapshot(EVALUATION_REPORT_PATH)
            if eval_df is not None and not eval_df.empty:
                st.dataframe(eval_df, use_container_width=True, hide_index=True)
                render_html(
                    """<div style="margin-top: 8px; font-size: 0.8rem; color: #9ca3af;">
Full evaluation report: <code>docs/EVALUATION_REPORT.md</code>
<br/><b>Primary metric:</b> <code>dangerous_miss_rate</code> = True attacks with AUTO_EXECUTE + NO_ACTION.
</div>"""
                )
            else:
                render_html(
                    """<div class="soc-card" style="border-left: 3px solid #64748b;">
<span style="color: #9ca3af; font-size: 0.88rem;">
    Evaluation snapshot unavailable. Run <code>python modules/evaluation.py</code>
    to generate the consolidated benchmark report.
</span>
</div>"""
                )

    # =========================================================================
    # TAB 2: PENDING REVIEW
    # =========================================================================
    with tabs[1]:
        st.markdown("#### Human-in-the-Loop Review Queue")
        st.caption("Actions blocked by policy gating that require manual analyst authorization.")

        pending_items = get_pending_approvals(limit=100, db_path=DB_PATH)

        if not pending_items:
            render_html(
                """<div class="soc-card soc-card-border-emerald">
<div style="font-weight: 600; color: #34d399; font-size: 0.95rem;">Queue Clear: No Pending Reviews</div>
<div style="color: #9ca3af; font-size: 0.85rem; margin-top: 4px;">
    All escalated security actions have been reviewed or auto-executed by policy.
</div>
</div>"""
            )
        else:
            st.caption(f"{len(pending_items)} incident(s) currently awaiting authorization.")

            for item in pending_items:
                row_id = item["id"]
                ev_id = item["event_id"]
                agent = item.get("source_agent", "NETWORK")
                action = item.get("proposed_action", "NO_ACTION")
                risk = float(item.get("risk_score", 0.0))
                r_level = item.get("risk_level", "HIGH")
                reason = item.get("gate_reason", "No reason provided")
                ts = item.get("timestamp", "")
                trunc_reason = reason if len(reason) <= 160 else f"{reason[:157]}..."

                agent_badge = badge_for_agent(agent)
                risk_badge = badge_for_risk(r_level)

                render_html(
                    f"""<div class="soc-card soc-card-border-rose" style="margin-bottom: 12px;">
<div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
    <div style="display: flex; align-items: center; gap: 8px;">
        <span class="monospace" style="font-size: 1.05rem; font-weight: 700; color: #f9fafb;">Event #{ev_id}</span>
        {agent_badge}
        {risk_badge}
    </div>
    <span class="monospace" style="font-size: 0.82rem; color: #9ca3af;">{ts}</span>
</div>
<div style="margin-bottom: 8px; font-size: 0.9rem;">
    Proposed Action: <code class="monospace" style="color: #38bdf8; font-weight: 600;">{action}</code>
    &nbsp;|&nbsp; Assessed Risk Score: <span class="monospace" style="color: #fb7185; font-weight: 700;">{risk:.4f}</span>
</div>
<div style="color: #d1d5db; font-size: 0.85rem; background: #0b0f19; padding: 10px 14px; border-radius: 4px; border: 1px solid #1f2937;">
    <span style="color: #9ca3af; font-weight: 600;">Escalation Reason:</span> {trunc_reason}
</div>
</div>"""
                )

                c_app, c_rej, _ = st.columns([1.4, 1.4, 5.2])
                with c_app:
                    if st.button(
                        "Authorize Action",
                        key=f"app_{row_id}",
                        type="primary",
                        use_container_width=True,
                    ):
                        if record_human_decision(row_id=row_id, decision="APPROVED", db_path=DB_PATH):
                            st.rerun()
                with c_rej:
                    if st.button(
                        "Reject Action",
                        key=f"rej_{row_id}",
                        use_container_width=True,
                    ):
                        if record_human_decision(row_id=row_id, decision="REJECTED", db_path=DB_PATH):
                            st.rerun()

    # =========================================================================
    # TAB 3: AUDIT TRAIL
    # =========================================================================
    with tabs[2]:
        st.markdown("#### Chronological Audit Trail & Deep Inspection")
        st.caption("Immutable decision history, MITRE ATT&CK technique alignment, model feature contributions, and advisory explanations.")

        recent_records = get_recent_decisions(limit=100, db_path=DB_PATH)

        if not recent_records:
            st.info("No audit records found in database.")
        else:
            ordered_columns = [
                "timestamp",
                "source_agent",
                "true_label",
                "detection_prediction",
                "detection_confidence",
                "proposed_action",
                "risk_score",
                "risk_level",
                "gate_decision",
                "human_decision",
                "final_action",
            ]
            df_recent = pd.DataFrame(recent_records)
            display_cols = [c for c in ordered_columns if c in df_recent.columns]
            styled_recent = df_recent[display_cols].style.apply(highlight_needs_approval, axis=1)

            st.dataframe(styled_recent, use_container_width=True, hide_index=True)

            st.markdown("---")

            # Decision Inspector
            st.markdown("##### Decision Inspection")
            event_options = [r["event_id"] for r in recent_records]

            selected_event_id = st.selectbox(
                "Select Event ID to inspect decision record:",
                options=event_options,
                format_func=lambda eid: f"Event #{eid} — [{next((r.get('source_agent', 'NETWORK') for r in recent_records if r['event_id'] == eid), 'NETWORK')}] {next((r['gate_decision'] + ' (' + r['final_action'] + ')' for r in recent_records if r['event_id'] == eid), '')}",
            )

            selected_record = next((r for r in recent_records if r["event_id"] == selected_event_id), None)

            if selected_record:
                ev_agent = selected_record.get("source_agent", "NETWORK")
                ev_true = selected_record.get("true_label")
                ev_mitre = selected_record.get("mitre_technique_id")
                ev_human = selected_record.get("human_decision")
                ev_human_ts = selected_record.get("human_decision_timestamp")
                ev_score = float(selected_record.get("risk_score", 0.0))
                ev_level = selected_record.get("risk_level", "NONE")
                ev_gate = selected_record.get("gate_decision")
                ev_final = selected_record.get("final_action")
                ev_reason = selected_record.get("gate_reason", "No reason recorded")
                ev_pred = selected_record.get("detection_prediction")
                ev_conf = float(selected_record.get("detection_confidence", 0.0))
                ev_llm = selected_record.get("llm_explanation")

                b_agent = badge_for_agent(ev_agent)
                b_risk = badge_for_risk(ev_level)
                b_gate = badge_for_gate(ev_gate)
                b_human = badge_for_human(ev_human)
                b_mitre = badge_for_mitre(ev_mitre, ev_true)

                render_html(
                    f"""<div class="soc-card">
<div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; flex-wrap: wrap; gap: 8px;">
    <div style="display: flex; align-items: center; gap: 8px;">
        <span class="monospace" style="font-size: 1.15rem; font-weight: 700; color: #f9fafb;">Event #{selected_event_id}</span>
        {b_agent}
        {b_risk}
        {b_gate}
        {b_human}
    </div>
    <span class="monospace" style="color: #9ca3af; font-size: 0.82rem;">Timestamp: {selected_record.get('timestamp')}</span>
</div>
{f'<div style="margin-bottom: 8px;">{b_mitre}</div>' if b_mitre else ''}
</div>"""
                )

                m_c1, m_c2, m_c3, m_c4 = st.columns(4)
                with m_c1:
                    st.write(f"**Domain Agent:** `{ev_agent}`")
                    st.write(f"**True Label:** `{ev_true}`")
                with m_c2:
                    st.write(f"**ML Prediction:** `{ev_pred}`")
                    st.write(f"**Confidence:** `{ev_conf:.4f}`")
                with m_c3:
                    st.write(f"**Proposed Action:** `{selected_record.get('proposed_action')}`")
                    st.write(f"**Risk Score:** `{ev_score:.4f}`")
                with m_c4:
                    st.write(f"**Gate Decision:** `{ev_gate}`")
                    st.write(f"**Final Action:** `{ev_final}`")

                # Policy Enforcement Notice
                if ev_gate == "NEEDS_HUMAN_APPROVAL":
                    render_html(
                        f"""<div class="soc-card soc-card-border-amber">
<div style="font-weight: 600; color: #fbbf24; font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.04em;">Policy Escalation Notice</div>
<div style="color: #e5e7eb; font-size: 0.9rem; margin-top: 4px;">{ev_reason}</div>
</div>"""
                    )
                else:
                    render_html(
                        f"""<div class="soc-card soc-card-border-emerald">
<div style="font-weight: 600; color: #34d399; font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.04em;">Autonomous Execution Permitted</div>
<div style="color: #e5e7eb; font-size: 0.9rem; margin-top: 4px;">{ev_reason}</div>
</div>"""
                    )

                # Analyst Advisory Explanation
                if ev_llm:
                    evidence_payload = {
                        "event_id": selected_record.get("event_id"),
                        "source_agent": ev_agent,
                        "final_action": ev_final,
                        "risk_score": ev_score,
                        "risk_level": ev_level,
                        "gate_decision": ev_gate,
                        "gate_reason": ev_reason,
                        "true_label": ev_true,
                        "detection_confidence": ev_conf,
                    }
                    groundedness = check_groundedness(ev_llm, evidence_payload)
                    if groundedness.get("grounded"):
                        g_badge = '<span class="soc-pill soc-pill-safe">VERIFIED GROUNDED</span>'
                    else:
                        warn = groundedness.get("warning") or "Ungrounded claims flagged"
                        g_badge = f'<span class="soc-pill soc-pill-medium">FLAGGED: {warn}</span>'

                    render_html(
                        f"""<div class="soc-card soc-card-border-cyan" style="margin-top: 14px;">
<div style="display: flex; align-items: center; justify-content: space-between; margin-bottom: 8px;">
    <div style="display: flex; align-items: center; gap: 8px;">
        <span style="font-weight: 600; color: #f9fafb; font-size: 0.95rem;">Analyst Advisory Explanation</span>
        {g_badge}
    </div>
    <span style="font-size: 0.75rem; color: #9ca3af; text-transform: uppercase; letter-spacing: 0.05em;">Audited LLM Layer</span>
</div>
<div style="color: #d1d5db; font-size: 0.9rem; line-height: 1.55; white-space: pre-wrap;">{ev_llm}</div>
</div>"""
                    )

                # Feature Contribution Section
                st.markdown("##### Model Feature Contribution")
                st.caption(
                    "Model's globally influential features, shown with this event's observed values "
                    "(Reports global Gini importances paired with telemetry values, not per-instance local attribution like SHAP)."
                )

                domain_key = ev_agent.upper()
                if domain_key in cached_models:
                    m_dict = cached_models[domain_key]
                    ev_full_features = {
                        **selected_record,
                        **lookup_event_features(domain_key, selected_record.get("event_id", 0)),
                    }
                    contributions = explain_feature_contribution(
                        model=m_dict["model"],
                        feature_columns=m_dict["feature_cols"],
                        event_features=ev_full_features,
                        top_n=5,
                    )

                    if contributions:
                        max_imp = max(c["global_importance"] for c in contributions) or 1.0
                        feat_html_rows = []
                        for c in contributions:
                            f_name = c["feature"]
                            g_imp = c["global_importance"]
                            e_val = c["event_value"]
                            pct_bar = min(100, int((g_imp / max_imp) * 100))
                            feat_html_rows.append(
                                f'<div class="feat-row">'
                                f'<span class="feat-name" title="{f_name}">{f_name}</span>'
                                f'<div class="feat-bar-container"><div class="feat-bar-fill" style="width: {pct_bar}%;"></div></div>'
                                f'<div class="feat-vals"><span style="color: #38bdf8;">{g_imp * 100:.1f}%</span>&nbsp;|&nbsp;<span style="color: #f3f4f6;">Val: {e_val}</span></div>'
                                f'</div>'
                            )
                        render_html(
                            f"""<div class="soc-card" style="padding: 10px 14px;">
{''.join(feat_html_rows)}
</div>"""
                        )
                    else:
                        st.info("Feature contributions could not be calculated for this model.")
                else:
                    st.info(f"Model for domain '{domain_key}' is not loaded.")

    # =========================================================================
    # TAB 4: CAMPAIGNS
    # =========================================================================
    with tabs[3]:
        st.markdown("#### Multi-Stage Campaign Replay Visualizer")
        st.caption("Inspect sequenced attack chains and normal operational background activity.")

        campaigns = get_distinct_campaigns(DB_PATH)

        if not campaigns:
            render_html(
                """<div class="soc-card" style="border-left: 3px solid #64748b;">
<div style="font-weight: 600; color: #9ca3af; font-size: 0.95rem;">No Campaign Telemetry Recorded</div>
<div style="color: #64748b; font-size: 0.85rem; margin-top: 4px;">
    Execute <code>python modules/cyber_range.py</code> to log multi-stage intrusion campaigns and normal operations replays.
</div>
</div>"""
            )
        else:
            selected_campaign = st.selectbox(
                "Select Campaign Sequence:",
                options=campaigns,
                format_func=lambda c: f"{c} — {'Multi-Stage Intrusion Chain' if 'INTRUSION' in c else 'Normal Operations Day Replay'}",
            )

            stages_df = get_campaign_stages(DB_PATH, selected_campaign)

            if stages_df.empty:
                st.info(f"No stage details found for campaign `{selected_campaign}`.")
            else:
                st.caption(f"{len(stages_df)} sequence stages recorded for {selected_campaign}.")

                stepper_items_html = []
                for _, row in stages_df.iterrows():
                    st_num = row.get("stage_num", 1)
                    st_name = row.get("campaign_stage", f"Stage {st_num}")
                    agent = row.get("source_agent", "NETWORK")
                    action = row.get("proposed_action", "NO_ACTION")
                    r_score = float(row.get("risk_score", 0.0))
                    r_level = row.get("risk_level", "NONE")
                    g_dec = row.get("gate_decision", "AUTO_EXECUTE")
                    f_action = row.get("final_action", action)
                    reason = row.get("gate_reason", "")
                    ts = row.get("timestamp", "")

                    b_ag = badge_for_agent(agent)
                    b_rk = badge_for_risk(r_level)
                    b_gt = badge_for_gate(g_dec)

                    formatted_num = f"{st_num:02d}"

                    stepper_items_html.append(
                        f'<div class="soc-step-item">'
                        f'<div class="soc-step-circle">{formatted_num}</div>'
                        f'<div class="soc-step-line"></div>'
                        f'<div class="soc-step-card">'
                        f'<div class="soc-step-header">'
                        f'<span class="soc-step-title">{st_name}</span>'
                        f'{b_ag}{b_rk}{b_gt}'
                        f'</div>'
                        f'<div style="font-size: 0.88rem; margin-bottom: 6px; color: #d1d5db;">'
                        f'Proposed Action: <code class="monospace" style="color: #38bdf8;">{action}</code>'
                        f'&nbsp;&rarr;&nbsp; Final Action: <code class="monospace" style="color: #f9fafb; font-weight: 600;">{f_action}</code>'
                        f'&nbsp;|&nbsp; Assessed Risk: <span class="monospace" style="color: #fbbf24; font-weight: 700;">{r_score:.4f}</span>'
                        f'</div>'
                        f'<div style="font-size: 0.82rem; color: #9ca3af;">'
                        f'<span style="font-weight: 600; color: #6b7280;">Policy Reason:</span> {reason}'
                        f'</div>'
                        f'<div style="font-size: 0.74rem; color: #6b7280; margin-top: 4px;" class="monospace">{ts}</div>'
                        f'</div>'
                        f'</div>'
                    )

                render_html(
                    f"""<div class="soc-stepper">
{''.join(stepper_items_html)}
</div>"""
                )


if __name__ == "__main__":
    main()

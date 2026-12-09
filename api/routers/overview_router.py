"""Overview and Outcome Metrics Routes (Phase 2B)."""

from datetime import datetime, timedelta, timezone
import sqlite3
from typing import Any, Dict, List
from fastapi import APIRouter, Depends, Request

from api.auth import require_viewer
from api.schemas import OutcomeMetricsResponse, OverviewResponse
from modules.audit_chain import verify_chain
from modules.audit_log import get_connection
from modules.autonomy import _count_autonomous_executions_last_hour, is_circuit_breaker_open
from modules.policy import get_active
from modules.response_executor import get_outcome_metrics

router = APIRouter(tags=["overview"])


@router.get(
    "/api/overview",
    response_model=OverviewResponse,
    summary="Return SOC overview metrics, autonomy state, chain status, and 24h series",
)
def get_overview(request: Request, _: dict = Depends(require_viewer)) -> OverviewResponse:
    db_path = request.app.state.settings.db_path
    policy = get_active(db_path=db_path)
    cb_open, cb_reason = is_circuit_breaker_open(db_path=db_path, policy=policy)
    auto_count = _count_autonomous_executions_last_hour(db_path=db_path)
    chain_status = verify_chain(db_path=db_path)

    counts_by_tier: Dict[str, int] = {}
    counts_by_decision: Dict[str, int] = {}
    counts_by_source: Dict[str, int] = {}
    total = 0
    pending = 0

    now_utc = datetime.now(timezone.utc)
    cutoff_24h = now_utc - timedelta(hours=24)
    hourly_buckets: Dict[str, int] = {}
    for i in range(24):
        hr_dt = (now_utc - timedelta(hours=23 - i)).replace(minute=0, second=0, microsecond=0)
        hourly_buckets[hr_dt.strftime("%Y-%m-%dT%H:00Z")] = 0

    with get_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='audit_log'")
        if cur.fetchone() is not None:
            total = int(cur.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0])
            pending = int(
                cur.execute(
                    "SELECT COUNT(*) FROM audit_log WHERE gate_decision = 'NEEDS_HUMAN_APPROVAL' AND human_decision = 'PENDING'"
                ).fetchone()[0]
            )
            for tier, cnt in cur.execute(
                "SELECT COALESCE(autonomy_tier, 'UNKNOWN'), COUNT(*) FROM audit_log GROUP BY autonomy_tier"
            ).fetchall():
                counts_by_tier[str(tier)] = int(cnt)
            for dec, cnt in cur.execute(
                "SELECT COALESCE(gate_decision, 'UNKNOWN'), COUNT(*) FROM audit_log GROUP BY gate_decision"
            ).fetchall():
                counts_by_decision[str(dec)] = int(cnt)
            for src, cnt in cur.execute(
                "SELECT COALESCE(source_agent, 'UNKNOWN'), COUNT(*) FROM audit_log GROUP BY source_agent"
            ).fetchall():
                counts_by_source[str(src)] = int(cnt)

            for (ts_str,) in cur.execute(
                "SELECT timestamp FROM audit_log WHERE timestamp >= ?",
                (cutoff_24h.isoformat(),),
            ).fetchall():
                try:
                    dt = datetime.fromisoformat(str(ts_str))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    bucket = dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:00Z")
                    if bucket in hourly_buckets:
                        hourly_buckets[bucket] += 1
                except Exception:
                    continue

    hourly_series: List[Dict[str, Any]] = [
        {"hour": hr, "count": cnt} for hr, cnt in hourly_buckets.items()
    ]

    return OverviewResponse(
        total_decisions=total,
        pending_count=pending,
        counts_by_tier=counts_by_tier,
        counts_by_decision=counts_by_decision,
        counts_by_source=counts_by_source,
        autonomy={
            "allow_autonomous_act": bool(policy.get("allow_autonomous_act", False)),
            "circuit_breaker_open": cb_open,
            "circuit_breaker_reason": cb_reason,
            "autonomous_last_hour": auto_count,
            "autonomous_max_per_hour": int(policy.get("autonomous_max_per_hour", 20)),
        },
        chain_status=chain_status,
        hourly_series_24h=hourly_series,
    )


@router.get(
    "/api/metrics/outcomes",
    response_model=OutcomeMetricsResponse,
    summary="Return outcome metrics across executed decisions",
)
def get_outcomes(request: Request, _: dict = Depends(require_viewer)) -> OutcomeMetricsResponse:
    metrics = get_outcome_metrics(db_path=request.app.state.settings.db_path)
    return OutcomeMetricsResponse(
        total_outcomes=int(metrics.get("total_outcomes", 0)),
        by_outcome=dict(metrics.get("by_outcome", {})),
        autonomous_outcomes=dict(metrics.get("autonomous_outcomes", {})),
        false_positive_disruption_rate=float(metrics.get("false_positive_disruption_rate", 0.0)),
    )

"""Environment, Audit, Policy, Autonomy, and Notifications Routes (Phase 2B)."""

import json
import sqlite3
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, Query, Request

from api.auth import ApiError, require_admin, require_csrf_header, require_viewer
from api.schemas import (
    AssetsResponse,
    AuditChainResponse,
    AuditHeadResponse,
    AuditVerifyResponse,
    AutonomyStatusResponse,
    BreakerResetRequest,
    NotificationsLogResponse,
    PolicyResponse,
    PolicyRollbackRequest,
    PolicyUpdateRequest,
    PolicyVersionsResponse,
    SimResetResponse,
    SimStateResponse,
)
from modules.asset_inventory import ASSET_INVENTORY
from modules.audit_chain import ensure_chain_table, get_chain_head, verify_chain
from modules.audit_log import get_connection
from modules.autonomy import (
    _count_autonomous_executions_last_hour,
    is_circuit_breaker_open,
    reset_circuit_breaker,
)
from modules.correlator import ensure_incidents_table
from modules.notifier import ensure_notification_log_table
from modules.policy import ensure_policy_table, get_active, rollback, set_policy
from modules.sim_environment import get_sim_state, reset_sim_state

router = APIRouter(tags=["governance"])


@router.get(
    "/api/assets",
    response_model=AssetsResponse,
    summary="List asset inventory, simulated entity state, and open incidents",
)
def get_assets(request: Request, _: dict = Depends(require_viewer)) -> AssetsResponse:
    db_path = request.app.state.settings.db_path
    sim_entities = get_sim_state(db_path=db_path)
    sim_counts: Dict[str, int] = {}
    for e in sim_entities:
        st = str(e.get("state", "UNKNOWN"))
        sim_counts[st] = sim_counts.get(st, 0) + 1
    sim = {"entities": sim_entities, "counts": sim_counts}
    open_incidents: List[Dict[str, Any]] = []
    with get_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        ensure_incidents_table(conn)
        for r in conn.execute(
            "SELECT * FROM incidents WHERE status = 'OPEN' ORDER BY incident_id DESC"
        ).fetchall():
            open_incidents.append(
                {
                    "incident_id": int(r["incident_id"]),
                    "group_key": r["group_key"],
                    "computer": r["computer"],
                    "campaign_id": r["campaign_id"],
                    "opened_at": r["opened_at"],
                    "updated_at": r["updated_at"],
                    "status": r["status"],
                    "combined_decision": r["combined_decision"],
                    "execution_order": json.loads(r["execution_order_json"]) if r["execution_order_json"] else None,
                    "audit_ids": json.loads(r["audit_ids_json"]),
                }
            )
    return AssetsResponse(
        assets=list(ASSET_INVENTORY.values()),
        sim_state=sim,
        open_incidents=open_incidents,
    )


@router.get(
    "/api/simulation/state",
    response_model=SimStateResponse,
    summary="Return simulated sandbox entity states",
)
def sim_state(request: Request, _: dict = Depends(require_viewer)) -> SimStateResponse:
    entities = get_sim_state(db_path=request.app.state.settings.db_path)
    counts: Dict[str, int] = {}
    for e in entities:
        st = str(e.get("state", "UNKNOWN"))
        counts[st] = counts.get(st, 0) + 1
    return SimStateResponse(entities=entities, counts=counts)


@router.post(
    "/api/simulation/reset",
    response_model=SimResetResponse,
    summary="Reset simulated sandbox state only (ADMIN; never modifies audit_log)",
    dependencies=[Depends(require_csrf_header)],
)
def sim_reset(request: Request, _: dict = Depends(require_admin)) -> SimResetResponse:
    db_path = request.app.state.settings.db_path
    before = get_sim_state(db_path=db_path)
    reset_sim_state(db_path=db_path)
    return SimResetResponse(cleared=len(before), simulated=True)


@router.get(
    "/api/audit/verify",
    response_model=AuditVerifyResponse,
    summary="Verify tamper-evident audit hash chain integrity",
)
def audit_verify(request: Request, _: dict = Depends(require_viewer)) -> AuditVerifyResponse:
    res = verify_chain(db_path=request.app.state.settings.db_path)
    request.app.state.event_bus.publish("chain.status", res)
    return AuditVerifyResponse(**res)


@router.get(
    "/api/audit/head",
    response_model=AuditHeadResponse,
    summary="Return current head of the audit hash chain",
)
def audit_head(request: Request, _: dict = Depends(require_viewer)) -> AuditHeadResponse:
    res = get_chain_head(db_path=request.app.state.settings.db_path)
    return AuditHeadResponse(
        seq=int(res.get("seq", res.get("events", 0))),
        hash=res.get("hash") or res.get("head_hash"),
        events=int(res.get("events", 0)),
    )


@router.get(
    "/api/audit/chain",
    response_model=AuditChainResponse,
    summary="List audit_chain events with cursor pagination",
)
def audit_chain_list(
    request: Request,
    cursor: Optional[int] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    _: dict = Depends(require_viewer),
) -> AuditChainResponse:
    db_path = request.app.state.settings.db_path
    with get_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        ensure_chain_table(conn)
        if cursor is not None:
            rows = conn.execute(
                "SELECT seq, ts, event_type, ref_id, payload, prev_hash, hash FROM audit_chain WHERE seq < ? ORDER BY seq DESC LIMIT ?",
                (cursor, limit + 1),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT seq, ts, event_type, ref_id, payload, prev_hash, hash FROM audit_chain ORDER BY seq DESC LIMIT ?",
                (limit + 1,),
            ).fetchall()

    items: List[Dict[str, Any]] = []
    for r in rows[:limit]:
        items.append(
            {
                "seq": int(r["seq"]),
                "ts": r["ts"],
                "event_type": r["event_type"],
                "ref_id": r["ref_id"],
                "payload": json.loads(r["payload"]),
                "prev_hash": r["prev_hash"],
                "hash": r["hash"],
            }
        )
    next_cursor = items[-1]["seq"] if len(rows) > limit else None
    return AuditChainResponse(items=items, next_cursor=next_cursor)


@router.get(
    "/api/policy",
    response_model=PolicyResponse,
    summary="Get active versioned policy",
)
def get_policy(request: Request, _: dict = Depends(require_viewer)) -> PolicyResponse:
    return PolicyResponse(policy=get_active(db_path=request.app.state.settings.db_path))


@router.get(
    "/api/policy/versions",
    response_model=PolicyVersionsResponse,
    summary="List all historical policy versions",
)
def list_policy_versions(
    request: Request, _: dict = Depends(require_viewer)
) -> PolicyVersionsResponse:
    db_path = request.app.state.settings.db_path
    with get_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        ensure_policy_table(conn)
        rows = conn.execute(
            "SELECT version, created_at, changed_by, reason, config_json, config_hash FROM policy_versions ORDER BY version DESC"
        ).fetchall()
    versions = [
        {
            "version": int(r["version"]),
            "created_at": r["created_at"],
            "changed_by": r["changed_by"],
            "reason": r["reason"],
            "config": json.loads(r["config_json"]),
            "config_hash": r["config_hash"],
        }
        for r in rows
    ]
    return PolicyVersionsResponse(versions=versions)


@router.put(
    "/api/policy",
    response_model=PolicyResponse,
    summary="Update active policy (ADMIN; protected invariants return 422)",
    dependencies=[Depends(require_csrf_header)],
)
def update_policy(
    body: PolicyUpdateRequest,
    request: Request,
    user: dict = Depends(require_admin),
) -> PolicyResponse:
    db_path = request.app.state.settings.db_path
    try:
        updated = set_policy(
            changes=body.changes,
            changed_by=user["username"],
            reason=body.reason,
            db_path=db_path,
        )
    except ValueError as exc:
        raise ApiError(422, "POLICY_INVARIANT_VIOLATION", str(exc)) from exc

    request.app.state.event_bus.publish(
        "policy.changed",
        {"version": updated.get("version"), "changed_by": user["username"], "reason": body.reason},
    )
    return PolicyResponse(policy=updated)


@router.post(
    "/api/policy/rollback",
    response_model=PolicyResponse,
    summary="Rollback policy to a prior version (ADMIN)",
    dependencies=[Depends(require_csrf_header)],
)
def rollback_policy(
    body: PolicyRollbackRequest,
    request: Request,
    user: dict = Depends(require_admin),
) -> PolicyResponse:
    db_path = request.app.state.settings.db_path
    try:
        updated = rollback(
            version=body.version,
            changed_by=user["username"],
            reason=body.reason,
            db_path=db_path,
        )
    except ValueError as exc:
        raise ApiError(422, "POLICY_ROLLBACK_ERROR", str(exc)) from exc

    request.app.state.event_bus.publish(
        "policy.changed",
        {"version": updated.get("version"), "changed_by": user["username"], "rollback_to": body.version},
    )
    return PolicyResponse(policy=updated)


@router.get(
    "/api/autonomy",
    response_model=AutonomyStatusResponse,
    summary="Get autonomy status, hourly usage, and circuit breaker state",
)
def get_autonomy_status(
    request: Request, _: dict = Depends(require_viewer)
) -> AutonomyStatusResponse:
    db_path = request.app.state.settings.db_path
    policy = get_active(db_path=db_path)
    cb_open, cb_reason = is_circuit_breaker_open(db_path=db_path, policy=policy)
    count = _count_autonomous_executions_last_hour(db_path=db_path)
    return AutonomyStatusResponse(
        allow_autonomous_act=bool(policy.get("allow_autonomous_act", False)),
        circuit_breaker_open=cb_open,
        circuit_breaker_reason=cb_reason,
        autonomous_last_hour=count,
        autonomous_max_per_hour=int(policy.get("autonomous_max_per_hour", 20)),
    )


@router.post(
    "/api/autonomy/reset-breaker",
    response_model=AutonomyStatusResponse,
    summary="Reset the autonomy circuit breaker (ADMIN)",
    dependencies=[Depends(require_csrf_header)],
)
def reset_autonomy_breaker(
    body: BreakerResetRequest,
    request: Request,
    user: dict = Depends(require_admin),
) -> AutonomyStatusResponse:
    db_path = request.app.state.settings.db_path
    reset_circuit_breaker(analyst_id=user["username"], reason=body.reason, db_path=db_path)
    policy = get_active(db_path=db_path)
    cb_open, cb_reason = is_circuit_breaker_open(db_path=db_path, policy=policy)
    count = _count_autonomous_executions_last_hour(db_path=db_path)
    status = AutonomyStatusResponse(
        allow_autonomous_act=bool(policy.get("allow_autonomous_act", False)),
        circuit_breaker_open=cb_open,
        circuit_breaker_reason=cb_reason,
        autonomous_last_hour=count,
        autonomous_max_per_hour=int(policy.get("autonomous_max_per_hour", 20)),
    )
    request.app.state.event_bus.publish("autonomy.changed", status.model_dump())
    return status


@router.get(
    "/api/notifications/log",
    response_model=NotificationsLogResponse,
    summary="List notification delivery attempts with cursor pagination",
)
def list_notifications_log(
    request: Request,
    cursor: Optional[int] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    _: dict = Depends(require_viewer),
) -> NotificationsLogResponse:
    db_path = request.app.state.settings.db_path
    with get_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        ensure_notification_log_table(conn)
        if cursor is not None:
            rows = conn.execute(
                "SELECT id, ts, event_type, channel, ok, error FROM notification_log WHERE id < ? ORDER BY id DESC LIMIT ?",
                (cursor, limit + 1),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, ts, event_type, channel, ok, error FROM notification_log ORDER BY id DESC LIMIT ?",
                (limit + 1,),
            ).fetchall()

    items = [
        {
            "id": int(r["id"]),
            "ts": r["ts"],
            "event_type": r["event_type"],
            "channel": r["channel"],
            "ok": bool(r["ok"]),
            "error": r["error"],
        }
        for r in rows[:limit]
    ]
    next_cursor = items[-1]["id"] if len(rows) > limit else None
    return NotificationsLogResponse(items=items, next_cursor=next_cursor)

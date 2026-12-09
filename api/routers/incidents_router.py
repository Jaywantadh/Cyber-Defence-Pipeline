"""Incidents Routes (Phase 2B)."""

import json
import sqlite3
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, Query, Request

from api.auth import ApiError, require_analyst, require_csrf_header, require_viewer
from api.schemas import (
    IncidentDecideRequest,
    IncidentDecideResponse,
    IncidentDetailResponse,
    IncidentsListResponse,
)
from modules.audit_log import get_connection, record_human_decision
from modules.correlator import ensure_incidents_table, get_incident
from modules.response_executor import execute_action

router = APIRouter(tags=["incidents"])


@router.get(
    "/api/incidents",
    response_model=IncidentsListResponse,
    summary="List correlated incidents with cursor pagination",
)
def list_incidents(
    request: Request,
    status: Optional[str] = Query(default=None),
    cursor: Optional[int] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    _: dict = Depends(require_viewer),
) -> IncidentsListResponse:
    db_path = request.app.state.settings.db_path
    with get_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        ensure_incidents_table(conn)
        where: List[str] = []
        params: List[Any] = []
        if cursor is not None:
            where.append("incident_id < ?")
            params.append(cursor)
        if status:
            where.append("UPPER(status) = ?")
            params.append(status.upper())
        where_sql = f"WHERE {' AND '.join(where)}" if where else ""
        sql = f"SELECT * FROM incidents {where_sql} ORDER BY incident_id DESC LIMIT ?"
        params.append(limit + 1)
        rows = conn.execute(sql, params).fetchall()

    items: List[Dict[str, Any]] = []
    for r in rows[:limit]:
        items.append(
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
    next_cursor = items[-1]["incident_id"] if len(rows) > limit else None
    return IncidentsListResponse(items=items, next_cursor=next_cursor)


@router.get(
    "/api/incidents/{incident_id}",
    response_model=IncidentDetailResponse,
    summary="Get a correlated incident and its member audit_log rows",
)
def incident_detail(
    incident_id: int,
    request: Request,
    _: dict = Depends(require_viewer),
) -> IncidentDetailResponse:
    db_path = request.app.state.settings.db_path
    inc = get_incident(incident_id, db_path=db_path)
    if inc is None:
        raise ApiError(404, "INCIDENT_NOT_FOUND", f"Incident id={incident_id} not found.")

    audit_ids = inc["audit_ids"]
    members: List[Dict[str, Any]] = []
    if audit_ids:
        placeholders = ",".join("?" for _ in audit_ids)
        with get_connection(db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                f"SELECT * FROM audit_log WHERE id IN ({placeholders}) ORDER BY id ASC",
                audit_ids,
            ).fetchall()
            members = [dict(r) for r in rows]

    return IncidentDetailResponse(incident=inc, members=members)


@router.post(
    "/api/incidents/{incident_id}/decide",
    response_model=IncidentDecideResponse,
    summary="Apply human decision to incident members in execution_order, stopping at first refusal",
    dependencies=[Depends(require_csrf_header)],
)
def decide_incident(
    incident_id: int,
    body: IncidentDecideRequest,
    request: Request,
    user: dict = Depends(require_analyst),
) -> IncidentDecideResponse:
    db_path = request.app.state.settings.db_path
    bus = request.app.state.event_bus
    analyst_id = user["username"]

    inc = get_incident(incident_id, db_path=db_path)
    if inc is None:
        raise ApiError(404, "INCIDENT_NOT_FOUND", f"Incident id={incident_id} not found.")

    audit_ids = inc["audit_ids"]
    if not audit_ids:
        return IncidentDecideResponse(incident_id=incident_id, stopped_early=False, results=[])

    placeholders = ",".join("?" for _ in audit_ids)
    with get_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        members = [
            dict(r)
            for r in conn.execute(
                f"SELECT id, final_action, human_decision FROM audit_log WHERE id IN ({placeholders}) ORDER BY id ASC",
                audit_ids,
            ).fetchall()
        ]

    # Order members according to recommended execution_order when present
    exec_order: List[str] = inc.get("execution_order") or []
    ordered_members: List[Dict[str, Any]] = []
    remaining = list(members)
    for act in exec_order:
        for m in list(remaining):
            if m["final_action"] == act:
                ordered_members.append(m)
                remaining.remove(m)
                break
    ordered_members.extend(remaining)

    results: List[Dict[str, Any]] = []
    stopped_early = False
    for m in ordered_members:
        aid = int(m["id"])
        if m["human_decision"] != "PENDING":
            results.append({"audit_id": aid, "ok": False, "reason": f"Already decided ({m['human_decision']})"})
            stopped_early = True
            break
        try:
            ok = record_human_decision(
                row_id=aid,
                decision=body.decision,
                db_path=db_path,
                analyst_id=analyst_id,
                note=body.note,
                override_action=body.override_action,
            )
        except ValueError as exc:
            results.append({"audit_id": aid, "ok": False, "reason": str(exc)})
            stopped_early = True
            break

        if not ok:
            results.append({"audit_id": aid, "ok": False, "reason": "Decision refused"})
            stopped_early = True
            break

        bus.publish("decision.decided", {"audit_id": aid, "decision": body.decision, "analyst_id": analyst_id})
        exec_res = None
        if body.decision in ("APPROVED", "OVERRIDDEN"):
            exec_res = execute_action(audit_id=aid, executed_by=analyst_id, db_path=db_path)
            if not exec_res.get("executed"):
                results.append({"audit_id": aid, "ok": False, "reason": exec_res.get("reason", "Execution refused")})
                stopped_early = True
                break
            bus.publish("execution", exec_res)

        results.append({"audit_id": aid, "ok": True, "execution": exec_res})

    bus.publish("incident.updated", {"incident_id": incident_id, "stopped_early": stopped_early})
    return IncidentDecideResponse(
        incident_id=incident_id,
        stopped_early=stopped_early,
        results=results,
    )

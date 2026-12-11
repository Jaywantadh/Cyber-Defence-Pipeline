"""Queue, Decisions, Actions, Undo, and On-Demand Challenge Routes (Phase 2B)."""

import json
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, Query, Request

from api.auth import ApiError, require_analyst, require_csrf_header, require_viewer
from api.schemas import (
    BulkDecideItemResult,
    BulkDecideRequest,
    BulkDecideResponse,
    ChallengeResponse,
    DecideRequest,
    DecideResponse,
    DecisionDetailResponse,
    DecisionsListResponse,
    QueueItem,
    QueueResponse,
    UndoResponse,
)
from modules.asset_inventory import get_asset
from modules.audit_chain import ensure_chain_table
from modules.audit_log import get_connection, record_human_decision
from modules.explainability import get_attck_mapping, get_d3fend_mapping
from modules.red_team import (
    VERDICT_ORDER,
    ensure_incident_analysis_table,
    heuristic_challenge,
    llm_challenge,
    save_analysis,
)
from modules.response_executor import execute_action, undo_action
from modules.risk_engine import ACTION_SEVERITY_WEIGHTS
from modules.triage import rank_triage_queue

router = APIRouter(tags=["decisions"])

_challenge_lock = threading.Lock()
_challenge_timestamps: Dict[str, List[float]] = {}


def _check_challenge_rate_limit(username: str, limit_per_min: int) -> None:
    now = time.monotonic()
    cutoff = now - 60.0
    with _challenge_lock:
        recent = [t for t in _challenge_timestamps.get(username, []) if t >= cutoff]
        if len(recent) >= limit_per_min:
            raise ApiError(
                429,
                "CHALLENGE_RATE_LIMITED",
                f"Challenge rate limit ({limit_per_min}/min) exceeded.",
            )
        recent.append(now)
        _challenge_timestamps[username] = recent


@router.get(
    "/api/queue",
    response_model=QueueResponse,
    summary="List pending ASSIST decisions ordered by triage priority",
)
def get_queue(
    request: Request,
    source: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    asset: Optional[str] = Query(default=None),
    campaign: Optional[str] = Query(default=None),
    incident: Optional[int] = Query(default=None),
    tier: Optional[str] = Query(default=None),
    _: dict = Depends(require_viewer),
) -> QueueResponse:
    db_path = request.app.state.settings.db_path
    incident_audit_ids: Optional[set] = None

    with get_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        if incident is not None:
            cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='incidents'")
            if cur.fetchone() is None:
                return QueueResponse(items=[], total=0)
            inc_row = cur.execute(
                "SELECT audit_ids_json FROM incidents WHERE incident_id = ?", (incident,)
            ).fetchone()
            if inc_row is None:
                return QueueResponse(items=[], total=0)
            incident_audit_ids = set(json.loads(inc_row["audit_ids_json"]))

        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='audit_log'")
        if cur.fetchone() is None:
            return QueueResponse(items=[], total=0)

        where = ["gate_decision = 'NEEDS_HUMAN_APPROVAL'", "human_decision = 'PENDING'"]
        params: List[Any] = []
        if source:
            where.append("UPPER(source_agent) = ?")
            params.append(source.upper())
        if risk_level:
            where.append("UPPER(risk_level) = ?")
            params.append(risk_level.upper())
        if asset:
            where.append("(asset_id = ? OR target_entity LIKE ?)")
            params.extend([asset, f"%{asset}%"])
        if campaign:
            where.append("campaign_id = ?")
            params.append(campaign)
        if tier:
            where.append("UPPER(autonomy_tier) = ?")
            params.append(tier.upper())

        sql = f"SELECT * FROM audit_log WHERE {' AND '.join(where)}"
        rows = [dict(r) for r in cur.execute(sql, params).fetchall()]

        rt_by_id: Dict[int, str] = {}
        if rows:
            cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='incident_analysis'")
            if cur.fetchone() is not None:
                id_list = [int(r["id"]) for r in rows]
                placeholders = ",".join("?" for _ in id_list)
                for aid, pjson in cur.execute(
                    f"SELECT audit_id, payload_json FROM incident_analysis WHERE kind = 'RED_TEAM' AND audit_id IN ({placeholders})",
                    id_list,
                ).fetchall():
                    try:
                        v = json.loads(pjson).get("verdict")
                        if v:
                            rt_by_id[int(aid)] = str(v)
                    except Exception:
                        pass

    if incident_audit_ids is not None:
        rows = [r for r in rows if int(r["id"]) in incident_audit_ids]

    from modules.asset_inventory import ASSET_INVENTORY

    ranked = rank_triage_queue(rows)
    items = []
    for r in ranked:
        aid = int(r["id"])
        asset_info = ASSET_INVENTORY.get(str(r.get("asset_id") or "")) or {}
        items.append(
            QueueItem(
                id=aid,
                event_id=r["event_id"],
                timestamp=r.get("timestamp"),
                source_agent=r.get("source_agent"),
                proposed_action=r.get("proposed_action"),
                final_action=r.get("final_action"),
                risk_score=r.get("risk_score"),
                risk_level=r.get("risk_level"),
                autonomy_tier=r.get("autonomy_tier"),
                gate_decision=r.get("gate_decision"),
                human_decision=r.get("human_decision"),
                target_entity=r.get("target_entity"),
                asset_id=r.get("asset_id"),
                campaign_id=r.get("campaign_id"),
                priority=float(r["priority"]),
                group_key=str(r["group_key"]),
                asset_role=asset_info.get("role"),
                asset_tier=asset_info.get("criticality_tier"),
                red_team_verdict=rt_by_id.get(aid),
                autonomy_blocked_by=None,
            )
        )
    return QueueResponse(items=items, total=len(items))


@router.get(
    "/api/decisions",
    response_model=DecisionsListResponse,
    summary="List audit decisions with filters, search, and cursor pagination",
)
def list_decisions(
    request: Request,
    source: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    autonomy_tier: Optional[str] = Query(default=None),
    gate_decision: Optional[str] = Query(default=None),
    human_decision: Optional[str] = Query(default=None),
    asset: Optional[str] = Query(default=None),
    campaign: Optional[str] = Query(default=None),
    incident: Optional[int] = Query(default=None),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    cursor: Optional[int] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    _: dict = Depends(require_viewer),
) -> DecisionsListResponse:
    db_path = request.app.state.settings.db_path
    with get_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='audit_log'")
        if cur.fetchone() is None:
            return DecisionsListResponse(items=[], next_cursor=None)

        where: List[str] = []
        params: List[Any] = []
        if cursor is not None:
            where.append("id < ?")
            params.append(cursor)
        if source:
            where.append("UPPER(source_agent) = ?")
            params.append(source.upper())
        if risk_level:
            where.append("UPPER(risk_level) = ?")
            params.append(risk_level.upper())
        if autonomy_tier:
            where.append("UPPER(autonomy_tier) = ?")
            params.append(autonomy_tier.upper())
        if gate_decision:
            where.append("UPPER(gate_decision) = ?")
            params.append(gate_decision.upper())
        if human_decision:
            where.append("UPPER(human_decision) = ?")
            params.append(human_decision.upper())
        if asset:
            where.append("(asset_id = ? OR target_entity LIKE ?)")
            params.extend([asset, f"%{asset}%"])
        if campaign:
            where.append("campaign_id = ?")
            params.append(campaign)
        if date_from:
            where.append("timestamp >= ?")
            params.append(date_from)
        if date_to:
            where.append("timestamp <= ?")
            params.append(date_to)
        if incident is not None:
            cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='incidents'")
            if cur.fetchone() is None:
                return DecisionsListResponse(items=[], next_cursor=None)
            inc_row = cur.execute(
                "SELECT audit_ids_json FROM incidents WHERE incident_id = ?", (incident,)
            ).fetchone()
            if inc_row is None:
                return DecisionsListResponse(items=[], next_cursor=None)
            ids = json.loads(inc_row["audit_ids_json"])
            if not ids:
                return DecisionsListResponse(items=[], next_cursor=None)
            placeholders = ",".join("?" for _ in ids)
            where.append(f"id IN ({placeholders})")
            params.extend(int(i) for i in ids)
        if search:
            like = f"%{search}%"
            where.append(
                "(CAST(event_id AS TEXT) LIKE ? OR COALESCE(target_entity,'') LIKE ? "
                "OR COALESCE(asset_id,'') LIKE ? OR COALESCE(final_action,'') LIKE ? "
                "OR COALESCE(campaign_id,'') LIKE ?)"
            )
            params.extend([like, like, like, like, like])

        where_sql = f"WHERE {' AND '.join(where)}" if where else ""
        sql = f"SELECT * FROM audit_log {where_sql} ORDER BY id DESC LIMIT ?"
        params.append(limit + 1)
        rows = [dict(r) for r in cur.execute(sql, params).fetchall()]

    next_cursor = None
    if len(rows) > limit:
        rows = rows[:limit]
        next_cursor = int(rows[-1]["id"])
    return DecisionsListResponse(items=rows, next_cursor=next_cursor)


@router.get(
    "/api/decisions/{audit_id}",
    response_model=DecisionDetailResponse,
    summary="Return full decision detail including explainability, red-team, execution, and chain events",
)
def get_decision_detail(
    audit_id: int,
    request: Request,
    _: dict = Depends(require_viewer),
) -> DecisionDetailResponse:
    db_path = request.app.state.settings.db_path
    with get_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='audit_log'")
        if cur.fetchone() is None:
            raise ApiError(404, "DECISION_NOT_FOUND", f"Decision id={audit_id} not found.")
        row = cur.execute("SELECT * FROM audit_log WHERE id = ?", (audit_id,)).fetchone()
        if row is None:
            raise ApiError(404, "DECISION_NOT_FOUND", f"Decision id={audit_id} not found.")
        dec = dict(row)

        ensure_incident_analysis_table(conn)
        analyses = cur.execute(
            "SELECT * FROM incident_analysis WHERE audit_id = ? ORDER BY id ASC", (audit_id,)
        ).fetchall()
        red_team_list: List[Dict[str, Any]] = []
        cf_list: List[Dict[str, Any]] = []
        llm_expl_from_analysis: Optional[str] = None
        llm_ground_from_analysis: Optional[Dict[str, Any]] = None
        for a in analyses:
            item = {
                "id": int(a["id"]),
                "source": a["source"],
                "created_at": a["created_at"],
                "payload": json.loads(a["payload_json"]),
            }
            if a["kind"] == "RED_TEAM":
                red_team_list.append(item)
            elif a["kind"] == "COUNTERFACTUAL":
                cf_list.append(item)
            elif a["kind"] == "LLM_EXPLANATION":
                llm_expl_from_analysis = item["payload"].get("explanation")
                llm_ground_from_analysis = item["payload"].get("groundedness")

        ensure_chain_table(conn)
        chain_rows = cur.execute(
            "SELECT seq, ts, event_type, ref_id, payload, prev_hash, hash "
            "FROM audit_chain WHERE ref_id = ? ORDER BY seq ASC",
            (audit_id,),
        ).fetchall()
        chain_events: List[Dict[str, Any]] = []
        execution_ev: Optional[Dict[str, Any]] = None
        outcome_ev: Optional[Dict[str, Any]] = None
        for cr in chain_rows:
            payload = json.loads(cr["payload"])
            ev_dict = {
                "seq": int(cr["seq"]),
                "ts": cr["ts"],
                "event_type": cr["event_type"],
                "ref_id": cr["ref_id"],
                "payload": payload,
                "prev_hash": cr["prev_hash"],
                "hash": cr["hash"],
            }
            chain_events.append(ev_dict)
            if cr["event_type"] == "EXECUTION":
                execution_ev = payload
            elif cr["event_type"] == "OUTCOME":
                outcome_ev = payload

    asset_ctx = get_asset(dec.get("asset_id")) if dec.get("asset_id") else None
    attck = get_attck_mapping(dec.get("true_label") or dec.get("detection_prediction"))
    if dec.get("mitre_technique_id") and attck is None:
        attck = {"technique_id": dec["mitre_technique_id"]}
    d3fend = get_d3fend_mapping(action=dec.get("final_action"), label=dec.get("true_label"))

    return DecisionDetailResponse(
        decision=dec,
        asset_context=asset_ctx,
        attck_mapping=attck,
        d3fend_mapping=d3fend,
        feature_contribution=[],
        llm_explanation=llm_expl_from_analysis,
        llm_groundedness=llm_ground_from_analysis,
        red_team=red_team_list,
        counterfactual=cf_list,
        human_decision={
            "decision": dec.get("human_decision"),
            "analyst_id": dec.get("human_analyst_id"),
            "note": dec.get("human_note"),
            "override_action": dec.get("human_override_action"),
            "timestamp": dec.get("human_decision_timestamp"),
        },
        execution=execution_ev,
        outcome=outcome_ev,
        chain_events=chain_events,
    )


@router.post(
    "/api/decisions/{audit_id}/decide",
    response_model=DecideResponse,
    summary="Record human decision (APPROVED/REJECTED/OVERRIDDEN) and execute if applicable",
    dependencies=[Depends(require_csrf_header)],
)
def decide_one(
    audit_id: int,
    body: DecideRequest,
    request: Request,
    user: dict = Depends(require_analyst),
) -> DecideResponse:
    db_path = request.app.state.settings.db_path
    bus = request.app.state.event_bus
    analyst_id = user["username"]

    with get_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT id, human_decision FROM audit_log WHERE id = ?", (audit_id,)).fetchone()
        if row is None:
            raise ApiError(404, "DECISION_NOT_FOUND", f"Decision id={audit_id} not found.")
        if row["human_decision"] != "PENDING":
            raise ApiError(
                409,
                "ALREADY_DECIDED",
                f"Decision id={audit_id} already has human_decision={row['human_decision']!r}.",
            )

    try:
        recorded = record_human_decision(
            row_id=audit_id,
            decision=body.decision,
            db_path=db_path,
            analyst_id=analyst_id,
            note=body.note,
            override_action=body.override_action,
        )
    except ValueError as exc:
        raise ApiError(422, "INVALID_DECISION", str(exc)) from exc

    if not recorded:
        raise ApiError(409, "ALREADY_DECIDED", f"Decision id={audit_id} could not be updated.")

    bus.publish(
        "decision.decided",
        {"audit_id": audit_id, "decision": body.decision, "analyst_id": analyst_id},
    )

    execution_res: Optional[Dict[str, Any]] = None
    if body.decision in ("APPROVED", "OVERRIDDEN"):
        execution_res = execute_action(audit_id=audit_id, executed_by=analyst_id, db_path=db_path)
        if execution_res.get("executed"):
            bus.publish("execution", execution_res)

    return DecideResponse(
        audit_id=audit_id,
        recorded=True,
        decision=body.decision,
        analyst_id=analyst_id,
        execution=execution_res,
    )


@router.post(
    "/api/decisions/bulk",
    response_model=BulkDecideResponse,
    summary="Bulk approve/reject decisions (bulk APPROVE refused per-id for destructive actions)",
    dependencies=[Depends(require_csrf_header)],
)
def bulk_decide(
    body: BulkDecideRequest,
    request: Request,
    user: dict = Depends(require_analyst),
) -> BulkDecideResponse:
    db_path = request.app.state.settings.db_path
    bus = request.app.state.event_bus
    analyst_id = user["username"]
    results: List[BulkDecideItemResult] = []

    for audit_id in body.ids:
        with get_connection(db_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT id, final_action, human_decision FROM audit_log WHERE id = ?",
                (audit_id,),
            ).fetchone()

        if row is None:
            results.append(BulkDecideItemResult(audit_id=audit_id, ok=False, reason="Not found"))
            continue

        final_action = str(row["final_action"] or "NO_ACTION")
        severity = float(ACTION_SEVERITY_WEIGHTS.get(final_action, 1.0))
        if body.decision == "APPROVED" and severity >= 1.0:
            results.append(
                BulkDecideItemResult(
                    audit_id=audit_id,
                    ok=False,
                    reason=f"Bulk approve refused for destructive action '{final_action}' (severity 1.0).",
                )
            )
            continue

        if row["human_decision"] != "PENDING":
            results.append(
                BulkDecideItemResult(
                    audit_id=audit_id,
                    ok=False,
                    reason=f"Already decided ({row['human_decision']}).",
                )
            )
            continue

        ok = record_human_decision(
            row_id=audit_id,
            decision=body.decision,
            db_path=db_path,
            analyst_id=analyst_id,
            note=body.note,
        )
        if not ok:
            results.append(BulkDecideItemResult(audit_id=audit_id, ok=False, reason="Decision conflict"))
            continue

        bus.publish(
            "decision.decided",
            {"audit_id": audit_id, "decision": body.decision, "analyst_id": analyst_id},
        )
        exec_res = None
        if body.decision == "APPROVED":
            exec_res = execute_action(audit_id=audit_id, executed_by=analyst_id, db_path=db_path)
            if exec_res.get("executed"):
                bus.publish("execution", exec_res)
        results.append(
            BulkDecideItemResult(audit_id=audit_id, ok=True, reason="Recorded", execution=exec_res)
        )

    return BulkDecideResponse(results=results)


@router.post(
    "/api/decisions/{audit_id}/undo",
    response_model=UndoResponse,
    summary="Undo a previously executed reversible simulated action",
    dependencies=[Depends(require_csrf_header)],
)
def undo_decision(
    audit_id: int,
    request: Request,
    reason: str = "Analyst requested undo via API",
    user: dict = Depends(require_analyst),
) -> UndoResponse:
    db_path = request.app.state.settings.db_path
    res = undo_action(
        audit_id=audit_id,
        undone_by=user["username"],
        reason=reason,
        db_path=db_path,
    )
    if res.get("undone"):
        request.app.state.event_bus.publish("undo", res)
    return UndoResponse(
        undone=bool(res.get("undone", False)),
        audit_id=audit_id,
        reason=res.get("reason"),
        detail=res,
    )


@router.post(
    "/api/decisions/{audit_id}/challenge",
    response_model=ChallengeResponse,
    summary="Run on-demand red-team challenge (heuristic + rate-limited LLM)",
    dependencies=[Depends(require_csrf_header)],
)
def challenge_decision(
    audit_id: int,
    request: Request,
    user: dict = Depends(require_analyst),
) -> ChallengeResponse:
    settings = request.app.state.settings
    _check_challenge_rate_limit(user["username"], settings.challenge_rate_limit_per_min)

    with get_connection(settings.db_path) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM audit_log WHERE id = ?", (audit_id,)).fetchone()
        if row is None:
            raise ApiError(404, "DECISION_NOT_FOUND", f"Decision id={audit_id} not found.")
        dec = dict(row)

    domain = str(dec.get("source_agent") or "UNKNOWN").upper()
    event = {
        "event_id": dec.get("event_id"),
        "asset_id": dec.get("asset_id"),
        "label": dec.get("true_label"),
    }
    detection = {
        "prediction": dec.get("detection_prediction"),
        "confidence": dec.get("detection_confidence"),
    }
    proposal = {
        "action": dec.get("proposed_action") or dec.get("final_action"),
        "asset_id": dec.get("asset_id"),
        "target": dec.get("target_entity"),
    }
    risk_result = {
        "risk_score": dec.get("risk_score"),
        "risk_level": dec.get("risk_level"),
        "action": dec.get("final_action"),
        "detection_confidence": dec.get("detection_confidence"),
        "asset_id": dec.get("asset_id"),
    }

    heur = heuristic_challenge(domain, event, detection, proposal, risk_result)
    save_analysis(audit_id, "RED_TEAM", heur, "heuristic", db_path=settings.db_path)

    llm_res = llm_challenge(domain, event, detection, proposal, risk_result, heuristic_result=heur)
    if llm_res is not None:
        save_analysis(audit_id, "RED_TEAM", llm_res, "llm", db_path=settings.db_path)

    combined = heur["verdict"]
    if llm_res and VERDICT_ORDER.get(llm_res["verdict"], 0) > VERDICT_ORDER.get(combined, 0):
        combined = llm_res["verdict"]

    return ChallengeResponse(
        audit_id=audit_id,
        heuristic=heur,
        llm=llm_res,
        combined_verdict=combined,
    )


@router.post(
    "/api/decisions/{audit_id}/explain",
    response_model=dict,
    summary="Enqueue an on-demand LLM explanation job for a decision",
    dependencies=[Depends(require_csrf_header)],
)
def explain_decision(
    audit_id: int,
    request: Request,
    _: dict = Depends(require_analyst),
) -> dict:
    db_path = request.app.state.settings.db_path
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT id FROM audit_log WHERE id = ?", (audit_id,)).fetchone()
        if row is None:
            raise ApiError(404, "DECISION_NOT_FOUND", f"Decision id={audit_id} not found.")
    return request.app.state.llm_worker.enqueue(audit_id, auto=False)

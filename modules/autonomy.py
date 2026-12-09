"""Autonomous ACT Tier Eligibility & Circuit Breaker Module.

Governs promotion from ASSIST -> ACT when `config.ALLOW_AUTONOMOUS_ACT` is True.
By default (`ALLOW_AUTONOMOUS_ACT = False`), `finalize_tier()` is a strict no-op.
"""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import sys
from typing import Any, Dict, List, Optional, Tuple, Union

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import config
from modules.asset_inventory import get_asset
from modules.audit_chain import append_event, ensure_chain_table
from modules.audit_log import get_connection
from modules.notifier import notify
from modules.policy import get_active as get_active_policy
from modules.red_team import heuristic_challenge


def _parse_iso(ts_str: Optional[str]) -> Optional[datetime]:
    if not ts_str:
        return None
    try:
        dt = datetime.fromisoformat(str(ts_str))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def _count_autonomous_executions_last_hour(db_path: Union[str, Path]) -> int:
    """Counts `EXECUTION` chain events with executed_by='AUTONOMOUS' in the past 60 minutes."""
    from modules.clock import utc_now

    cutoff = utc_now() - timedelta(hours=1)
    with get_connection(db_path) as conn:
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='audit_chain'")
        if cur.fetchone() is None:
            return 0
        cur.execute("SELECT ts, payload FROM audit_chain WHERE event_type = 'EXECUTION'")
        count = 0
        for ts_str, payload_str in cur.fetchall():
            dt = _parse_iso(ts_str)
            if dt is None or dt < cutoff:
                continue
            try:
                payload = json.loads(payload_str)
            except Exception:
                continue
            if payload.get("executed_by") == "AUTONOMOUS":
                count += 1
        return count


def is_circuit_breaker_open(
    db_path: Union[str, Path] = "logs/audit.db",
    policy: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, Optional[str]]:
    """Checks DB-backed circuit breaker state and trips it if recent autonomous false actions >= limit."""
    active_policy = policy if policy is not None else get_active_policy(db_path=db_path)
    max_false = int(active_policy.get("circuit_breaker_max_false_actions", 3))
    from modules.clock import utc_now

    cutoff = utc_now() - timedelta(hours=1)

    with get_connection(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            ensure_chain_table(conn)
            cur = conn.cursor()

            cur.execute(
                """
                SELECT seq, event_type, ts, payload FROM audit_chain
                WHERE event_type IN ('AUTONOMY_DISABLED', 'CIRCUIT_BREAKER_RESET')
                ORDER BY seq DESC LIMIT 1
                """
            )
            last_gov = cur.fetchone()
            last_reset_seq = 0
            if last_gov is not None:
                gov_seq, gov_type, _, gov_payload_str = last_gov
                if gov_type == "AUTONOMY_DISABLED":
                    conn.rollback()
                    try:
                        reason = json.loads(gov_payload_str).get("reason", "Circuit breaker tripped")
                    except Exception:
                        reason = "Circuit breaker tripped"
                    return True, reason
                last_reset_seq = int(gov_seq)

            # Collect autonomous execution ref_ids
            cur.execute(
                "SELECT ref_id, payload FROM audit_chain WHERE event_type = 'EXECUTION' AND ref_id IS NOT NULL"
            )
            auto_exec_ids = set()
            for ref_id, payload_str in cur.fetchall():
                try:
                    p = json.loads(payload_str)
                    if p.get("executed_by") == "AUTONOMOUS":
                        auto_exec_ids.add(int(ref_id))
                except Exception:
                    continue

            # Count FALSE_POSITIVE_DISRUPTION outcomes for autonomous executions in the last hour
            # after the latest CIRCUIT_BREAKER_RESET
            cur.execute(
                """
                SELECT seq, ref_id, ts, payload FROM audit_chain
                WHERE event_type = 'OUTCOME' AND seq > ? AND ref_id IS NOT NULL
                """,
                (last_reset_seq,),
            )
            fp_count = 0
            for _, ref_id, ts_str, payload_str in cur.fetchall():
                if int(ref_id) not in auto_exec_ids:
                    continue
                dt = _parse_iso(ts_str)
                if dt is None or dt < cutoff:
                    continue
                try:
                    p = json.loads(payload_str)
                    if p.get("outcome") == "FALSE_POSITIVE_DISRUPTION":
                        fp_count += 1
                except Exception:
                    continue

            if fp_count >= max_false:
                reason = (
                    f"{fp_count} autonomous FALSE_POSITIVE_DISRUPTION outcomes in the last hour "
                    f"(limit: {max_false})."
                )
                append_event(
                    conn=conn,
                    event_type="AUTONOMY_DISABLED",
                    ref_id=None,
                    payload={"reason": reason, "false_positive_count": fp_count, "limit": max_false},
                )
                conn.commit()
                notify(
                    "CIRCUIT_BREAKER_TRIPPED",
                    context={"source": "AUTONOMY", "action": "AUTONOMY_DISABLED", "risk_level": "HIGH", "tier": "ASSIST"},
                    db_path=db_path,
                    policy=active_policy,
                )
                return True, reason

            conn.rollback()
            return False, None
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise


def reset_circuit_breaker(
    analyst_id: str,
    reason: str,
    db_path: Union[str, Path] = "logs/audit.db",
) -> int:
    """Human-authorized reset of the autonomy circuit breaker; logs CIRCUIT_BREAKER_RESET to chain."""
    with get_connection(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            ensure_chain_table(conn)
            seq = append_event(
                conn=conn,
                event_type="CIRCUIT_BREAKER_RESET",
                ref_id=None,
                payload={"analyst_id": analyst_id, "reason": reason},
            )
            conn.commit()
            return seq
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise


def check_eligibility(
    gate_result: Dict[str, Any],
    risk_result: Dict[str, Any],
    db_path: Union[str, Path] = "logs/audit.db",
    domain: Optional[str] = None,
    event: Optional[Dict[str, Any]] = None,
    detection: Optional[Dict[str, Any]] = None,
    proposal: Optional[Dict[str, Any]] = None,
    red_team_verdict: Optional[str] = None,
    policy: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, List[str]]:
    """Checks all autonomous ACT eligibility conditions, returning (eligible, all_failed_reasons)."""
    active_policy = policy if policy is not None else get_active_policy(db_path=db_path)
    reasons: List[str] = []

    # 1. Global autonomy flag
    if not bool(active_policy.get("allow_autonomous_act", False)):
        reasons.append("ALLOW_AUTONOMOUS_ACT is disabled")

    # 2. Reversible action whitelist
    action = gate_result.get("final_action") or risk_result.get("action")
    reversible_actions = getattr(config, "REVERSIBLE_ACTIONS", set())
    if action not in reversible_actions:
        reasons.append(f"Action '{action}' is not in REVERSIBLE_ACTIONS")

    # 3. Minimum detection confidence
    min_conf = float(active_policy.get("autonomous_min_confidence", 0.90))
    conf_val = risk_result.get("detection_confidence")
    if conf_val is None:
        conf_val = gate_result.get("detection_confidence", 0.0)
    conf_float = float(conf_val)
    if conf_float < min_conf:
        reasons.append(f"Detection confidence {conf_float:.4f} < AUTONOMOUS_MIN_CONFIDENCE ({min_conf:.2f})")

    # 4. Asset criticality tier check (via asset_inventory regardless of ASSET_AWARE_RISK)
    asset_id = (risk_result.get("asset_context") or {}).get("asset_id") or risk_result.get("asset_id")
    if asset_id:
        asset = get_asset(str(asset_id))
        if asset is not None and int(asset.get("criticality_tier", 0)) >= 2:
            reasons.append(
                f"Asset '{asset_id}' is criticality tier {asset['criticality_tier']} ({asset['role']})"
            )

    # 5. Hourly autonomous execution cap
    max_per_hour = int(active_policy.get("autonomous_max_per_hour", 20))
    hourly_count = _count_autonomous_executions_last_hour(db_path)
    if hourly_count >= max_per_hour:
        reasons.append(f"Hourly autonomous cap reached ({hourly_count}/{max_per_hour})")

    # 6. DB-backed circuit breaker
    cb_open, cb_reason = is_circuit_breaker_open(db_path, policy=active_policy)
    if cb_open:
        reasons.append(f"Circuit breaker is open ({cb_reason})")

    # 7. Deterministic heuristic red-team verdict (LLM is never in the autonomous path)
    if red_team_verdict is None:
        rt = heuristic_challenge(
            domain=domain or gate_result.get("source_agent", "UNKNOWN"),
            event=event or {},
            detection=detection or {"confidence": conf_float},
            proposal=proposal or {"action": action, "asset_id": asset_id},
            risk_result=risk_result,
        )
        rt_verdict = rt["verdict"]
    else:
        rt_verdict = str(red_team_verdict).upper()

    if rt_verdict != "SUPPORTS":
        reasons.append(f"red_team:{rt_verdict}")

    return (len(reasons) == 0), reasons


def finalize_tier(
    gate_result: Dict[str, Any],
    risk_result: Dict[str, Any],
    db_path: Union[str, Path] = "logs/audit.db",
    domain: Optional[str] = None,
    event: Optional[Dict[str, Any]] = None,
    detection: Optional[Dict[str, Any]] = None,
    proposal: Optional[Dict[str, Any]] = None,
    policy: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Promotes eligible ASSIST decisions to ACT when allow_autonomous_act is True.

    Strict no-op when `allow_autonomous_act` is False or when tier is OBSERVE.
    """
    if gate_result.get("autonomy_tier") == "OBSERVE":
        return gate_result

    active_policy = policy if policy is not None else get_active_policy(db_path=db_path)
    if not bool(active_policy.get("allow_autonomous_act", False)):
        return gate_result

    eligible, reasons = check_eligibility(
        gate_result,
        risk_result,
        db_path=db_path,
        domain=domain,
        event=event,
        detection=detection,
        proposal=proposal,
        policy=active_policy,
    )
    updated = dict(gate_result)
    if eligible:
        updated["autonomy_tier"] = "ACT"
        updated["gate_decision"] = "AUTO_EXECUTE"
        updated["autonomy_reasons"] = ["All 6 autonomy eligibility conditions satisfied"]
        updated["gate_reason"] = (
            f"Promoted to ACT (AUTO_EXECUTE): reversible action '{updated.get('final_action')}' "
            f"satisfied all autonomy eligibility checks."
        )
    else:
        updated["autonomy_blocked_by"] = reasons
    return updated

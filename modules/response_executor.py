"""Simulated Response Executor & Outcome Monitor.

ARCHITECTURAL BOUNDARY NOTICE:
------------------------------
All actions executed by this module are 100% SIMULATED inside local SQLite
state tables (`sim_entities`, `sim_outcomes`). Nothing touches real network
hardware, endpoints, or identity providers.

GROUND-TRUTH OUTCOME NOTICE:
----------------------------
`monitor_outcome()` evaluates containment vs. disruption using the dataset's
`true_label`, which exists only because this prototype runs on labeled research
datasets. Production deployments require a real post-action feedback signal.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import sys
from typing import Any, Dict, List, Optional, Union
import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import config
from modules.audit_chain import append_event, ensure_chain_table
from modules.audit_log import get_connection, init_db, log_decision, record_human_decision
from modules.sim_environment import (
    ACTION_TO_SIM_EFFECT,
    apply_sim_action,
    ensure_sim_tables,
    get_sim_state,
)


def _parse_iso_ts(ts_str: Optional[str]) -> Optional[datetime]:
    if not ts_str:
        return None
    try:
        dt = datetime.fromisoformat(str(ts_str))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def execute_action(
    audit_id: int,
    executed_by: str = "analyst",
    db_path: Union[str, Path] = "logs/audit.db",
    allow_autonomous: bool = False,
) -> Dict[str, Any]:
    """Executes an approved/overridden action in the simulated environment (idempotent)."""
    with get_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN IMMEDIATE")
        try:
            ensure_chain_table(conn)
            ensure_sim_tables(conn)
            cur = conn.cursor()

            # 1. Idempotency check: if EXECUTION event already exists for this audit_id, return it
            cur.execute(
                """
                SELECT seq, ts, payload FROM audit_chain
                WHERE event_type = 'EXECUTION' AND ref_id = ?
                ORDER BY seq DESC LIMIT 1
                """,
                (audit_id,),
            )
            existing_exec = cur.fetchone()
            if existing_exec is not None:
                prev_payload = json.loads(existing_exec["payload"])
                conn.rollback()
                return {
                    "executed": True,
                    "already_executed": True,
                    "simulated": True,
                    "audit_id": audit_id,
                    "chain_seq": int(existing_exec["seq"]),
                    "executed_at": existing_exec["ts"],
                    **prev_payload,
                }

            # 2. Fetch audit_log row
            cur.execute("SELECT * FROM audit_log WHERE id = ?", (audit_id,))
            row = cur.fetchone()
            if row is None:
                conn.rollback()
                return {
                    "executed": False,
                    "simulated": True,
                    "audit_id": audit_id,
                    "reason": f"Audit record id={audit_id} not found.",
                }

            row_dict = dict(row)
            tier = str(row_dict.get("autonomy_tier") or "").upper()
            human_dec = row_dict.get("human_decision")

            # 3. Preconditions
            if tier == "OBSERVE":
                conn.rollback()
                return {
                    "executed": False,
                    "simulated": True,
                    "audit_id": audit_id,
                    "reason": "OBSERVE tier has nothing to execute.",
                }

            if human_dec == "REJECTED":
                conn.rollback()
                return {
                    "executed": False,
                    "simulated": True,
                    "audit_id": audit_id,
                    "reason": "REJECTED decisions never execute.",
                }

            if not allow_autonomous and human_dec not in ("APPROVED", "OVERRIDDEN"):
                conn.rollback()
                return {
                    "executed": False,
                    "simulated": True,
                    "audit_id": audit_id,
                    "reason": (
                        f"Execution requires human_decision in {{APPROVED, OVERRIDDEN}} "
                        f"(current: {human_dec!r})."
                    ),
                }

            effective_action = (
                row_dict.get("human_override_action")
                if human_dec == "OVERRIDDEN"
                else row_dict.get("final_action")
            )
            if effective_action not in ACTION_TO_SIM_EFFECT:
                conn.rollback()
                return {
                    "executed": False,
                    "simulated": True,
                    "audit_id": audit_id,
                    "reason": f"Action '{effective_action}' has no simulated execution effect.",
                }

            entity_type, sim_state = ACTION_TO_SIM_EFFECT[effective_action]
            entity_id = row_dict.get("target_entity") or f"event:{row_dict.get('event_id')}"
            from modules.clock import utc_now_iso

            now_utc = utc_now_iso()
            detail = f"action={effective_action}; executed_by={executed_by}; simulated=True"

            apply_sim_action(
                conn=conn,
                entity_type=entity_type,
                entity_id=str(entity_id),
                state=sim_state,
                detail=detail,
                audit_id=audit_id,
                updated_at=now_utc,
            )

            exec_payload = {
                "effective_action": effective_action,
                "executed_by": executed_by,
                "entity_type": entity_type,
                "entity_id": str(entity_id),
                "sim_state": sim_state,
                "allow_autonomous": bool(allow_autonomous),
                "simulated": True,
            }
            seq = append_event(
                conn=conn,
                event_type="EXECUTION",
                ref_id=audit_id,
                payload=exec_payload,
                ts=now_utc,
            )
            conn.commit()
            if executed_by == "AUTONOMOUS":
                from modules.notifier import notify
                notify(
                    "AUTONOMOUS_ACTION",
                    context={
                        "event_id": row_dict.get("event_id"),
                        "source": row_dict.get("source_agent", "SYSTEM"),
                        "action": effective_action,
                        "risk_level": row_dict.get("risk_level", "MEDIUM"),
                        "tier": "ACT",
                    },
                    db_path=db_path,
                )
            return {
                "executed": True,
                "already_executed": False,
                "simulated": True,
                "audit_id": audit_id,
                "chain_seq": seq,
                "executed_at": now_utc,
                **exec_payload,
            }
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise


def approve_and_execute(
    audit_id: int,
    decision: str,
    analyst_id: str = "unattributed",
    note: Optional[str] = None,
    override_action: Optional[str] = None,
    executed_by: Optional[str] = None,
    db_path: Union[str, Path] = "logs/audit.db",
) -> Dict[str, Any]:
    """Convenience wrapper: records the human decision and executes if approved/overridden."""
    recorded = record_human_decision(
        row_id=audit_id,
        decision=decision,
        db_path=db_path,
        analyst_id=analyst_id,
        note=note,
        override_action=override_action,
    )
    if decision in ("APPROVED", "OVERRIDDEN"):
        exec_res = execute_action(
            audit_id=audit_id,
            executed_by=executed_by or analyst_id,
            db_path=db_path,
        )
        return {"decision_recorded": recorded, "execution": exec_res}
    return {
        "decision_recorded": recorded,
        "execution": {
            "executed": False,
            "simulated": True,
            "audit_id": audit_id,
            "reason": f"Decision '{decision}' does not trigger execution.",
        },
    }


def maybe_autonomous_execute(
    audit_id: int,
    db_path: Union[str, Path] = "logs/audit.db",
) -> Dict[str, Any]:
    """Executes an ACT-tier decision autonomously when no human decision was recorded."""
    with get_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute("SELECT autonomy_tier, human_decision FROM audit_log WHERE id = ?", (audit_id,))
        row = cur.fetchone()
        if row is None:
            return {
                "executed": False,
                "simulated": True,
                "audit_id": audit_id,
                "reason": f"Audit record id={audit_id} not found.",
            }
        tier = row["autonomy_tier"]
        human_dec = row["human_decision"]

    if tier != "ACT":
        return {
            "executed": False,
            "simulated": True,
            "audit_id": audit_id,
            "reason": f"Autonomous execution requires autonomy_tier='ACT' (got {tier!r}).",
        }
    if human_dec is not None:
        return {
            "executed": False,
            "simulated": True,
            "audit_id": audit_id,
            "reason": f"Row already has human_decision={human_dec!r}; autonomous execution skipped.",
        }

    return execute_action(
        audit_id=audit_id,
        executed_by="AUTONOMOUS",
        db_path=db_path,
        allow_autonomous=True,
    )


def undo_action(
    audit_id: int,
    undone_by: str,
    reason: str,
    db_path: Union[str, Path] = "logs/audit.db",
) -> Dict[str, Any]:
    """Reverses a previously executed REVERSIBLE action in sim_entities and logs UNDO to chain."""
    with get_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN IMMEDIATE")
        try:
            ensure_chain_table(conn)
            ensure_sim_tables(conn)
            cur = conn.cursor()

            cur.execute(
                "SELECT seq, ts, payload FROM audit_chain WHERE event_type = 'UNDO' AND ref_id = ? ORDER BY seq DESC LIMIT 1",
                (audit_id,),
            )
            existing_undo = cur.fetchone()
            if existing_undo is not None:
                conn.rollback()
                return {
                    "undone": False,
                    "already_undone": True,
                    "simulated": True,
                    "audit_id": audit_id,
                    "reason": f"Action for audit_id={audit_id} was already undone at seq={existing_undo['seq']}.",
                }

            cur.execute(
                "SELECT seq, payload FROM audit_chain WHERE event_type = 'EXECUTION' AND ref_id = ? ORDER BY seq DESC LIMIT 1",
                (audit_id,),
            )
            exec_row = cur.fetchone()
            if exec_row is None:
                conn.rollback()
                return {
                    "undone": False,
                    "simulated": True,
                    "audit_id": audit_id,
                    "reason": f"No EXECUTION event found for audit_id={audit_id}.",
                }

            exec_payload = json.loads(exec_row["payload"])
            effective_action = exec_payload.get("effective_action")
            reversible_actions = getattr(config, "REVERSIBLE_ACTIONS", set())
            if effective_action not in reversible_actions:
                conn.rollback()
                return {
                    "undone": False,
                    "simulated": True,
                    "audit_id": audit_id,
                    "reason": f"Action '{effective_action}' is not reversible.",
                }

            entity_type = exec_payload["entity_type"]
            entity_id = exec_payload["entity_id"]
            from modules.clock import utc_now_iso

            now_utc = utc_now_iso()

            apply_sim_action(
                conn=conn,
                entity_type=entity_type,
                entity_id=entity_id,
                state="REVERTED",
                detail=f"undone_by={undone_by}; reason={reason}; reverted={effective_action}",
                audit_id=audit_id,
                updated_at=now_utc,
            )

            undo_payload = {
                "effective_action": effective_action,
                "entity_type": entity_type,
                "entity_id": entity_id,
                "undone_by": undone_by,
                "reason": reason,
                "sim_state": "REVERTED",
                "simulated": True,
            }
            seq = append_event(
                conn=conn,
                event_type="UNDO",
                ref_id=audit_id,
                payload=undo_payload,
                ts=now_utc,
            )
            conn.commit()
            return {
                "undone": True,
                "already_undone": False,
                "simulated": True,
                "audit_id": audit_id,
                "chain_seq": seq,
                "undone_at": now_utc,
                **undo_payload,
            }
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise


def monitor_outcome(
    audit_id: int,
    db_path: Union[str, Path] = "logs/audit.db",
) -> Dict[str, Any]:
    """Records simulated outcome by comparing execution/rejection against dataset ground truth.

    RESEARCH PROTOTYPE NOTICE:
    Outcomes use `audit_log.true_label`, which exists only because this is a
    labeled research dataset. Production systems need a real feedback signal.
    """
    with get_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN IMMEDIATE")
        try:
            ensure_chain_table(conn)
            ensure_sim_tables(conn)
            cur = conn.cursor()

            cur.execute("SELECT * FROM sim_outcomes WHERE audit_id = ?", (audit_id,))
            existing = cur.fetchone()
            if existing is not None:
                conn.rollback()
                return dict(existing)

            cur.execute("SELECT * FROM audit_log WHERE id = ?", (audit_id,))
            row = cur.fetchone()
            if row is None:
                conn.rollback()
                raise ValueError(f"Audit record id={audit_id} not found.")
            row_dict = dict(row)

            cur.execute(
                "SELECT ts FROM audit_chain WHERE event_type = 'EXECUTION' AND ref_id = ? ORDER BY seq DESC LIMIT 1",
                (audit_id,),
            )
            exec_row = cur.fetchone()
            was_executed = exec_row is not None
            executed_at = exec_row["ts"] if exec_row else None
            decided_at = row_dict.get("human_decision_timestamp")
            detected_at = row_dict.get("timestamp")
            human_dec = row_dict.get("human_decision")

            is_true_threat = str(row_dict.get("true_label") or "BENIGN") != "BENIGN"

            if was_executed:
                outcome = "CONTAINED_TRUE_THREAT" if is_true_threat else "FALSE_POSITIVE_DISRUPTION"
            elif human_dec == "REJECTED":
                outcome = "MISSED_CONTAINMENT" if is_true_threat else "CORRECTLY_DISMISSED"
            else:
                conn.rollback()
                raise ValueError(
                    f"Cannot monitor outcome for audit_id={audit_id}: neither executed nor REJECTED."
                )

            end_ts = _parse_iso_ts(executed_at or decided_at)
            start_ts = _parse_iso_ts(detected_at)
            seconds_to_respond = (
                round(max(0.0, (end_ts - start_ts).total_seconds()), 4)
                if (end_ts and start_ts)
                else 0.0
            )

            cur.execute(
                """
                INSERT INTO sim_outcomes (audit_id, outcome, detected_at, decided_at, executed_at, seconds_to_respond)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (audit_id, outcome, detected_at, decided_at, executed_at, seconds_to_respond),
            )
            append_event(
                conn=conn,
                event_type="OUTCOME",
                ref_id=audit_id,
                payload={
                    "outcome": outcome,
                    "detected_at": detected_at,
                    "decided_at": decided_at,
                    "executed_at": executed_at,
                    "seconds_to_respond": seconds_to_respond,
                },
            )
            conn.commit()
            return {
                "audit_id": audit_id,
                "outcome": outcome,
                "detected_at": detected_at,
                "decided_at": decided_at,
                "executed_at": executed_at,
                "seconds_to_respond": seconds_to_respond,
            }
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise


def get_outcome_metrics(db_path: Union[str, Path] = "logs/audit.db") -> Dict[str, Any]:
    """Aggregates simulated outcome counts, false_action_rate, response latency, and analyst accuracy."""
    all_outcomes = (
        "CONTAINED_TRUE_THREAT",
        "FALSE_POSITIVE_DISRUPTION",
        "MISSED_CONTAINMENT",
        "CORRECTLY_DISMISSED",
    )
    counts = {k: 0 for k in all_outcomes}

    with get_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='sim_outcomes'")
        if cur.fetchone() is None:
            return {
                "counts": counts,
                "total_outcomes": 0,
                "executed_count": 0,
                "false_action_rate": 0.0,
                "mean_seconds_to_respond": 0.0,
                "p95_seconds_to_respond": 0.0,
                "analyst_accuracy": 0.0,
            }

        cur.execute("SELECT outcome, seconds_to_respond FROM sim_outcomes")
        rows = cur.fetchall()

    latencies: List[float] = []
    for r in rows:
        out = r["outcome"]
        if out in counts:
            counts[out] += 1
        if r["seconds_to_respond"] is not None:
            latencies.append(float(r["seconds_to_respond"]))

    total = len(rows)
    executed_count = counts["CONTAINED_TRUE_THREAT"] + counts["FALSE_POSITIVE_DISRUPTION"]
    correct_count = counts["CONTAINED_TRUE_THREAT"] + counts["CORRECTLY_DISMISSED"]

    false_action_rate = float(counts["FALSE_POSITIVE_DISRUPTION"] / executed_count) if executed_count else 0.0
    analyst_accuracy = float(correct_count / total) if total else 0.0
    mean_sec = float(np.mean(latencies)) if latencies else 0.0
    p95_sec = float(np.percentile(latencies, 95)) if latencies else 0.0

    return {
        "counts": counts,
        "total_outcomes": total,
        "executed_count": executed_count,
        "false_action_rate": round(false_action_rate, 4),
        "mean_seconds_to_respond": round(mean_sec, 4),
        "p95_seconds_to_respond": round(p95_sec, 4),
        "analyst_accuracy": round(analyst_accuracy, 4),
    }


if __name__ == "__main__":
    import tempfile
    from modules.audit_chain import verify_chain

    print("=" * 80)
    print("PHASE 1D: SIMULATED RESPONSE EXECUTOR & OUTCOME MONITOR DEMO (TEMP DB)")
    print("=" * 80)

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        demo_db = Path(td) / "demo_response.db"
        init_db(db_path=demo_db)

        # Seed 4 mixed events: 1 OBSERVE, 3 escalated (NETWORK threat, HOST threat, IAM benign false-positive)
        id_obs = log_decision(
            event={"event_id": 1001, "label": "BENIGN"},
            detection_result={"prediction": "BENIGN", "confidence": 1.0},
            action_proposal={"action": "NO_ACTION", "target": "flow:1001"},
            risk_result={"risk_score": 0.0, "risk_level": "NONE"},
            gate_result={"autonomy_tier": "OBSERVE", "gate_decision": "AUTO_EXECUTE", "final_action": "NO_ACTION", "gate_reason": "Benign"},
            source_agent="NETWORK",
            db_path=demo_db,
        )
        id_approve = log_decision(
            event={"event_id": 1002, "label": "SSH-Patator"},
            detection_result={"prediction": "THREAT", "confidence": 1.0},
            action_proposal={"action": "ISOLATE_FLOW", "target": "flow:1002"},
            risk_result={"risk_score": 1.0, "risk_level": "HIGH"},
            gate_result={"autonomy_tier": "ACT", "gate_decision": "NEEDS_HUMAN_APPROVAL", "final_action": "ISOLATE_FLOW", "gate_reason": "Severity 1.0"},
            source_agent="NETWORK",
            db_path=demo_db,
        )
        id_override = log_decision(
            event={"event_id": 1003, "label": "SUSPICIOUS_PROCESS_INJECTION"},
            detection_result={"prediction": "THREAT", "confidence": 0.9},
            action_proposal={"action": "TERMINATE_PROCESS", "target": "PC-0004|rundll32.exe"},
            risk_result={"risk_score": 0.9, "risk_level": "HIGH"},
            gate_result={"autonomy_tier": "ACT", "gate_decision": "NEEDS_HUMAN_APPROVAL", "final_action": "TERMINATE_PROCESS", "gate_reason": "Severity 1.0"},
            source_agent="HOST",
            db_path=demo_db,
        )
        id_reject = log_decision(
            event={"event_id": 1004, "label": "BENIGN"},
            detection_result={"prediction": "THREAT", "confidence": 0.65},
            action_proposal={"action": "FLAG_FOR_REVIEW", "target": "jdoe@PC-0022"},
            risk_result={"risk_score": 0.325, "risk_level": "LOW"},
            gate_result={"autonomy_tier": "ASSIST", "gate_decision": "NEEDS_HUMAN_APPROVAL", "final_action": "FLAG_FOR_REVIEW", "gate_reason": "ASSIST band"},
            source_agent="IAM",
            db_path=demo_db,
        )

        print("OBSERVE execute attempt :", execute_action(id_obs, db_path=demo_db))
        print("APPROVE + EXECUTE       :", approve_and_execute(id_approve, "APPROVED", analyst_id="analyst_1", note="Confirmed SSH brute force", db_path=demo_db))
        print("OVERRIDE + EXECUTE      :", approve_and_execute(id_override, "OVERRIDDEN", analyst_id="analyst_1", note="Watch before kill", override_action="FLAG_FOR_REVIEW", db_path=demo_db))
        print("REJECT                  :", approve_and_execute(id_reject, "REJECTED", analyst_id="analyst_2", note="Known scheduled login", db_path=demo_db))

        outcomes = [monitor_outcome(aid, db_path=demo_db) for aid in (id_approve, id_override, id_reject)]
        print("\nSimulated Entity State  :", get_sim_state(db_path=demo_db))
        print("\nRecorded Outcomes       :", outcomes)
        print("\nOutcome Metrics         :", get_outcome_metrics(db_path=demo_db))
        print("\nAudit Chain Verify      :", verify_chain(db_path=demo_db))

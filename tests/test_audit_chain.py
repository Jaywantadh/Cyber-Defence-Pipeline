"""Tests for the tamper-evident audit_chain ledger."""

from pathlib import Path
import sqlite3
import sys
import threading

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from modules.audit_chain import backfill_chain, get_chain_head, verify_chain
from modules.audit_log import get_connection, init_db, log_decision, record_human_decision


def _log_sample(db_path: Path, event_id: int, escalate: bool = False) -> int:
    gate_dec = "NEEDS_HUMAN_APPROVAL" if escalate else "AUTO_EXECUTE"
    action = "ISOLATE_FLOW" if escalate else "NO_ACTION"
    risk_score = 1.0 if escalate else 0.0
    risk_level = "HIGH" if escalate else "NONE"
    tier = "ACT" if escalate else "OBSERVE"
    return log_decision(
        event={"event_id": event_id, "label": "SSH-Patator" if escalate else "BENIGN"},
        detection_result={"prediction": "THREAT" if escalate else "BENIGN", "confidence": 1.0},
        action_proposal={"action": action},
        risk_result={"risk_score": risk_score, "risk_level": risk_level},
        gate_result={
            "autonomy_tier": tier,
            "gate_decision": gate_dec,
            "final_action": action,
            "gate_reason": "Test gate reason",
        },
        source_agent="NETWORK",
        db_path=db_path,
    )


def test_fresh_chain_verifies(tmp_path):
    db_path = tmp_path / "chain_fresh.db"
    init_db(db_path=db_path)

    r1 = _log_sample(db_path, 1001, escalate=False)
    r2 = _log_sample(db_path, 1002, escalate=True)
    assert record_human_decision(r2, "APPROVED", db_path=db_path) is True
    r3 = _log_sample(db_path, 1003, escalate=False)
    assert r1 < r2 < r3

    res = verify_chain(db_path=db_path)
    assert res["ok"] is True
    assert res["events"] == 4  # 3 DECISION + 1 HUMAN_DECISION
    assert res["first_bad_seq"] is None
    assert res["reason"] is None

    head = get_chain_head(db_path=db_path)
    assert head["events"] == 4
    assert head["head_hash"] == res["head_hash"]
    assert head["ts"] is not None


def test_edit_audit_log_field_fails_at_right_row(tmp_path):
    db_path = tmp_path / "chain_edit.db"
    init_db(db_path=db_path)

    _log_sample(db_path, 2001, escalate=False)
    row2 = _log_sample(db_path, 2002, escalate=True)
    _log_sample(db_path, 2003, escalate=False)

    with get_connection(db_path) as conn:
        conn.execute("UPDATE audit_log SET risk_score = 0.01 WHERE id = ?", (row2,))
        conn.commit()

    res = verify_chain(db_path=db_path)
    assert res["ok"] is False
    assert res["first_bad_seq"] == 2
    assert "risk_score" in res["reason"]


def test_delete_middle_event_fails(tmp_path):
    db_path = tmp_path / "chain_delete.db"
    init_db(db_path=db_path)

    _log_sample(db_path, 3001, escalate=False)
    _log_sample(db_path, 3002, escalate=False)
    _log_sample(db_path, 3003, escalate=False)

    with get_connection(db_path) as conn:
        conn.execute("DELETE FROM audit_chain WHERE seq = 2")
        conn.commit()

    res = verify_chain(db_path=db_path)
    assert res["ok"] is False
    assert res["first_bad_seq"] == 3


def test_swap_two_events_fails(tmp_path):
    db_path = tmp_path / "chain_swap.db"
    init_db(db_path=db_path)

    _log_sample(db_path, 4001, escalate=False)
    _log_sample(db_path, 4002, escalate=True)
    _log_sample(db_path, 4003, escalate=False)

    with get_connection(db_path) as conn:
        r1 = conn.execute("SELECT ts, event_type, ref_id, payload, prev_hash, hash FROM audit_chain WHERE seq = 1").fetchone()
        r2 = conn.execute("SELECT ts, event_type, ref_id, payload, prev_hash, hash FROM audit_chain WHERE seq = 2").fetchone()
        conn.execute(
            "UPDATE audit_chain SET ts=?, event_type=?, ref_id=?, payload=?, prev_hash=?, hash=? WHERE seq = 1",
            r2,
        )
        conn.execute(
            "UPDATE audit_chain SET ts=?, event_type=?, ref_id=?, payload=?, prev_hash=?, hash=? WHERE seq = 2",
            r1,
        )
        conn.commit()

    res = verify_chain(db_path=db_path)
    assert res["ok"] is False
    assert res["first_bad_seq"] == 1


def test_audit_log_row_without_chain_event_fails(tmp_path):
    db_path = tmp_path / "chain_orphan.db"
    init_db(db_path=db_path)
    _log_sample(db_path, 5001, escalate=False)

    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO audit_log (event_id, timestamp, gate_decision, final_action)
            VALUES (9999, '2026-01-01T00:00:00+00:00', 'AUTO_EXECUTE', 'NO_ACTION')
            """
        )
        conn.commit()

    res = verify_chain(db_path=db_path)
    assert res["ok"] is False
    assert "no DECISION/LEGACY_IMPORT chain event" in res["reason"]


def test_backfill_idempotent(tmp_path):
    db_path = tmp_path / "chain_backfill.db"
    init_db(db_path=db_path)

    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO audit_log (event_id, timestamp, gate_decision, final_action, source_agent)
            VALUES (6001, '2026-01-01T00:00:00+00:00', 'AUTO_EXECUTE', 'NO_ACTION', 'NETWORK')
            """
        )
        conn.execute(
            """
            INSERT INTO audit_log (event_id, timestamp, gate_decision, final_action, source_agent, human_decision)
            VALUES (6002, '2026-01-01T00:01:00+00:00', 'NEEDS_HUMAN_APPROVAL', 'ISOLATE_FLOW', 'NETWORK', 'PENDING')
            """
        )
        conn.commit()

    assert backfill_chain(db_path=db_path) == 2
    assert backfill_chain(db_path=db_path) == 0

    res = verify_chain(db_path=db_path)
    assert res["ok"] is True
    assert res["events"] == 2


def test_concurrent_inserts_2_threads_x_100(tmp_path):
    db_path = tmp_path / "chain_concurrent.db"
    init_db(db_path=db_path)

    errors = []

    def worker(offset: int) -> None:
        try:
            for i in range(100):
                _log_sample(db_path, offset + i, escalate=(i % 5 == 0))
        except Exception as exc:
            errors.append(exc)

    t1 = threading.Thread(target=worker, args=(10000,))
    t2 = threading.Thread(target=worker, args=(20000,))
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    assert not errors, f"Concurrent insert errors: {errors}"
    res = verify_chain(db_path=db_path)
    assert res["ok"] is True
    assert res["events"] == 200

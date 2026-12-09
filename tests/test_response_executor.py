"""Tests for Phase 1D simulated response executor, outcome monitor, and audit chain integration."""

from pathlib import Path
import sys
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from modules.audit_chain import verify_chain
from modules.audit_log import get_connection, init_db, log_decision, record_human_decision
from modules.response_executor import (
    approve_and_execute,
    execute_action,
    get_outcome_metrics,
    monitor_outcome,
)
from modules.sim_environment import get_sim_state, reset_sim_state


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    monkeypatch.setenv("DISABLE_LLM", "1")


def _seed_row(
    db_path: Path,
    event_id: int,
    source_agent: str,
    true_label: str,
    action: str,
    tier: str,
    target: str,
) -> int:
    is_obs = tier == "OBSERVE"
    return log_decision(
        event={"event_id": event_id, "label": true_label},
        detection_result={"prediction": "BENIGN" if is_obs else "THREAT", "confidence": 0.85},
        action_proposal={"action": action, "target": target},
        risk_result={"risk_score": 0.0 if is_obs else (0.45 if tier == "ASSIST" else 0.9), "risk_level": "NONE" if is_obs else "MEDIUM"},
        gate_result={
            "autonomy_tier": tier,
            "gate_decision": "AUTO_EXECUTE" if is_obs else "NEEDS_HUMAN_APPROVAL",
            "final_action": "NO_ACTION" if is_obs else action,
            "gate_reason": "Test",
        },
        source_agent=source_agent,
        db_path=db_path,
    )


def test_approved_assist_executes_once_idempotent(tmp_path):
    db_path = tmp_path / "exec_once.db"
    init_db(db_path=db_path)

    rid = _seed_row(db_path, 1, "IAM", "BRUTE_FORCE_LOGIN", "FLAG_FOR_REVIEW", "ASSIST", "alice@PC-0010")
    assert record_human_decision(rid, "APPROVED", db_path=db_path) is True  # old 3-arg signature

    res1 = execute_action(rid, executed_by="analyst_a", db_path=db_path)
    assert res1["executed"] is True
    assert res1["already_executed"] is False
    assert res1["simulated"] is True
    assert res1["entity_type"] == "WATCHLIST"
    assert res1["sim_state"] == "WATCHED"

    res2 = execute_action(rid, executed_by="analyst_a", db_path=db_path)
    assert res2["executed"] is True
    assert res2["already_executed"] is True

    with get_connection(db_path) as conn:
        cnt = conn.execute(
            "SELECT COUNT(*) FROM audit_chain WHERE event_type = 'EXECUTION' AND ref_id = ?",
            (rid,),
        ).fetchone()[0]
    assert cnt == 1
    assert len(get_sim_state(db_path=db_path)) == 1


def test_refusals_for_rejected_observe_and_unapproved(tmp_path):
    db_path = tmp_path / "exec_refuse.db"
    init_db(db_path=db_path)

    id_obs = _seed_row(db_path, 10, "NETWORK", "BENIGN", "NO_ACTION", "OBSERVE", "flow:10")
    id_pend = _seed_row(db_path, 11, "HOST", "PRIVILEGE_ESCALATION_ATTEMPT", "FLAG_FOR_REVIEW", "ASSIST", "PC-0005|whoami.exe")
    id_rej = _seed_row(db_path, 12, "HOST", "BENIGN", "TERMINATE_PROCESS", "ACT", "PC-0006|cmd.exe")
    assert record_human_decision(id_rej, "REJECTED", db_path=db_path, analyst_id="analyst_b") is True

    r_obs = execute_action(id_obs, db_path=db_path)
    r_pend = execute_action(id_pend, db_path=db_path)
    r_rej = execute_action(id_rej, db_path=db_path)

    assert r_obs["executed"] is False and r_obs["simulated"] is True
    assert r_pend["executed"] is False and r_pend["simulated"] is True
    assert r_rej["executed"] is False and r_rej["simulated"] is True
    assert get_sim_state(db_path=db_path) == []


def test_override_executes_override_and_invalid_raises(tmp_path):
    db_path = tmp_path / "exec_override.db"
    init_db(db_path=db_path)

    rid_host = _seed_row(db_path, 20, "HOST", "SUSPICIOUS_PROCESS_INJECTION", "TERMINATE_PROCESS", "ACT", "PC-0004|rundll32.exe")
    with pytest.raises(ValueError):
        record_human_decision(rid_host, "OVERRIDDEN", db_path=db_path, override_action="ISOLATE_FLOW")

    res = approve_and_execute(
        rid_host,
        "OVERRIDDEN",
        analyst_id="senior_analyst",
        note="Monitor first",
        override_action="FLAG_FOR_REVIEW",
        db_path=db_path,
    )
    assert res["decision_recorded"] is True
    assert res["execution"]["executed"] is True
    assert res["execution"]["effective_action"] == "FLAG_FOR_REVIEW"
    assert res["execution"]["entity_type"] == "WATCHLIST"
    assert res["execution"]["sim_state"] == "WATCHED"


def test_outcome_mapping_all_four_and_chain_verifies(tmp_path):
    db_path = tmp_path / "exec_outcomes.db"
    init_db(db_path=db_path)

    id_ct = _seed_row(db_path, 31, "NETWORK", "SSH-Patator", "ISOLATE_FLOW", "ACT", "flow:31")
    id_fp = _seed_row(db_path, 32, "HOST", "BENIGN", "TERMINATE_PROCESS", "ACT", "PC-0010|powershell.exe")
    id_mc = _seed_row(db_path, 33, "IAM", "PASS_THE_HASH", "RESET_CREDENTIALS", "ACT", "bob@PC-0012")
    id_cd = _seed_row(db_path, 34, "IAM", "BENIGN", "FLAG_FOR_REVIEW", "ASSIST", "carol@PC-0015")

    approve_and_execute(id_ct, "APPROVED", analyst_id="a1", db_path=db_path)
    approve_and_execute(id_fp, "APPROVED", analyst_id="a1", db_path=db_path)
    approve_and_execute(id_mc, "REJECTED", analyst_id="a2", db_path=db_path)
    approve_and_execute(id_cd, "REJECTED", analyst_id="a2", db_path=db_path)

    assert monitor_outcome(id_ct, db_path=db_path)["outcome"] == "CONTAINED_TRUE_THREAT"
    assert monitor_outcome(id_fp, db_path=db_path)["outcome"] == "FALSE_POSITIVE_DISRUPTION"
    assert monitor_outcome(id_mc, db_path=db_path)["outcome"] == "MISSED_CONTAINMENT"
    assert monitor_outcome(id_cd, db_path=db_path)["outcome"] == "CORRECTLY_DISMISSED"

    metrics = get_outcome_metrics(db_path=db_path)
    assert metrics["total_outcomes"] == 4
    assert metrics["executed_count"] == 2
    assert metrics["false_action_rate"] == 0.5
    assert metrics["analyst_accuracy"] == 0.5

    v = verify_chain(db_path=db_path)
    assert v["ok"] is True

    reset_sim_state(db_path=db_path)
    assert get_sim_state(db_path=db_path) == []

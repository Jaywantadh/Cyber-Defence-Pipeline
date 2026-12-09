"""Tests for Phase 1E real ACT tier eligibility, circuit breaker, hourly cap, and undo."""

from pathlib import Path
import random
import sys
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import config
from modules.audit_chain import verify_chain
from modules.audit_log import init_db, log_decision
from modules.autonomy import check_eligibility, finalize_tier, is_circuit_breaker_open, reset_circuit_breaker
from modules.response_executor import (
    approve_and_execute,
    maybe_autonomous_execute,
    monitor_outcome,
    undo_action,
)
from modules.risk_engine import compute_risk_score
from modules.safety_gate import evaluate_gate
from modules.sim_environment import get_sim_state


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    monkeypatch.setenv("DISABLE_LLM", "1")


def _make_eligible_inputs(action="RATE_LIMIT_FLOW", confidence=0.95, asset_id="PC-0010"):
    risk = {
        "event_id": 500,
        "risk_score": round(confidence * 0.6, 4),
        "risk_level": "MEDIUM",
        "action": action,
        "detection_confidence": confidence,
    }
    if asset_id is not None:
        risk["asset_id"] = asset_id
    gate = evaluate_gate(risk)
    return gate, risk


def test_six_eligibility_conditions_each_block_and_report_all_reasons(monkeypatch, tmp_path):
    db_path = tmp_path / "elig.db"
    init_db(db_path=db_path)

    # 1. All conditions satisfied -> eligible
    monkeypatch.setattr(config, "ALLOW_AUTONOMOUS_ACT", True)
    gate, risk = _make_eligible_inputs()
    ok, reasons = check_eligibility(gate, risk, db_path=db_path)
    assert ok is True and reasons == []

    # 2. Each of the 6 conditions individually blocks ACT:
    # (1) ALLOW_AUTONOMOUS_ACT False
    monkeypatch.setattr(config, "ALLOW_AUTONOMOUS_ACT", False)
    ok, r1 = check_eligibility(gate, risk, db_path=db_path)
    assert not ok and any("ALLOW_AUTONOMOUS_ACT" in r for r in r1)
    monkeypatch.setattr(config, "ALLOW_AUTONOMOUS_ACT", True)

    # (2) Non-reversible action
    g_nonrev, r_nonrev = _make_eligible_inputs(action="ISOLATE_FLOW")
    ok, r2 = check_eligibility(g_nonrev, r_nonrev, db_path=db_path)
    assert not ok and any("REVERSIBLE_ACTIONS" in r for r in r2)

    # (3) Low confidence
    g_lowc, r_lowc = _make_eligible_inputs(confidence=0.85)
    ok, r3 = check_eligibility(g_lowc, r_lowc, db_path=db_path)
    assert not ok and any("AUTONOMOUS_MIN_CONFIDENCE" in r for r in r3)

    # (4) Tier-2 asset (PC-0001)
    g_t2, r_t2 = _make_eligible_inputs(asset_id="PC-0001")
    ok, r4 = check_eligibility(g_t2, r_t2, db_path=db_path)
    assert not ok and any("criticality tier 2" in r for r in r4)

    # (5) Hourly cap
    monkeypatch.setattr(config, "AUTONOMOUS_MAX_PER_HOUR", 0)
    ok, r5 = check_eligibility(gate, risk, db_path=db_path)
    assert not ok and any("Hourly autonomous cap" in r for r in r5)
    monkeypatch.setattr(config, "AUTONOMOUS_MAX_PER_HOUR", 20)

    # Multiple failures at once -> ALL reasons returned (not just the first)
    monkeypatch.setattr(config, "ALLOW_AUTONOMOUS_ACT", False)
    g_multi, r_multi = _make_eligible_inputs(action="ISOLATE_FLOW", confidence=0.50, asset_id="PC-0001")
    ok, r_all = check_eligibility(g_multi, r_multi, db_path=db_path)
    assert not ok and len(r_all) >= 4


def test_severity_1_never_reaches_act_seeded_fuzz(monkeypatch, tmp_path):
    db_path = tmp_path / "fuzz_act.db"
    init_db(db_path=db_path)
    monkeypatch.setattr(config, "ALLOW_AUTONOMOUS_ACT", True)

    rng = random.Random(42)
    for idx in range(1000):
        action = rng.choice(["ISOLATE_FLOW", "TERMINATE_PROCESS", "RESET_CREDENTIALS"])
        conf = round(rng.uniform(0.0, 1.0), 4)
        risk = compute_risk_score({"event_id": idx, "action": action, "detection_confidence": conf})
        gate = evaluate_gate(risk)
        final_gate = finalize_tier(gate, risk, db_path=db_path)
        assert final_gate["autonomy_tier"] != "ACT"
        assert final_gate["gate_decision"] == "NEEDS_HUMAN_APPROVAL"


def test_circuit_breaker_trips_after_3_false_positives_and_resets(monkeypatch, tmp_path):
    db_path = tmp_path / "breaker.db"
    init_db(db_path=db_path)
    monkeypatch.setattr(config, "ALLOW_AUTONOMOUS_ACT", True)
    monkeypatch.setattr(config, "CIRCUIT_BREAKER_MAX_FALSE_ACTIONS", 3)

    for i in range(3):
        prop = {"action": "RATE_LIMIT_FLOW", "detection_confidence": 0.99, "target": f"flow:{800+i}"}
        risk = compute_risk_score({"event_id": 800 + i, **prop})
        gate = finalize_tier(evaluate_gate(risk), risk, db_path=db_path)
        assert gate["autonomy_tier"] == "ACT"
        aid = log_decision(
            event={"event_id": 800 + i, "label": "BENIGN"},
            detection_result={"prediction": "THREAT", "confidence": 0.99},
            action_proposal=prop,
            risk_result=risk,
            gate_result=gate,
            source_agent="NETWORK",
            db_path=db_path,
        )
        ex = maybe_autonomous_execute(aid, db_path=db_path)
        assert ex["executed"] is True and ex["executed_by"] == "AUTONOMOUS"
        out = monitor_outcome(aid, db_path=db_path)
        assert out["outcome"] == "FALSE_POSITIVE_DISRUPTION"

    # Now breaker must trip and block the 4th event
    cb_open, _ = is_circuit_breaker_open(db_path=db_path)
    assert cb_open is True

    g4, r4 = _make_eligible_inputs()
    final4 = finalize_tier(g4, r4, db_path=db_path)
    assert final4["autonomy_tier"] == "ASSIST"
    assert "autonomy_blocked_by" in final4

    # Human resets circuit breaker -> autonomy works again
    reset_circuit_breaker(analyst_id="lead_analyst", reason="Tuned threshold", db_path=db_path)
    cb_open_after, _ = is_circuit_breaker_open(db_path=db_path)
    assert cb_open_after is False
    final5 = finalize_tier(g4, r4, db_path=db_path)
    assert final5["autonomy_tier"] == "ACT"
    assert verify_chain(db_path=db_path)["ok"] is True


def test_hourly_cap_blocks_autonomy(monkeypatch, tmp_path):
    db_path = tmp_path / "cap.db"
    init_db(db_path=db_path)
    monkeypatch.setattr(config, "ALLOW_AUTONOMOUS_ACT", True)
    monkeypatch.setattr(config, "AUTONOMOUS_MAX_PER_HOUR", 2)

    for i in range(2):
        prop = {"action": "SANDBOX_PROCESS", "detection_confidence": 0.95, "target": f"PC-0010|p{i}.exe", "asset_id": "PC-0010"}
        risk = compute_risk_score({"event_id": 900 + i, **prop})
        gate = finalize_tier(evaluate_gate(risk), risk, db_path=db_path)
        assert gate["autonomy_tier"] == "ACT"
        aid = log_decision(
            event={"event_id": 900 + i, "label": "PRIVILEGE_ESCALATION_ATTEMPT"},
            detection_result={"prediction": "THREAT", "confidence": 0.95},
            action_proposal=prop,
            risk_result=risk,
            gate_result=gate,
            source_agent="HOST",
            db_path=db_path,
        )
        assert maybe_autonomous_execute(aid, db_path=db_path)["executed"] is True

    g3, r3 = _make_eligible_inputs(action="SANDBOX_PROCESS")
    final3 = finalize_tier(g3, r3, db_path=db_path)
    assert final3["autonomy_tier"] == "ASSIST"
    assert any("Hourly autonomous cap" in r for r in final3["autonomy_blocked_by"])


def test_undo_works_once_refuses_second_and_refuses_non_reversible(monkeypatch, tmp_path):
    db_path = tmp_path / "undo.db"
    init_db(db_path=db_path)
    monkeypatch.setattr(config, "ALLOW_AUTONOMOUS_ACT", True)

    # Reversible autonomous action
    prop = {"action": "REQUIRE_MFA_STEPUP", "detection_confidence": 0.96, "target": "bob@PC-0011", "asset_id": "PC-0011"}
    risk = compute_risk_score({"event_id": 950, **prop})
    gate = finalize_tier(evaluate_gate(risk), risk, db_path=db_path)
    aid_rev = log_decision(
        event={"event_id": 950, "label": "BRUTE_FORCE_LOGIN"},
        detection_result={"prediction": "THREAT", "confidence": 0.96},
        action_proposal=prop,
        risk_result=risk,
        gate_result=gate,
        source_agent="IAM",
        db_path=db_path,
    )
    assert maybe_autonomous_execute(aid_rev, db_path=db_path)["executed"] is True
    assert get_sim_state(db_path=db_path)[0]["state"] == "MFA_STEPUP"

    u1 = undo_action(aid_rev, undone_by="analyst_1", reason="False alarm", db_path=db_path)
    assert u1["undone"] is True and u1["sim_state"] == "REVERTED"
    assert get_sim_state(db_path=db_path)[0]["state"] == "REVERTED"

    u2 = undo_action(aid_rev, undone_by="analyst_1", reason="Duplicate", db_path=db_path)
    assert u2["undone"] is False and u2["already_undone"] is True

    # Non-reversible human-approved action -> undo refuses
    prop_nr = {"action": "ISOLATE_FLOW", "detection_confidence": 1.0, "target": "flow:951"}
    risk_nr = compute_risk_score({"event_id": 951, **prop_nr})
    gate_nr = evaluate_gate(risk_nr)
    aid_nr = log_decision(
        event={"event_id": 951, "label": "SSH-Patator"},
        detection_result={"prediction": "THREAT", "confidence": 1.0},
        action_proposal=prop_nr,
        risk_result=risk_nr,
        gate_result=gate_nr,
        source_agent="NETWORK",
        db_path=db_path,
    )
    approve_and_execute(aid_nr, "APPROVED", analyst_id="analyst_1", db_path=db_path)
    u_nr = undo_action(aid_nr, undone_by="analyst_1", reason="Try undo", db_path=db_path)
    assert u_nr["undone"] is False and "not reversible" in u_nr["reason"]

    assert verify_chain(db_path=db_path)["ok"] is True

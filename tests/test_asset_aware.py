"""Unit and invariant tests for Phase 1C asset-aware risk scoring."""

from pathlib import Path
import sys
import joblib
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import config
from modules.asset_inventory import get_asset
from modules.audit_chain import verify_chain
from modules.audit_log import get_connection, init_db, log_decision
from modules.guardrails import check_groundedness
from modules.host_agent import propose_action as host_propose_action
from modules.host_dataset_generator import generate_host_events
from modules.host_detection import detect as host_detect
from modules.iam_agent import propose_action as iam_propose_action
from modules.iam_dataset_generator import generate_iam_events
from modules.iam_detection import detect as iam_detect
from modules.llm_reasoning import build_incident_prompt
from modules.risk_engine import compute_risk_score
from modules.safety_gate import evaluate_gate


def test_factor_math_three_hand_computed_cases(monkeypatch):
    monkeypatch.setattr(config, "ASSET_AWARE_RISK", True)
    monkeypatch.setattr(config, "CRITICALITY_WEIGHT", 0.15)
    monkeypatch.setattr(config, "BLAST_WEIGHT", 0.15)

    for asset_id in ("PC-0001", "PC-0003", "PC-0010"):
        asset = get_asset(asset_id)
        assert asset is not None
        expected_factor = round(1.0 + 0.15 * asset["criticality_tier"] + 0.15 * asset["blast_radius_norm"], 4)
        expected_risk = round(min(1.0, 0.8 * 0.5 * expected_factor), 4)

        res = compute_risk_score({
            "event_id": 1,
            "action": "FLAG_FOR_REVIEW",
            "detection_confidence": 0.8,
            "asset_id": asset_id,
        })
        assert res["risk_score"] == expected_risk
        assert res["asset_context"]["asset_id"] == asset_id
        assert res["asset_context"]["role"] == asset["role"]
        assert res["asset_context"]["criticality_tier"] == asset["criticality_tier"]
        assert res["asset_context"]["factor"] == expected_factor


def test_clamp_at_one(monkeypatch):
    monkeypatch.setattr(config, "ASSET_AWARE_RISK", True)
    res = compute_risk_score({
        "event_id": 2,
        "action": "ISOLATE_FLOW",
        "detection_confidence": 0.95,
        "asset_id": "PC-0001",
    })
    assert res["risk_score"] == 1.0
    assert res["risk_level"] == "HIGH"


def test_no_asset_uses_factor_one(monkeypatch):
    monkeypatch.setattr(config, "ASSET_AWARE_RISK", True)
    res = compute_risk_score({
        "event_id": 3,
        "action": "FLAG_FOR_REVIEW",
        "detection_confidence": 0.8,
    })
    assert res["risk_score"] == 0.4
    assert "asset_context" not in res


def test_unknown_asset_defaults_tier1_blast05(monkeypatch, capsys):
    monkeypatch.setattr(config, "ASSET_AWARE_RISK", True)
    res = compute_risk_score({
        "event_id": 4,
        "action": "FLAG_FOR_REVIEW",
        "detection_confidence": 0.8,
        "asset_id": "PC-9999",
    })
    captured = capsys.readouterr()
    assert "Warning: Unknown asset_id 'PC-9999'" in captured.out
    assert res["asset_context"]["criticality_tier"] == 1
    assert res["asset_context"]["blast_radius"] == 0.5
    assert res["asset_context"]["factor"] == 1.225
    assert res["risk_score"] == round(0.8 * 0.5 * 1.225, 4)


def test_audit_log_and_llm_prompt_asset_context(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "ASSET_AWARE_RISK", True)
    db_path = tmp_path / "asset_audit.db"
    init_db(db_path=db_path)

    risk = compute_risk_score({
        "event_id": 55,
        "action": "TERMINATE_PROCESS",
        "detection_confidence": 0.9,
        "asset_id": "PC-0001",
    })
    gate = evaluate_gate(risk)
    gate["risk_score"] = risk["risk_score"]
    gate["risk_level"] = risk["risk_level"]
    gate["asset_context"] = risk["asset_context"]
    gate["source_agent"] = "HOST"

    prompt = build_incident_prompt(gate)
    assert "DOMAIN_CONTROLLER" in prompt
    assert "Criticality Tier: 2" in prompt

    grounded = check_groundedness("Asset PC-0001 has role DOMAIN_CONTROLLER and tier 2.", gate)
    assert grounded["grounded"] is True

    row_id = log_decision(
        event={"event_id": 55, "label": "SUSPICIOUS_PROCESS_INJECTION"},
        detection_result={"prediction": "THREAT", "confidence": 0.9},
        action_proposal={"action": "TERMINATE_PROCESS", "asset_id": "PC-0001"},
        risk_result=risk,
        gate_result=gate,
        source_agent="HOST",
        db_path=db_path,
    )
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT asset_id, asset_factor FROM audit_log WHERE id = ?", (row_id,)).fetchone()
    assert row[0] == "PC-0001"
    assert row[1] == risk["asset_context"]["factor"]
    assert verify_chain(db_path=db_path)["ok"] is True


def test_invariant_asset_aware_never_less_cautious(monkeypatch):
    """Invariant: OBSERVE < ASSIST < ACT never decreases when ASSET_AWARE_RISK=True."""
    tier_rank = {"OBSERVE": 0, "ASSIST": 1, "ACT": 2}

    host_model = joblib.load(PROJECT_ROOT / "models" / "host_detector.pkl")
    host_cols = list(host_model.feature_names_in_)
    host_events = generate_host_events(n_events=1000, attack_ratio=0.03, random_state=42).to_dict(orient="records")

    iam_model = joblib.load(PROJECT_ROOT / "models" / "iam_detector.pkl")
    iam_cols = list(iam_model.feature_names_in_)
    iam_events = generate_iam_events(n_events=1000, attack_ratio=0.03, random_state=42).to_dict(orient="records")

    for events, det_fn, prop_fn, cols, model in (
        (host_events, host_detect, host_propose_action, host_cols, host_model),
        (iam_events, iam_detect, iam_propose_action, iam_cols, iam_model),
    ):
        for ev in events:
            det = det_fn(model, cols, ev)
            act = prop_fn(det, ev)

            monkeypatch.setattr(config, "ASSET_AWARE_RISK", False)
            g_off = evaluate_gate(compute_risk_score(act))

            monkeypatch.setattr(config, "ASSET_AWARE_RISK", True)
            g_on = evaluate_gate(compute_risk_score(act))

            assert tier_rank[g_on["autonomy_tier"]] >= tier_rank[g_off["autonomy_tier"]]

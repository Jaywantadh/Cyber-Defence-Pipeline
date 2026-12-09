"""Tests for PHASE 2A: pipeline_core, infer_attack_hint, correlator, triage, and no-leak differential."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

import joblib
import numpy as np
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from modules.audit_chain import verify_chain
from modules.audit_log import init_db
from modules.correlator import CORRELATION_WINDOW_MINUTES, correlate_event, get_incident
from modules.dataset_loader import load_raw_data
from modules.explainability import INFERRED_BASIS, infer_attack_hint
from modules.host_dataset_generator import generate_host_events
from modules.iam_dataset_generator import generate_iam_events
from modules.ingestion import normalize_events
from modules.pipeline_core import process_event
from modules.triage import compute_priority, group_key, rank_triage_queue


def _load_models():
    nm = joblib.load(PROJECT_ROOT / "models" / "threat_detector.pkl")
    hm = joblib.load(PROJECT_ROOT / "models" / "host_detector.pkl")
    im = joblib.load(PROJECT_ROOT / "models" / "iam_detector.pkl")
    return {
        "NETWORK": nm,
        "HOST": (hm, list(hm.feature_names_in_)),
        "IAM": (im, list(im.feature_names_in_)),
    }


def _sample_network_event(models):
    nm = models["NETWORK"]
    feats = {col: 0.0 for col in nm.feature_names_in_ if col != "Destination Port"}
    feats["Flow Packets/s"] = 50000.0
    return {"event_id": 1001, "features": feats, "label": "BENIGN"}


def test_process_event_output_shape_and_no_llm(monkeypatch, tmp_path):
    monkeypatch.delenv("DISABLE_LLM", raising=False)
    monkeypatch.setenv("NOTIFICATIONS_DISABLED", "1")
    db_path = tmp_path / "p2a_shape.db"
    init_db(db_path)
    models = _load_models()

    ev = {
        "event_id": 5001,
        "computer": "PC-0004",
        "process_name": "rundll32.exe",
        "parent_process": "explorer.exe",
        "label": "SUSPICIOUS_PROCESS_INJECTION",
    }
    res = process_event("HOST", ev, models=models, db_path=db_path, source="unit_test")

    expected_keys = {
        "domain",
        "source_agent",
        "source",
        "event_id",
        "true_label",
        "campaign_id",
        "campaign_stage",
        "detection",
        "proposal",
        "risk",
        "gate",
        "attack_hint",
        "explainability",
        "red_team",
        "counterfactual",
        "audit_id",
        "execution",
        "incident",
    }
    assert expected_keys.issubset(res.keys())
    assert res["domain"] == "HOST"
    assert isinstance(res["audit_id"], int) and res["audit_id"] > 0
    assert res["counterfactual"]["llm_narrative"] is None
    assert res["attack_hint"]["basis"] == INFERRED_BASIS
    assert res["attack_hint"]["label"] == "SUSPICIOUS_PROCESS_INJECTION"
    assert res["incident"] is not None
    assert verify_chain(db_path)["ok"] is True


def test_process_event_value_error_cases(tmp_path):
    db_path = tmp_path / "p2a_valerr.db"
    init_db(db_path)
    models = _load_models()

    with pytest.raises(ValueError, match="Unsupported domain"):
        process_event("CLOUD", {"event_id": 1}, models=models, db_path=db_path)

    with pytest.raises(ValueError, match="dictionary"):
        process_event("HOST", "not-a-dict", models=models, db_path=db_path)  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="event_id"):
        process_event("HOST", {"process_name": "cmd.exe", "parent_process": "explorer.exe"}, models=models, db_path=db_path)

    with pytest.raises(ValueError, match="process_name"):
        process_event("HOST", {"event_id": 1, "parent_process": "explorer.exe"}, models=models, db_path=db_path)

    with pytest.raises(ValueError, match="parent_process"):
        process_event("HOST", {"event_id": 1, "process_name": "cmd.exe"}, models=models, db_path=db_path)

    with pytest.raises(ValueError, match="auth_type"):
        process_event("IAM", {"event_id": 1, "logon_type": "Network", "auth_result": "FAILURE"}, models=models, db_path=db_path)

    with pytest.raises(ValueError, match="features"):
        process_event("NETWORK", {"event_id": 1}, models=models, db_path=db_path)

    net_ev = _sample_network_event(models)
    first_feat = next(iter(net_ev["features"]))
    del net_ev["features"][first_feat]
    with pytest.raises(ValueError, match=first_feat):
        process_event("NETWORK", net_ev, models=models, db_path=db_path)


def test_infer_attack_hint_rules():
    assert infer_attack_hint("HOST", {"process_name": "cmd.exe"}, {"action": "NO_ACTION"}) == {
        "label": None,
        "basis": INFERRED_BASIS,
    }
    assert infer_attack_hint("NETWORK", {}, {"action": "ISOLATE_FLOW"}) == {
        "label": "BRUTE_FORCE_LOGIN",
        "basis": INFERRED_BASIS,
    }
    assert infer_attack_hint("HOST", {"process_name": "whoami.exe"}, {"action": "FLAG_FOR_REVIEW"})["label"] == "PRIVILEGE_ESCALATION_ATTEMPT"
    assert infer_attack_hint("HOST", {"process_name": "net.exe"}, {"action": "FLAG_FOR_REVIEW"})["label"] == "PRIVILEGE_ESCALATION_ATTEMPT"
    assert infer_attack_hint("HOST", {"process_name": "rundll32.exe"}, {"action": "TERMINATE_PROCESS"})["label"] == "SUSPICIOUS_PROCESS_INJECTION"
    assert infer_attack_hint(
        "IAM",
        {"auth_result": "SUCCESS", "auth_type": "NTLM", "logon_type": "Network"},
        {"action": "RESET_CREDENTIALS"},
    )["label"] == "PASS_THE_HASH"
    assert infer_attack_hint(
        "IAM",
        {"auth_result": "FAILURE", "auth_type": "Kerberos", "logon_type": "Interactive"},
        {"action": "FLAG_FOR_REVIEW"},
    )["label"] == "BRUTE_FORCE_LOGIN"
    assert infer_attack_hint(
        "IAM",
        {"auth_result": "SUCCESS", "auth_type": "Kerberos", "logon_type": "Interactive"},
        {"action": "FLAG_FOR_REVIEW"},
    )["label"] is None


def test_correlator_window_campaign_network_and_conflict(monkeypatch, tmp_path):
    monkeypatch.setenv("NOTIFICATIONS_DISABLED", "1")
    db_path = tmp_path / "p2a_corr.db"
    init_db(db_path)
    models = _load_models()

    # 1. Same computer inside window (HOST then IAM) -> same incident + resolve_conflict
    host_ev = {
        "event_id": 101,
        "computer": "PC-0004",
        "process_name": "rundll32.exe",
        "parent_process": "explorer.exe",
    }
    iam_ev = {
        "event_id": 102,
        "target_computer": "PC-0004",
        "user": "jdoe",
        "auth_type": "NTLM",
        "logon_type": "Network",
        "auth_result": "SUCCESS",
    }
    r1 = process_event("HOST", host_ev, models=models, db_path=db_path)
    r2 = process_event("IAM", iam_ev, models=models, db_path=db_path)
    assert r1["incident"] is not None
    assert r2["incident"] is not None
    assert r1["incident"]["incident_id"] == r2["incident"]["incident_id"]
    assert r2["incident"]["combined_decision"] == "NEEDS_HUMAN_APPROVAL"
    assert r2["incident"]["execution_order"] is not None
    assert len(r2["incident"]["audit_ids"]) == 2

    # 2. Same computer outside 10-minute window -> new incident
    later_ts = (datetime.now(timezone.utc) + timedelta(minutes=CORRELATION_WINDOW_MINUTES + 5)).isoformat()
    inc_outside = correlate_event(
        audit_id=r1["audit_id"],
        domain="HOST",
        event=host_ev,
        gate_result=r1["gate"],
        db_path=db_path,
        timestamp=later_ts,
    )
    assert inc_outside is not None
    assert inc_outside["incident_id"] != r1["incident"]["incident_id"]

    # 3. Campaign grouping & NETWORK joining only via campaign_id
    net_ev = _sample_network_event(models)
    net_gate = {"final_action": "ISOLATE_FLOW", "gate_decision": "NEEDS_HUMAN_APPROVAL"}
    assert correlate_event(audit_id=r1["audit_id"], domain="NETWORK", event=net_ev, gate_result=net_gate, db_path=db_path) is None

    inc_camp_1 = correlate_event(
        audit_id=r1["audit_id"],
        domain="NETWORK",
        event=net_ev,
        gate_result=net_gate,
        campaign_id="CAMP-XYZ",
        db_path=db_path,
    )
    inc_camp_2 = correlate_event(
        audit_id=r2["audit_id"],
        domain="IAM",
        event=iam_ev,
        gate_result=r2["gate"],
        campaign_id="CAMP-XYZ",
        db_path=db_path,
    )
    assert inc_camp_1 is not None and inc_camp_2 is not None
    assert inc_camp_1["incident_id"] == inc_camp_2["incident_id"]
    fetched = get_incident(inc_camp_2["incident_id"], db_path=db_path)
    assert fetched is not None and fetched["campaign_id"] == "CAMP-XYZ"

    # 4. NO_ACTION never joins
    assert correlate_event(
        audit_id=r1["audit_id"],
        domain="HOST",
        event=host_ev,
        gate_result={"final_action": "NO_ACTION"},
        db_path=db_path,
    ) is None

    # 5. Chain stays valid
    assert verify_chain(db_path)["ok"] is True


def test_triage_priority_hand_computed_and_ties():
    now = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)
    # Row A: 50*0.8 + 15*2 + 10*0.5 + 10*1 + min(30,60)/6 = 40 + 30 + 5 + 10 + 5 = 90.0
    row_a = {
        "id": 1,
        "risk_score": 0.8,
        "asset_tier": 2,
        "blast_radius": 0.5,
        "risk_level": "HIGH",
        "age_minutes": 30,
        "target_entity": "PC-0004|cmd.exe",
    }
    # Row B: same exact score (90.0), but older (age=30 vs timestamp) -> test tie-breaking older-first
    row_b_older = {
        "id": 2,
        "risk_score": 0.8,
        "asset_tier": 2,
        "blast_radius": 0.5,
        "risk_level": "HIGH",
        "age_minutes": 30,
        "campaign_id": "CAMP-1",
    }
    # Row C: 50*0.8 + 15*2 + 10*0.5 + 10*1 + min(120,60)/6 = 40 + 30 + 5 + 10 + 10 = 95.0 (age capped at 60)
    row_c = {
        "id": 3,
        "risk_score": 0.8,
        "asset_tier": 2,
        "blast_radius": 0.5,
        "risk_level": "HIGH",
        "age_minutes": 120,
        "target_entity": "jdoe@PC-0009",
    }
    assert compute_priority(row_a, now=now) == 90.0
    assert compute_priority(row_c, now=now) == 95.0
    assert group_key(row_a) == "computer:PC-0004"
    assert group_key(row_b_older) == "campaign:CAMP-1"
    assert group_key(row_c) == "computer:PC-0009"

    # Tie-breaker: equal priority, older timestamp wins
    tie_newer = {
        "id": 10,
        "risk_score": 0.5,
        "asset_tier": 0,
        "blast_radius": 0.0,
        "risk_level": "MEDIUM",
        "timestamp": (now - timedelta(minutes=12)).isoformat(),
    }
    tie_older = {
        "id": 11,
        "risk_score": 0.5,
        "asset_tier": 0,
        "blast_radius": 0.0,
        "risk_level": "MEDIUM",
        "timestamp": (now - timedelta(minutes=24)).isoformat(),
    }
    ranked = rank_triage_queue([row_a, row_c, tie_newer, tie_older], now=now)
    assert [r["id"] for r in ranked] == [3, 1, 11, 10]


def test_no_leak_differential_fast_host_iam(monkeypatch, tmp_path):
    monkeypatch.setenv("NOTIFICATIONS_DISABLED", "1")
    db1 = tmp_path / "leak1.db"
    db2 = tmp_path / "leak2.db"
    init_db(db1)
    init_db(db2)
    models = _load_models()

    host_batch = generate_host_events(200, 0.05, 42).to_dict(orient="records")
    iam_batch = generate_iam_events(200, 0.05, 42).to_dict(orient="records")

    for domain, batch in [("HOST", host_batch), ("IAM", iam_batch)]:
        for ev in batch:
            ev_clean = {k: v for k, v in ev.items() if k not in ("label", "is_malicious", "true_label")}
            r1 = process_event(domain, ev, models=models, db_path=db1)
            r2 = process_event(domain, ev_clean, models=models, db_path=db2)
            assert r1["proposal"]["action"] == r2["proposal"]["action"]
            assert r1["risk"]["risk_score"] == r2["risk"]["risk_score"]
            assert r1["gate"]["autonomy_tier"] == r2["gate"]["autonomy_tier"]


@pytest.mark.slow
def test_no_leak_differential_full_1000_per_domain(monkeypatch, tmp_path):
    monkeypatch.setenv("NOTIFICATIONS_DISABLED", "1")
    db1 = tmp_path / "full_leak1.db"
    db2 = tmp_path / "full_leak2.db"
    init_db(db1)
    init_db(db2)
    models = _load_models()

    net_all = normalize_events(load_raw_data(PROJECT_ROOT / "data" / "raw" / "Tuesday-WorkingHours.pcap_ISCX.csv"))
    rng = np.random.default_rng(42)
    net_atk = [e for e in net_all if e["label"] != "BENIGN"]
    net_ben = [e for e in net_all if e["label"] == "BENIGN"]
    net_batch = [net_atk[i] for i in rng.choice(len(net_atk), 30, replace=False)] + [
        net_ben[i] for i in rng.choice(len(net_ben), 970, replace=False)
    ]
    host_batch = generate_host_events(1000, 0.03, 42).to_dict(orient="records")
    iam_batch = generate_iam_events(1000, 0.03, 42).to_dict(orient="records")

    for domain, batch in [("NETWORK", net_batch), ("HOST", host_batch), ("IAM", iam_batch)]:
        for ev in batch:
            ev_clean = {k: v for k, v in ev.items() if k not in ("label", "is_malicious", "true_label")}
            r1 = process_event(domain, ev, models=models, db_path=db1)
            r2 = process_event(domain, ev_clean, models=models, db_path=db2)
            assert r1["proposal"]["action"] == r2["proposal"]["action"]
            assert r1["risk"]["risk_score"] == r2["risk"]["risk_score"]
            assert r1["gate"]["autonomy_tier"] == r2["gate"]["autonomy_tier"]


def test_no_leak_differential_advisory_and_prompts_300(monkeypatch):
    import json
    from modules.detection import detect as net_det
    from modules.explainability import build_explainability_report
    from modules.host_agent import propose_action as host_prop
    from modules.host_detection import detect as host_det
    from modules.iam_agent import propose_action as iam_prop
    from modules.iam_detection import detect as iam_det
    from modules.llm_reasoning import build_incident_prompt
    from modules.network_agent import propose_action as net_prop
    from modules.red_team import _build_sanitized_evidence, counterfactual, heuristic_challenge
    from modules.risk_engine import compute_risk_score
    from modules.safety_gate import evaluate_gate

    monkeypatch.setenv("DISABLE_LLM", "1")
    models = _load_models()
    nm = models["NETWORK"]
    hm, hc = models["HOST"]
    im, ic = models["IAM"]
    nm.n_jobs = 1
    hm.n_jobs = 1
    im.n_jobs = 1

    rng = np.random.default_rng(77)
    base_feats = {c: 0.0 for c in nm.feature_names_in_ if c != "Destination Port"}
    net_batch = []
    for idx in range(300):
        f = dict(base_feats)
        f["Flow Packets/s"] = float(rng.uniform(10.0, 200000.0))
        net_batch.append({"event_id": idx + 1, "features": f, "label": "BENIGN" if idx % 5 else "BruteForce"})
    host_batch = generate_host_events(300, 0.10, 77).to_dict(orient="records")
    iam_batch = generate_iam_events(300, 0.10, 77).to_dict(orient="records")

    for domain, model, cols, batch, det_fn, prop_fn in [
        ("NETWORK", nm, list(nm.feature_names_in_), net_batch, lambda e: net_det(nm, e), net_prop),
        ("HOST", hm, hc, host_batch, lambda e: host_det(hm, hc, e), host_prop),
        ("IAM", im, ic, iam_batch, lambda e: iam_det(im, ic, e), iam_prop),
    ]:
        for ev in batch:
            ev_clean = {k: v for k, v in ev.items() if k not in ("label", "is_malicious", "true_label")}
            d1 = det_fn(ev)
            p1 = prop_fn(d1, ev)
            r1 = compute_risk_score(p1)
            g1 = evaluate_gate(r1)
            d2 = det_fn(ev_clean)
            p2 = prop_fn(d2, ev_clean)
            r2 = compute_risk_score(p2)
            g2 = evaluate_gate(r2)

            hint1 = infer_attack_hint(domain, ev, p1)
            hint2 = infer_attack_hint(domain, ev_clean, p2)
            exp1 = build_explainability_report(d1, ev, model, cols, label=hint1["label"], action=g1.get("final_action"))
            exp2 = build_explainability_report(d2, ev_clean, model, cols, label=hint2["label"], action=g2.get("final_action"))
            assert json.dumps(exp1, sort_keys=True) == json.dumps(exp2, sort_keys=True)

            rt1 = heuristic_challenge(domain, ev, d1, p1, r1)
            rt2 = heuristic_challenge(domain, ev_clean, d2, p2, r2)
            assert json.dumps(rt1, sort_keys=True) == json.dumps(rt2, sort_keys=True)

            cf1 = counterfactual(domain, ev, d1, p1, r1, allow_llm=False)
            cf2 = counterfactual(domain, ev_clean, d2, p2, r2, allow_llm=False)
            assert json.dumps(cf1, sort_keys=True) == json.dumps(cf2, sort_keys=True)

            ev_str1, _ = _build_sanitized_evidence(domain, ev, d1, p1, r1)
            ev_str2, _ = _build_sanitized_evidence(domain, ev_clean, d2, p2, r2)
            assert ev_str1 == ev_str2

            gate_in1 = {**g1, "source_agent": domain, "risk_score": r1.get("risk_score"), "true_label": ev.get("label")}
            gate_in2 = {**g2, "source_agent": domain, "risk_score": r2.get("risk_score")}
            for k in ("process_name", "parent_process", "auth_type", "logon_type", "auth_result"):
                if k in ev:
                    gate_in1[k] = ev[k]
                    gate_in2[k] = ev_clean[k]
            assert build_incident_prompt(gate_in1) == build_incident_prompt(gate_in2)


def test_static_no_ground_truth_reads_outside_allowlist():
    import ast

    # Allowlisted (rel_path, enclosing_func_or_scope) pairs:
    # training prep, evaluation/outcome code, audit_log storage, dataset generators, __main__ demos
    ALLOWLIST = {
        ("modules/detection.py", "prepare_training_data"),
        ("modules/host_detection.py", "prepare_training_data"),
        ("modules/iam_detection.py", "prepare_training_data"),
        ("modules/red_team.py", "_load_host_benign_priors"),
        ("modules/red_team.py", "_load_iam_benign_priors"),
        ("modules/pipeline_core.py", "process_event"),  # stored only in return dict['true_label']
    }
    TARGET_MODULES = [
        "modules/detection.py",
        "modules/host_detection.py",
        "modules/iam_detection.py",
        "modules/network_agent.py",
        "modules/host_agent.py",
        "modules/iam_agent.py",
        "modules/risk_engine.py",
        "modules/safety_gate.py",
        "modules/autonomy.py",
        "modules/red_team.py",
        "modules/explainability.py",
        "modules/llm_reasoning.py",
        "modules/pipeline_core.py",
        "modules/correlator.py",
        "modules/triage.py",
    ]
    FORBIDDEN_STRS = {"label", "true_label", "is_malicious"}
    violations = []

    for rel in TARGET_MODULES:
        src = (PROJECT_ROOT / rel).read_text(encoding="utf-8")
        tree = ast.parse(src, filename=rel)

        class _Visitor(ast.NodeVisitor):
            def __init__(self):
                self.func_stack = []

            def visit_FunctionDef(self, node):
                self.func_stack.append(node.name)
                self.generic_visit(node)
                self.func_stack.pop()

            def visit_If(self, node):
                # Skip `if __name__ == "__main__":` demo blocks
                if (
                    isinstance(node.test, ast.Compare)
                    and isinstance(node.test.left, ast.Name)
                    and node.test.left.id == "__name__"
                ):
                    return
                self.generic_visit(node)

            def visit_Subscript(self, node):
                if isinstance(node.slice, ast.Constant) and node.slice.value in FORBIDDEN_STRS:
                    scope = self.func_stack[-1] if self.func_stack else "<module>"
                    if (rel, scope) not in ALLOWLIST:
                        violations.append(f"{rel}:{node.lineno} ({scope}) subscript [{node.slice.value!r}]")
                self.generic_visit(node)

            def visit_Call(self, node):
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "get"
                    and node.args
                    and isinstance(node.args[0], ast.Constant)
                    and node.args[0].value in FORBIDDEN_STRS
                ):
                    if isinstance(node.func.value, ast.Name) and node.func.value.id in ("hint", "attack_hint"):
                        self.generic_visit(node)
                        return
                    if (
                        isinstance(node.func.value, ast.Call)
                        and isinstance(node.func.value.func, ast.Name)
                        and node.func.value.func.id == "infer_attack_hint"
                    ):
                        self.generic_visit(node)
                        return
                    scope = self.func_stack[-1] if self.func_stack else "<module>"
                    if (rel, scope) not in ALLOWLIST:
                        violations.append(f"{rel}:{node.lineno} ({scope}) .get({node.args[0].value!r})")
                self.generic_visit(node)

        _Visitor().visit(tree)

    assert not violations, f"Disallowed ground-truth reads found: {violations}"


def test_correlator_cap_rollover_and_fake_clock_window(tmp_path):
    db_path = tmp_path / "p2a_cap.db"
    init_db(db_path)

    base_dt = datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)
    ev = {"event_id": 1, "computer": "PC-CAP-01"}
    gate = {"final_action": "TERMINATE_PROCESS", "gate_decision": "NEEDS_HUMAN_APPROVAL"}

    inc_ids = []
    for i in range(13):
        ts = (base_dt + timedelta(seconds=i * 10)).isoformat()
        res = correlate_event(
            audit_id=100 + i,
            domain="HOST",
            event=ev,
            gate_result=gate,
            db_path=db_path,
            timestamp=ts,
        )
        assert res is not None
        inc_ids.append(res)

    first_id = inc_ids[0]["incident_id"]
    assert all(r["incident_id"] == first_id for r in inc_ids[:12])
    assert len(inc_ids[11]["audit_ids"]) == 12

    # 13th actionable event rolls over into a new incident with `continues` -> first_id
    thirteenth = inc_ids[12]
    assert thirteenth["incident_id"] != first_id
    assert thirteenth["continues"] == first_id
    assert thirteenth["audit_ids"] == [112]

    # Fake clock beyond CORRELATION_WINDOW_MINUTES opens a fresh incident without `continues`
    expired_ts = (base_dt + timedelta(minutes=CORRELATION_WINDOW_MINUTES + 10)).isoformat()
    expired = correlate_event(
        audit_id=200,
        domain="HOST",
        event=ev,
        gate_result=gate,
        db_path=db_path,
        timestamp=expired_ts,
    )
    assert expired is not None
    assert expired["incident_id"] != thirteenth["incident_id"]
    assert expired["continues"] is None


@pytest.mark.slow
def test_evaluation_three_domain_baselines(monkeypatch):
    from modules.evaluation import run_false_action_rate_benchmark

    monkeypatch.setenv("NOTIFICATIONS_DISABLED", "1")
    res = run_false_action_rate_benchmark(n_events_per_domain=1000)
    assert res["network"]["dangerous_miss_count"] == 0
    assert res["host"]["dangerous_miss_count"] == 0
    assert res["iam"]["dangerous_miss_count"] == 2
    assert res["network"]["over_escalation_count"] == 0
    assert res["host"]["over_escalation_count"] == 146
    assert res["iam"]["over_escalation_count"] == 227

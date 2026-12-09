"""Tests for PHASE 2D Step B: Analytics API, SQL indexes, TTL cache, funnel conservation, and 100k-row p95."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import time

from fastapi.testclient import TestClient
import numpy as np
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from api.auth import reset_login_throttle
from api.main import create_app
from api.routers.analytics_router import AnalyticsCache
from api.settings import Settings
from modules.analytics import (
    get_analytics_assets_risk,
    get_analytics_attack_matrix,
    get_analytics_funnel,
    get_analytics_heatmap,
    get_analytics_outcomes,
    get_analytics_response_times,
    get_analytics_risk_distribution,
    get_analytics_summary,
    get_analytics_timeseries,
    record_simulator_annotation,
)
from modules.audit_chain import append_event, ensure_chain_table
from modules.audit_log import get_connection, init_db
from modules.correlator import ensure_incidents_table
from modules.sim_environment import ensure_sim_tables


@pytest.fixture()
def analytics_ctx(monkeypatch, tmp_path):
    monkeypatch.setenv("DISABLE_LLM", "1")
    monkeypatch.setenv("NOTIFICATIONS_DISABLED", "1")
    reset_login_throttle()
    db_path = tmp_path / "analytics.db"
    init_db(db_path)

    settings = Settings(
        db_path=str(db_path),
        models_dir=str(PROJECT_ROOT / "models"),
        gui_origin="http://localhost:5173",
        admin_username="admin",
        admin_password="StrongTestPassword!987",
        jwt_secret="test-jwt-secret-key-xyz-0123456789abcdef",
    )
    app = create_app(settings_override=settings, models_override={}, auto_build_pools=False)
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client, db_path, app


def _login(client: TestClient):
    r = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "StrongTestPassword!987"},
    )
    assert r.status_code == 200


def test_analytics_401_and_422_validation(analytics_ctx):
    client, _, _ = analytics_ctx

    endpoints = [
        "/api/analytics/summary",
        "/api/analytics/timeseries",
        "/api/analytics/funnel",
        "/api/analytics/heatmap",
        "/api/analytics/risk-distribution",
        "/api/analytics/attack-matrix",
        "/api/analytics/response-times",
        "/api/analytics/outcomes",
        "/api/analytics/assets/risk",
    ]
    for ep in endpoints:
        assert client.get(ep).status_code == 401

    _login(client)
    assert client.get("/api/analytics/summary?window=2h").status_code == 422
    assert client.get("/api/analytics/timeseries?group=bad").status_code == 422
    assert client.get("/api/analytics/heatmap?x=week").status_code == 422
    assert client.get("/api/analytics/risk-distribution?bins=0").status_code == 422
    assert client.get("/api/analytics/risk-distribution?bins=101").status_code == 422


def test_analytics_hand_computed_values_and_funnel_conservation(tmp_path):
    db_path = tmp_path / "hand.db"
    init_db(db_path)
    now = datetime(2026, 12, 9, 12, 0, 0, tzinfo=timezone.utc)

    # Insert 4 current-window rows (within 24h) and 1 previous-period row (30h ago)
    rows = [
        # (event_id, ts, label, pred, conf, action, risk, rlevel, gate, final, agent, mitre, hdec, hts, tier, asset)
        (1, (now - timedelta(hours=2)).isoformat(), "BENIGN", "BENIGN", 0.99, "NO_ACTION", 0.0, "NONE", "AUTO_EXECUTE", "NO_ACTION", "NETWORK", None, None, None, "OBSERVE", None),
        (2, (now - timedelta(hours=2)).isoformat(), "BruteForce", "THREAT", 0.95, "ISOLATE_FLOW", 0.95, "HIGH", "NEEDS_HUMAN_APPROVAL", "ISOLATE_FLOW", "NETWORK", "T1110", "APPROVED", (now - timedelta(hours=2) + timedelta(seconds=20)).isoformat(), "ASSIST", None),
        (3, (now - timedelta(hours=1)).isoformat(), "SUSPICIOUS_PROCESS_INJECTION", "THREAT", 0.90, "TERMINATE_PROCESS", 0.90, "HIGH", "NEEDS_HUMAN_APPROVAL", "TERMINATE_PROCESS", "HOST", "T1055", "PENDING", None, "ASSIST", "PC-0004"),
        (4, (now - timedelta(minutes=30)).isoformat(), "PASS_THE_HASH", "THREAT", 0.98, "REQUIRE_MFA_STEPUP", 0.60, "MEDIUM", "AUTO_EXECUTE", "REQUIRE_MFA_STEPUP", "IAM", "T1550.002", None, None, "ACT", "PC-0004"),
        # Previous period (30h ago, inside [48h, 24h])
        (5, (now - timedelta(hours=30)).isoformat(), "BENIGN", "BENIGN", 0.99, "NO_ACTION", 0.0, "NONE", "AUTO_EXECUTE", "NO_ACTION", "HOST", None, None, None, "OBSERVE", "PC-0002"),
    ]
    with get_connection(db_path) as conn:
        ensure_chain_table(conn)
        ensure_incidents_table(conn)
        ensure_sim_tables(conn)
        for r in rows:
            conn.execute(
                """
                INSERT INTO audit_log (
                    event_id, timestamp, true_label, detection_prediction, detection_confidence,
                    proposed_action, risk_score, risk_level, gate_decision, final_action,
                    source_agent, mitre_technique_id, human_decision, human_decision_timestamp,
                    autonomy_tier, asset_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                r,
            )
        # Outcome for audit_id=2 (CONTAINED_TRUE_THREAT, 20s)
        conn.execute(
            "INSERT INTO sim_outcomes (audit_id, outcome, detected_at, decided_at, executed_at, seconds_to_respond) VALUES (?, ?, ?, ?, ?, ?)",
            (2, "CONTAINED_TRUE_THREAT", rows[1][1], rows[1][13], rows[1][13], 20.0),
        )
        # Open incident on PC-0004 and sim entity
        conn.execute(
            "INSERT INTO incidents (group_key, computer, opened_at, updated_at, status, audit_ids_json) VALUES (?, ?, ?, ?, 'OPEN', ?)",
            ("computer:PC-0004", "PC-0004", rows[2][1], rows[3][1], "[3, 4]"),
        )
        conn.execute(
            "INSERT INTO sim_entities (entity_type, entity_id, state, detail, updated_at, last_audit_id) VALUES ('ACCOUNT', 'alice@PC-0004', 'MFA_STEPUP', 'ok', ?, 4)",
            (rows[3][1],),
        )
        append_event(conn, "POLICY_CHANGE", 1, {"reason": "test"}, ts=(now - timedelta(hours=1)).isoformat())
        conn.commit()

    record_simulator_annotation(db_path, "SIMULATOR_START", detail="replay", ts=(now - timedelta(hours=3)).isoformat())

    # 1. Summary
    s = get_analytics_summary(db_path, window="24h", now=now)
    assert s["decisions"]["value"] == 4.0
    assert s["decisions"]["previous_period"] == 1.0
    assert s["decisions"]["delta"] == 3.0
    assert len(s["decisions"]["sparkline"]) <= 24
    assert s["pending_review"]["value"] == 1.0
    assert s["autonomous_actions"]["value"] == 1.0
    assert s["false_action_rate"]["value"] == 0.0
    assert s["mean_seconds_to_respond"]["value"] == 20.0
    assert s["analyst_accuracy"]["value"] == 1.0

    # 2. Timeseries + annotations
    ts = get_analytics_timeseries(db_path, window="24h", group="tier", now=now)
    assert ts["bucket_seconds"] == 900
    assert sum(sum(pt["counts"].values()) for pt in ts["points"]) == 4
    ann_types = {a["type"] for a in ts["annotations"]}
    assert "POLICY_CHANGE" in ann_types and "SIMULATOR_START" in ann_types

    # 3. Funnel conservation
    f = get_analytics_funnel(db_path, window="24h", now=now)
    assert f["total_events"] == 4
    node_vals = {n["id"]: n["value"] for n in f["nodes"]}
    e_to_v = sum(l["value"] for l in f["links"] if l["source"] == "events")
    v_to_t = sum(l["value"] for l in f["links"] if l["source"].startswith("verdict:"))
    t_to_o = sum(l["value"] for l in f["links"] if l["source"].startswith("tier:"))
    assert e_to_v == v_to_t == t_to_o == 4
    assert node_vals["tier:OBSERVE"] == 1
    assert node_vals["tier:ASSIST"] == 2
    assert node_vals["tier:ACT"] == 1
    assert node_vals["outcome:AUTONOMOUS"] == 1

    # 4. Heatmap
    hm = get_analytics_heatmap(db_path, window="24h", x="hour", now=now)
    assert sum(c["count"] for c in hm["cells"]) == 4

    # 5. Risk distribution
    rd = get_analytics_risk_distribution(db_path, window="24h", bins=20, now=now)
    assert sum(rd["by_source"]["NETWORK"]) == 2
    assert sum(rd["by_source"]["HOST"]) == 1
    assert sum(rd["by_source"]["IAM"]) == 1

    # 6. Attack matrix
    am = get_analytics_attack_matrix(db_path, window="24h", now=now)
    assert am["basis"] == "inferred, not ground truth"
    assert sum(t["count"] for t in am["techniques"]) == 3

    # 7. Response times
    rt = get_analytics_response_times(db_path, window="24h", now=now)
    assert rt["time_to_decision"]["count"] == 1
    assert rt["time_to_decision"]["p50"] == 20.0
    assert rt["time_to_execution"]["p50"] == 20.0

    # 8. Outcomes (uses_dataset_labels)
    out = get_analytics_outcomes(db_path, window="24h", now=now)
    assert out["uses_dataset_labels"] is True
    assert out["totals"]["CONTAINED_TRUE_THREAT"] == 1
    assert out["analyst_accuracy"] == 1.0

    # 9. Assets risk
    ar = get_analytics_assets_risk(db_path, window="24h", now=now)
    pc4 = [a for a in ar["assets"] if a["asset_id"] == "PC-0004"][0]
    assert pc4["decisions"] == 2
    assert pc4["max_risk"] == 0.9
    assert pc4["open_incidents"] == 1
    assert len(pc4["sim_states"]) == 1


def test_analytics_cache_ttl_and_mutation_invalidation(analytics_ctx):
    client, _, app = analytics_ctx
    _login(client)

    clock = {"t": 100.0}
    cache = AnalyticsCache(ttl_seconds=5.0, clock_fn=lambda: clock["t"])
    app.state.analytics_cache = cache
    app.state.event_bus.add_publish_listener(cache.invalidate)

    calls = {"n": 0}

    def _compute():
        calls["n"] += 1
        return calls["n"]

    assert cache.get_or_compute("k", _compute) == 1
    assert cache.get_or_compute("k", _compute) == 1  # cached within 5s
    clock["t"] += 6.0
    assert cache.get_or_compute("k", _compute) == 2  # expired after 5s

    # Mutation event invalidates immediately
    app.state.event_bus.publish("decision.created", {"audit_id": 1})
    assert cache.get_or_compute("k", _compute) == 3


def test_analytics_100k_rows_all_endpoints_p95_under_150ms(analytics_ctx):
    client, db_path, app = analytics_ctx
    _login(client)

    now = datetime.now(timezone.utc)
    rng = np.random.default_rng(42)
    sources = ["NETWORK", "HOST", "IAM"]
    tiers = ["OBSERVE", "ASSIST", "ACT"]
    rlevels = ["NONE", "LOW", "MEDIUM", "HIGH"]
    hdecs = [None, "PENDING", "APPROVED", "REJECTED"]

    batch = []
    for i in range(100_000):
        ts = (now - timedelta(seconds=int(rng.integers(0, 86000)))).isoformat()
        src = sources[i % 3]
        tier = tiers[i % 3]
        rlevel = rlevels[i % 4]
        hdec = hdecs[i % 4]
        gate = "NEEDS_HUMAN_APPROVAL" if tier == "ASSIST" else "AUTO_EXECUTE"
        risk = round(float(rng.random()), 3)
        batch.append(
            (
                i + 1,
                ts,
                "BENIGN",
                "THREAT" if i % 5 == 0 else "BENIGN",
                0.9,
                "NO_ACTION",
                risk,
                rlevel,
                gate,
                "NO_ACTION",
                src,
                "T1110" if i % 10 == 0 else None,
                hdec,
                ts if hdec in ("APPROVED", "REJECTED") else None,
                tier,
                f"PC-00{(i % 50) + 1:02d}" if src != "NETWORK" else None,
            )
        )

    with get_connection(db_path) as conn:
        conn.executemany(
            """
            INSERT INTO audit_log (
                event_id, timestamp, true_label, detection_prediction, detection_confidence,
                proposed_action, risk_score, risk_level, gate_decision, final_action,
                source_agent, mitre_technique_id, human_decision, human_decision_timestamp,
                autonomy_tier, asset_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            batch,
        )
        conn.commit()

    endpoints = [
        "/api/analytics/summary?window=24h",
        "/api/analytics/timeseries?window=24h&group=tier",
        "/api/analytics/funnel?window=24h",
        "/api/analytics/heatmap?window=24h&x=hour",
        "/api/analytics/risk-distribution?window=24h&bins=20",
        "/api/analytics/attack-matrix?window=24h",
        "/api/analytics/response-times?window=24h",
        "/api/analytics/outcomes?window=24h",
        "/api/analytics/assets/risk?window=24h",
    ]
    for ep in endpoints:
        lat_ms = []
        for _ in range(5):
            app.state.analytics_cache.invalidate()
            t0 = time.perf_counter()
            r = client.get(ep)
            lat_ms.append((time.perf_counter() - t0) * 1000.0)
            assert r.status_code == 200
        p95 = float(np.percentile(lat_ms, 95))
        print(f"100k_p95 {ep:52s} = {p95:6.2f} ms")
        assert p95 < 150.0, f"{ep} exceeded 150ms p95: {p95:.2f}ms"

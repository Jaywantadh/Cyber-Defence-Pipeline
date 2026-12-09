"""Tests for PHASE 2C: simulator, LLM worker, evaluation runner, verify_chain annotations, and SSE."""

import json
from pathlib import Path
import sys
import threading
import time

from fastapi.testclient import TestClient
import joblib
import numpy as np
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from api.auth import reset_login_throttle
from api.eval_runner import EvaluationRunner
from api.events import EventBus
from api.llm_worker import LLMWorker
from api.main import create_app
from api.settings import Settings
from api.simulator import CampaignConfig, ReplayConfig, SimulatorService, _split_pool
from modules.audit_chain import verify_chain
from modules.audit_log import get_connection, init_db
from modules.host_dataset_generator import generate_host_events
from modules.iam_dataset_generator import generate_iam_events
from modules.pipeline_core import process_event
from modules.red_team import save_analysis

CSRF = {"X-Requested-With": "cockpit"}


@pytest.fixture(scope="session")
def loaded_models():
    nm = joblib.load(PROJECT_ROOT / "models" / "threat_detector.pkl")
    hm = joblib.load(PROJECT_ROOT / "models" / "host_detector.pkl")
    im = joblib.load(PROJECT_ROOT / "models" / "iam_detector.pkl")
    return {
        "NETWORK": nm,
        "HOST": (hm, list(hm.feature_names_in_)),
        "IAM": (im, list(im.feature_names_in_)),
    }


def _small_pools(models):
    nm = models["NETWORK"]
    feats = {col: 0.0 for col in nm.feature_names_in_ if col != "Destination Port"}
    net_events = [{"event_id": 1, "features": dict(feats), "label": "BENIGN"}]
    host_events = generate_host_events(200, 0.15, 9001).to_dict(orient="records")
    iam_events = generate_iam_events(200, 0.15, 9002).to_dict(orient="records")
    return {
        "NETWORK": _split_pool(net_events),
        "HOST": _split_pool(host_events),
        "IAM": _split_pool(iam_events),
    }


@pytest.fixture()
def p2c_ctx(monkeypatch, tmp_path, loaded_models):
    monkeypatch.setenv("DISABLE_LLM", "1")
    monkeypatch.setenv("NOTIFICATIONS_DISABLED", "1")
    reset_login_throttle()

    db_path = tmp_path / "p2c.db"
    settings = Settings(
        db_path=str(db_path),
        models_dir=str(PROJECT_ROOT / "models"),
        gui_origin="http://localhost:5173",
        admin_username="admin",
        admin_password="StrongTestPassword!987",
        jwt_secret="test-jwt-secret-key-xyz-0123456789abcdef",
    )
    app = create_app(settings_override=settings, models_override=loaded_models, auto_build_pools=False)
    with TestClient(app, raise_server_exceptions=False) as client:
        # Inject fast in-memory pools so tests don't read 200MB CSV
        app.state.simulator._pools = _small_pools(loaded_models)
        app.state.simulator._pools_ready.set()
        yield client, db_path, app, loaded_models


def _login(client: TestClient):
    r = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "StrongTestPassword!987"},
    )
    assert r.status_code == 200


def test_simulator_lifecycle_bounds_burst_sse_and_clean_shutdown(p2c_ctx):
    client, _, app, _ = p2c_ctx
    _login(client)

    bus: EventBus = app.state.event_bus
    sub_q = bus.subscribe()

    # Invalid rate / attack_ratio -> 422
    assert (
        client.post(
            "/api/simulator/start",
            json={"mode": "replay", "rate": 0.1, "attack_ratio": 0.05},
            headers=CSRF,
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/simulator/start",
            json={"mode": "replay", "rate": 25.0, "attack_ratio": 0.05},
            headers=CSRF,
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/simulator/start",
            json={"mode": "replay", "rate": 5.0, "attack_ratio": 0.30},
            headers=CSRF,
        ).status_code
        == 422
    )

    # Start -> double start (idempotent) -> pause -> resume -> stop -> stop twice
    r1 = client.post(
        "/api/simulator/start",
        json={"mode": "replay", "rate": 8.0, "attack_ratio": 0.10, "seed": 7},
        headers=CSRF,
    )
    assert r1.status_code == 200 and r1.json()["state"] == "RUNNING"

    r2 = client.post(
        "/api/simulator/start",
        json={"mode": "replay", "rate": 8.0, "attack_ratio": 0.10, "seed": 7},
        headers=CSRF,
    )
    assert r2.status_code == 200 and r2.json()["state"] == "RUNNING"

    time.sleep(0.15)
    assert client.post("/api/simulator/pause", headers=CSRF).json()["state"] == "PAUSED"
    assert client.post("/api/simulator/resume", headers=CSRF).json()["state"] == "RUNNING"
    assert client.post("/api/simulator/stop", headers=CSRF).json()["state"] == "IDLE"
    assert client.post("/api/simulator/stop", headers=CSRF).json()["state"] == "IDLE"
    assert client.get("/api/simulator").json()["events_emitted"] >= 1

    # Burst
    b = client.post("/api/simulator/burst", json={"domain": "HOST", "count": 3}, headers=CSRF)
    assert b.status_code == 200 and b.json()["count"] == 3

    events_seen = []
    while not sub_q.empty():
        events_seen.append(sub_q.get_nowait()["type"])
    bus.unsubscribe(sub_q)
    assert "simulator.status" in events_seen
    assert "decision.created" in events_seen


def test_simulator_attack_ratio_within_3_points_over_2000(loaded_models, tmp_path):
    db_path = tmp_path / "ratio.db"
    init_db(db_path)
    sim = SimulatorService(
        models=loaded_models,
        db_path=str(db_path),
        write_lock=threading.Lock(),
        event_bus=None,
        pools=_small_pools(loaded_models),
        auto_build_pools=False,
    )
    rng = np.random.default_rng(123)
    target_ratio = 0.12
    attacks = 0
    for _ in range(2000):
        ev = sim._sample_event(rng, "HOST", target_ratio)
        if ev.get("is_malicious") == 1:
            attacks += 1
    observed = attacks / 2000.0
    assert abs(observed - target_ratio) <= 0.03


def test_simulator_campaign_stages_in_order_with_fake_clock(monkeypatch, loaded_models, tmp_path):
    monkeypatch.setenv("NOTIFICATIONS_DISABLED", "1")
    db_path = tmp_path / "camp.db"
    init_db(db_path)

    sleeps = []
    now_box = {"t": 0.0}

    def fake_clock():
        return now_box["t"]

    def fake_sleep(dt: float):
        sleeps.append(dt)
        now_box["t"] += dt

    sim = SimulatorService(
        models=loaded_models,
        db_path=str(db_path),
        write_lock=threading.Lock(),
        event_bus=None,
        pools=_small_pools(loaded_models),
        sleep_fn=fake_sleep,
        clock_fn=fake_clock,
        auto_build_pools=False,
    )
    sim.start(CampaignConfig(mode="campaign", campaign="INTRUSION-01", stage_delay_seconds=2.5))
    for _ in range(1500):
        if sim.status()["state"] == "IDLE":
            break
        time.sleep(0.02)
    sim.stop()

    assert sleeps == [2.5, 2.5]
    with get_connection(db_path) as conn:
        stages = [
            r[0]
            for r in conn.execute(
                "SELECT campaign_stage FROM audit_log ORDER BY id ASC"
            ).fetchall()
        ]
    assert len(stages) == 3
    assert stages[0].startswith("Stage 1:")
    assert stages[1].startswith("Stage 2:")
    assert stages[2].startswith("Stage 3:")


def test_llm_worker_rate_limit_requeue_and_verify_chain_annotations(monkeypatch, loaded_models, tmp_path):
    monkeypatch.setenv("NOTIFICATIONS_DISABLED", "1")
    db_path = tmp_path / "llm.db"
    init_db(db_path)

    ev = {
        "event_id": 701,
        "computer": "PC-0004",
        "process_name": "rundll32.exe",
        "parent_process": "explorer.exe",
    }
    res = process_event("HOST", ev, models=loaded_models, db_path=db_path)
    aid = res["audit_id"]

    # Seed a PENDING job before starting worker -> requeued on startup
    monkeypatch.delenv("DISABLE_LLM", raising=False)
    now_box = {"t": 100.0}
    sleeps = []

    def fake_clock():
        return now_box["t"]

    def fake_sleep(dt: float):
        sleeps.append(dt)
        now_box["t"] += dt

    worker_init = LLMWorker(db_path=str(db_path), auto_start=False)
    worker_init._set_job_status(aid, "PENDING")

    calls = []

    def fake_explain(row):
        calls.append(row["id"])
        return {"explanation": "Grounded test explanation", "source": "llm", "groundedness": {"ok": True}}

    worker = LLMWorker(
        db_path=str(db_path),
        max_per_min=2,
        explain_fn=fake_explain,
        clock_fn=fake_clock,
        sleep_fn=fake_sleep,
        auto_start=True,
    )
    try:
        for _ in range(50):
            job = worker.get_job(aid)
            if job and job["status"] == "READY":
                break
            time.sleep(0.02)
        assert worker.get_job(aid)["status"] == "READY"
        assert calls == [aid]

        # Rate limit: 3rd call within 60s forces fake_sleep
        worker.process_one(aid)
        worker.process_one(aid)
        assert len(sleeps) >= 1
    finally:
        worker.stop()

    # verify_chain: adding incident_analysis / modifying annotation column llm_explanation stays OK
    save_analysis(aid, "LLM_EXPLANATION", {"explanation": "extra"}, "llm", db_path=db_path)
    with get_connection(db_path) as conn:
        conn.execute("UPDATE audit_log SET llm_explanation = 'annotated' WHERE id = ?", (aid,))
        conn.commit()
    assert verify_chain(db_path)["ok"] is True

    # Editing a real decision field still fails verify_chain
    with get_connection(db_path) as conn:
        conn.execute("UPDATE audit_log SET risk_score = 0.05 WHERE id = ?", (aid,))
        conn.commit()
    assert verify_chain(db_path)["ok"] is False


def test_evaluation_job_lifecycle_and_sse(p2c_ctx, tmp_path):
    client, _, app, _ = p2c_ctx
    _login(client)

    bus: EventBus = app.state.event_bus
    sub_q = bus.subscribe()

    gate_ev = threading.Event()

    def slow_eval():
        gate_ev.wait(timeout=2.0)
        return {"accuracy": {"host": 0.99}, "markdown_path": "docs/EVALUATION_REPORT.md"}

    app.state.eval_runner = EvaluationRunner(
        event_bus=bus,
        json_path=tmp_path / "eval_latest.json",
        eval_fn=slow_eval,
    )

    r1 = client.post("/api/evaluation/run", headers=CSRF)
    assert r1.status_code == 200 and r1.json()["state"] == "RUNNING"

    # Concurrent run -> 409
    r2 = client.post("/api/evaluation/run", headers=CSRF)
    assert r2.status_code == 409

    gate_ev.set()
    app.state.eval_runner.wait(timeout=5.0)
    assert client.get("/api/evaluation/status").json()["state"] == "READY"
    latest = client.get("/api/evaluation")
    assert latest.status_code == 200
    assert latest.json()["result"]["accuracy"]["host"] == 0.99

    seen = []
    while not sub_q.empty():
        seen.append(sub_q.get_nowait()["type"])
    bus.unsubscribe(sub_q)
    assert "evaluation.status" in seen


def test_clean_shutdown_no_orphan_worker_threads(monkeypatch, tmp_path, loaded_models):
    monkeypatch.setenv("DISABLE_LLM", "1")
    monkeypatch.setenv("NOTIFICATIONS_DISABLED", "1")
    settings = Settings(
        db_path=str(tmp_path / "shutdown.db"),
        models_dir=str(PROJECT_ROOT / "models"),
        admin_username="admin",
        admin_password="StrongTestPassword!987",
        jwt_secret="test-jwt-secret-key-xyz-0123456789abcdef",
    )
    app = create_app(settings_override=settings, models_override=loaded_models, auto_build_pools=False)
    with TestClient(app):
        pass
    alive_names = {t.name for t in threading.enumerate() if t.is_alive()}
    assert "sim-worker" not in alive_names
    assert "llm-worker" not in alive_names

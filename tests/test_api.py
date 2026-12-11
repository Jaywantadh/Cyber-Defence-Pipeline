"""Comprehensive API Test Suite (Phase 2B)."""

import asyncio
import json
from pathlib import Path
import sys

from fastapi import APIRouter
from fastapi.testclient import TestClient
import joblib
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from api.auth import reset_login_throttle
from api.events import EventBus, format_sse
from api.export_openapi import build_openapi_json
from api.main import create_app
from api.settings import Settings, validate_startup_security
from modules.audit_log import get_connection
from modules.triage import rank_triage_queue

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


@pytest.fixture()
def api_ctx(monkeypatch, tmp_path, loaded_models):
    monkeypatch.setenv("DISABLE_LLM", "1")
    monkeypatch.setenv("NOTIFICATIONS_DISABLED", "1")
    reset_login_throttle()

    db_path = tmp_path / "api_test.db"
    settings = Settings(
        db_path=str(db_path),
        models_dir=str(PROJECT_ROOT / "models"),
        gui_origin="http://localhost:5173",
        admin_username="admin",
        admin_password="StrongTestPassword!987",
        jwt_secret="test-jwt-secret-key-xyz-0123456789abcdef",
        challenge_rate_limit_per_min=3,
    )
    app = create_app(settings_override=settings, models_override=loaded_models, auto_build_pools=False)
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client, db_path, app, settings


def _login(client: TestClient, username: str, password: str):
    return client.post("/api/auth/login", json={"username": username, "password": password})


def _create_user_and_login(admin_client: TestClient, client: TestClient, username: str, password: str, role: str):
    r = admin_client.post(
        "/api/users",
        json={"username": username, "password": password, "role": role},
        headers=CSRF,
    )
    assert r.status_code == 201, r.text
    lr = _login(client, username, password)
    assert lr.status_code == 200, lr.text
    return lr


def test_openapi_json_not_stale():
    doc_path = PROJECT_ROOT / "docs" / "openapi.json"
    assert doc_path.exists(), "docs/openapi.json missing; run python -m api.export_openapi > docs/openapi.json"
    on_disk = json.loads(doc_path.read_text(encoding="utf-8-sig"))
    fresh = json.loads(build_openapi_json())
    assert on_disk == fresh, "docs/openapi.json is stale! Regenerate with python -m api.export_openapi"


def test_startup_refuses_weak_or_missing_credentials():
    with pytest.raises(RuntimeError, match="ADMIN_PASSWORD"):
        validate_startup_security(Settings(admin_password=None, jwt_secret="abc"))
    with pytest.raises(RuntimeError, match="known default"):
        validate_startup_security(Settings(admin_password="admin", jwt_secret="abc"))
    with pytest.raises(RuntimeError, match="JWT_SECRET"):
        validate_startup_security(Settings(admin_password="StrongPassword!123", jwt_secret=None))


def test_health_ready_request_id_and_500_no_stacktrace(api_ctx):
    client, _, app, _ = api_ctx
    r1 = client.get("/api/health")
    assert r1.status_code == 200
    assert r1.json()["status"] == "ok"
    assert r1.headers.get("X-Request-ID")

    r2 = client.get("/api/ready", headers={"X-Request-ID": "custom-req-42"})
    assert r2.status_code == 200
    assert r2.headers.get("X-Request-ID") == "custom-req-42"
    assert set(r2.json()["models_loaded"]) == {"HOST", "IAM", "NETWORK"}
    assert r2.json()["db_ok"] is True

    # Trigger an unhandled 500 and verify no stack trace leaks
    boom_router = APIRouter()

    @boom_router.get("/api/_test_boom")
    def _boom():
        raise RuntimeError("secret internal traceback detail")

    app.include_router(boom_router)
    r500 = client.get("/api/_test_boom")
    assert r500.status_code == 500
    body = r500.json()
    assert body["error"]["code"] == "INTERNAL_ERROR"
    assert "secret internal traceback detail" not in r500.text
    assert "Traceback" not in r500.text


def test_auth_roles_csrf_and_login_throttle(api_ctx):
    client, _, app, settings = api_ctx

    # Unauthenticated -> 401
    assert client.get("/api/overview").status_code == 401

    # Login throttle: 5 failures -> 429 on 6th
    for _ in range(5):
        bad = _login(client, "admin", "wrong-pass")
        assert bad.status_code == 401
    throttled = _login(client, "admin", "StrongTestPassword!987")
    assert throttled.status_code == 429
    assert throttled.json()["error"]["code"] == "LOGIN_THROTTLED"
    reset_login_throttle()

    # Admin login
    ok = _login(client, "admin", "StrongTestPassword!987")
    assert ok.status_code == 200
    assert "access_token" in client.cookies

    # Create VIEWER and ANALYST users
    with TestClient(app, raise_server_exceptions=False) as viewer_client, TestClient(
        app, raise_server_exceptions=False
    ) as analyst_client:
        _create_user_and_login(client, viewer_client, "viewer1", "ViewerPass!123", "VIEWER")
        _create_user_and_login(client, analyst_client, "analyst1", "AnalystPass!123", "ANALYST")

        # VIEWER can read overview/queue/policy, cannot mutate
        assert viewer_client.get("/api/overview").status_code == 200
        assert viewer_client.get("/api/queue").status_code == 200
        assert viewer_client.get("/api/policy").status_code == 200
        assert viewer_client.get("/api/users").status_code == 403
        assert (
            viewer_client.post(
                "/api/events",
                json={"domain": "HOST", "event": {"event_id": 1, "process_name": "cmd.exe", "parent_process": "explorer.exe"}},
                headers=CSRF,
            ).status_code
            == 403
        )

        # ANALYST can submit events & decide, cannot hit ADMIN routes
        assert analyst_client.get("/api/users").status_code == 403
        assert (
            analyst_client.put(
                "/api/policy",
                json={"changes": {"observe_threshold": 0.25}, "reason": "test"},
                headers=CSRF,
            ).status_code
            == 403
        )
        assert (
            analyst_client.post("/api/simulation/reset", headers=CSRF).status_code == 403
        )

        # Missing CSRF header on mutating route -> 403
        assert analyst_client.post("/api/auth/logout").status_code == 403
        assert analyst_client.post("/api/auth/logout", headers=CSRF).status_code == 200


def test_event_validation_errors(api_ctx):
    client, _, _, _ = api_ctx
    assert _login(client, "admin", "StrongTestPassword!987").status_code == 200

    # Oversized string -> 422
    r1 = client.post(
        "/api/events",
        json={
            "domain": "HOST",
            "event": {"event_id": 1, "process_name": "a" * 200, "parent_process": "explorer.exe"},
        },
        headers=CSRF,
    )
    assert r1.status_code == 422

    # Disallowed charset -> 422
    r2 = client.post(
        "/api/events",
        json={
            "domain": "HOST",
            "event": {"event_id": 1, "process_name": "cmd.exe;rm -rf /", "parent_process": "explorer.exe"},
        },
        headers=CSRF,
    )
    assert r2.status_code == 422

    # Network missing/wrong columns -> 422
    r3 = client.post(
        "/api/events",
        json={"domain": "NETWORK", "event": {"event_id": 2, "features": {"Flow Duration": 1.0}}},
        headers=CSRF,
    )
    assert r3.status_code == 422
    assert r3.json()["error"]["code"] == "INVALID_NETWORK_FEATURES"

    # NaN in JSON body -> 422
    r4 = client.post(
        "/api/events",
        content='{"domain":"NETWORK","event":{"event_id":3,"features":{"Flow Duration":NaN}}}',
        headers={**CSRF, "Content-Type": "application/json"},
    )
    assert r4.status_code == 422


def test_decisions_queue_bulk_override_incident_challenge_and_sse(api_ctx):
    client, _, app, _ = api_ctx
    assert _login(client, "admin", "StrongTestPassword!987").status_code == 200

    # Subscribe directly to the in-process EventBus to verify SSE events published by mutations
    bus: EventBus = app.state.event_bus
    sub_q = bus.subscribe()

    # 1. Submit destructive HOST event (TERMINATE_PROCESS, severity 1.0)
    r_host = client.post(
        "/api/events",
        json={
            "domain": "HOST",
            "event": {
                "event_id": 901,
                "computer": "PC-0004",
                "process_name": "rundll32.exe",
                "parent_process": "explorer.exe",
            },
        },
        headers=CSRF,
    )
    assert r_host.status_code == 200, r_host.text
    host_aid = r_host.json()["result"]["audit_id"]

    # 2. Submit reversible/FLAG HOST event (whoami.exe -> FLAG_FOR_REVIEW, severity 0.5)
    r_flag = client.post(
        "/api/events",
        json={
            "domain": "HOST",
            "event": {
                "event_id": 902,
                "computer": "PC-0008",
                "process_name": "whoami.exe",
                "parent_process": "svchost.exe",
            },
        },
        headers=CSRF,
    )
    assert r_flag.status_code == 200, r_flag.text
    flag_aid = r_flag.json()["result"]["audit_id"]

    # 3. Submit IAM event on PC-0004 -> correlates with host_aid into an incident
    r_iam = client.post(
        "/api/events",
        json={
            "domain": "IAM",
            "event": {
                "event_id": 903,
                "target_computer": "PC-0004",
                "user": "jdoe",
                "auth_type": "NTLM",
                "logon_type": "Network",
                "auth_result": "SUCCESS",
            },
        },
        headers=CSRF,
    )
    assert r_iam.status_code == 200, r_iam.text
    iam_aid = r_iam.json()["result"]["audit_id"]
    inc_id = r_iam.json()["result"]["incident"]["incident_id"]

    # Verify queue ordering matches triage.rank_triage_queue
    q_resp = client.get("/api/queue")
    assert q_resp.status_code == 200
    q_items = q_resp.json()["items"]
    assert len(q_items) >= 3
    expected_order = [r["id"] for r in rank_triage_queue(q_items)]
    assert [r["id"] for r in q_items] == expected_order

    # Decision detail endpoint
    det_resp = client.get(f"/api/decisions/{host_aid}")
    assert det_resp.status_code == 200
    assert det_resp.json()["decision"]["id"] == host_aid
    assert len(det_resp.json()["chain_events"]) >= 1

    # Bulk APPROVE: destructive host_aid refused per-id, reversible/flag flag_aid allowed
    bulk_resp = client.post(
        "/api/decisions/bulk",
        json={"ids": [host_aid, flag_aid], "decision": "APPROVED", "note": "bulk triage"},
        headers=CSRF,
    )
    assert bulk_resp.status_code == 200
    by_id = {item["audit_id"]: item for item in bulk_resp.json()["results"]}
    assert by_id[host_aid]["ok"] is False
    assert "severity 1.0" in by_id[host_aid]["reason"]
    assert by_id[flag_aid]["ok"] is True

    # Invalid override -> 422
    bad_ovr = client.post(
        f"/api/decisions/{host_aid}/decide",
        json={"decision": "OVERRIDDEN", "override_action": "RESET_CREDENTIALS", "note": "wrong domain"},
        headers=CSRF,
    )
    assert bad_ovr.status_code == 422

    # Valid decide on host_aid -> 200, then second decide -> 409
    ok_dec = client.post(
        f"/api/decisions/{host_aid}/decide",
        json={"decision": "APPROVED", "note": "confirmed injection"},
        headers=CSRF,
    )
    assert ok_dec.status_code == 200
    assert ok_dec.json()["analyst_id"] == "admin"

    dup_dec = client.post(
        f"/api/decisions/{host_aid}/decide",
        json={"decision": "REJECTED", "note": "too late"},
        headers=CSRF,
    )
    assert dup_dec.status_code == 409

    # Incident decide: host_aid is already APPROVED, so stops at first refusal
    inc_dec = client.post(
        f"/api/incidents/{inc_id}/decide",
        json={"decision": "APPROVED", "note": "incident sweep"},
        headers=CSRF,
    )
    assert inc_dec.status_code == 200
    assert inc_dec.json()["stopped_early"] is True

    # Verify iam_aid was untouched because incident decide stopped at host_aid
    iam_det = client.get(f"/api/decisions/{iam_aid}").json()
    assert iam_det["human_decision"]["decision"] == "PENDING"

    # Challenge endpoint + rate limit (limit is 3/min)
    for _ in range(3):
        ch = client.post(f"/api/decisions/{host_aid}/challenge", headers=CSRF)
        assert ch.status_code == 200
    ch_limited = client.post(f"/api/decisions/{host_aid}/challenge", headers=CSRF)
    assert ch_limited.status_code == 429

    # Verify EventBus received decision.created and decision.decided
    events_seen = []
    while not sub_q.empty():
        events_seen.append(sub_q.get_nowait()["type"])
    bus.unsubscribe(sub_q)
    assert "decision.created" in events_seen
    assert "decision.decided" in events_seen


def test_policy_invariants_sim_reset_and_tamper_verify(api_ctx):
    client, db_path, _, _ = api_ctx
    assert _login(client, "admin", "StrongTestPassword!987").status_code == 200

    # Protected invariant violation via PUT /api/policy -> 422
    bad_pol = client.put(
        "/api/policy",
        json={
            "changes": {"severity_weights": {"ISOLATE_FLOW": 0.2}},
            "reason": "attempt to weaken protected action",
        },
        headers=CSRF,
    )
    assert bad_pol.status_code == 422
    assert bad_pol.json()["error"]["code"] == "POLICY_INVARIANT_VIOLATION"

    # Valid policy update + rollback
    ok_pol = client.put(
        "/api/policy",
        json={"changes": {"observe_threshold": 0.25}, "reason": "tighten threshold"},
        headers=CSRF,
    )
    assert ok_pol.status_code == 200
    assert ok_pol.json()["policy"]["observe_threshold"] == 0.25

    rb = client.post(
        "/api/policy/rollback",
        json={"version": 0, "reason": "restore default"},
        headers=CSRF,
    )
    assert rb.status_code == 200

    # Create and execute an event, then verify simulation state & reset (audit_log untouched)
    r_ev = client.post(
        "/api/events",
        json={
            "domain": "HOST",
            "event": {
                "event_id": 990,
                "computer": "PC-0010",
                "process_name": "rundll32.exe",
                "parent_process": "explorer.exe",
            },
        },
        headers=CSRF,
    )
    aid = r_ev.json()["result"]["audit_id"]
    assert client.post(
        f"/api/decisions/{aid}/decide",
        json={"decision": "APPROVED", "note": "test sim"},
        headers=CSRF,
    ).status_code == 200
    assert len(client.get("/api/simulation/state").json()["entities"]) >= 1
    assert client.post("/api/simulation/reset", headers=CSRF).status_code == 200
    assert client.get("/api/simulation/state").json()["entities"] == []
    assert client.get("/api/decisions").json()["items"] != []

    # Verify chain is OK, then deliberately tamper audit_log and verify API reports ok=False
    assert client.get("/api/audit/verify").json()["ok"] is True
    with get_connection(db_path) as conn:
        conn.execute("UPDATE audit_log SET risk_score = 0.01 WHERE id = ?", (aid,))
        conn.commit()
    tampered = client.get("/api/audit/verify").json()
    assert tampered["ok"] is False


def test_sse_bus_overflow_sends_resync():
    bus = EventBus(max_queue_size=2)
    q = bus.subscribe()
    bus.publish("decision.created", {"id": 1})
    bus.publish("decision.decided", {"id": 1})
    bus.publish("execution", {"id": 1})
    frames = []
    while not q.empty():
        frames.append(q.get_nowait()["type"])
    bus.unsubscribe(q)
    assert "resync" in frames
    assert "event: resync" in format_sse({"type": "resync", "data": {}})


def test_sse_all_mutation_event_types_delivered(api_ctx, monkeypatch):
    client, _, app, _ = api_ctx
    assert _login(client, "admin", "StrongTestPassword!987").status_code == 200

    bus: EventBus = app.state.event_bus
    q = bus.subscribe()

    # 1. execution (via reversible action override -> APPROVED -> execute)
    r_ev = client.post(
        "/api/events",
        json={
            "domain": "HOST",
            "event": {
                "event_id": 8801,
                "computer": "PC-0004",
                "process_name": "whoami.exe",
                "parent_process": "svchost.exe",
            },
        },
        headers=CSRF,
    )
    aid = r_ev.json()["result"]["audit_id"]
    with get_connection(app.state.settings.db_path) as conn:
        conn.execute("UPDATE audit_log SET final_action = 'SANDBOX_PROCESS' WHERE id = ?", (aid,))
        conn.commit()
    assert client.post(
        f"/api/decisions/{aid}/decide",
        json={"decision": "APPROVED", "note": "trigger execution"},
        headers=CSRF,
    ).status_code == 200
    assert client.post(f"/api/decisions/{aid}/undo", headers=CSRF).status_code == 200

    # 2. policy.changed
    assert client.put(
        "/api/policy",
        json={"changes": {"observe_threshold": 0.25}, "reason": "sse test"},
        headers=CSRF,
    ).status_code == 200

    # 3. autonomy.changed
    assert client.post(
        "/api/autonomy/reset-breaker",
        json={"reason": "sse test"},
        headers=CSRF,
    ).status_code == 200

    # 4. chain.status
    assert client.get("/api/audit/verify").status_code == 200

    # 5. llm.job (even with DISABLE_LLM=1, explicit explain publishes llm.job with status DISABLED)
    assert client.post(f"/api/decisions/{aid}/explain", headers=CSRF).status_code == 200

    seen = set()
    while not q.empty():
        seen.add(q.get_nowait()["type"])
    bus.unsubscribe(q)

    for required in ("execution", "undo", "policy.changed", "autonomy.changed", "chain.status", "llm.job"):
        assert required in seen, f"Missing SSE event '{required}' in {seen}"


def test_startup_missing_model_and_unreadable_db_fail_loudly(tmp_path, loaded_models):
    # 1. Missing model directory -> RuntimeError naming remediation command
    empty_models = tmp_path / "empty_models"
    empty_models.mkdir()
    bad_model_settings = Settings(
        db_path=str(tmp_path / "m.db"),
        models_dir=str(empty_models),
        admin_username="admin",
        admin_password="StrongTestPassword!987",
        jwt_secret="test-jwt-secret-key-xyz-0123456789abcdef",
    )
    app1 = create_app(settings_override=bad_model_settings, auto_build_pools=False)
    with pytest.raises(RuntimeError, match="Remediation:"):
        with TestClient(app1):
            pass

    # 2. Unreadable DB path (pointing DB_PATH to an existing directory) -> RuntimeError naming remediation
    dir_as_db = tmp_path / "not_a_file_db"
    dir_as_db.mkdir()
    bad_db_settings = Settings(
        db_path=str(dir_as_db),
        models_dir=str(PROJECT_ROOT / "models"),
        admin_username="admin",
        admin_password="StrongTestPassword!987",
        jwt_secret="test-jwt-secret-key-xyz-0123456789abcdef",
    )
    app2 = create_app(settings_override=bad_db_settings, models_override=loaded_models, auto_build_pools=False)
    with pytest.raises(RuntimeError, match="Remediation:"):
        with TestClient(app2):
            pass


def test_decision_detail_ignores_legacy_llm_explanation_column(api_ctx):
    from modules.red_team import save_analysis

    client, db_path, _, _ = api_ctx
    assert _login(client, "admin", "StrongTestPassword!987").status_code == 200

    r_ev = client.post(
        "/api/events",
        json={
            "domain": "HOST",
            "event": {
                "event_id": 8802,
                "computer": "PC-0004",
                "process_name": "rundll32.exe",
                "parent_process": "explorer.exe",
            },
        },
        headers=CSRF,
    )
    aid = r_ev.json()["result"]["audit_id"]

    # Insert DIFFERENT markers in legacy audit_log.llm_explanation vs incident_analysis
    with get_connection(db_path) as conn:
        conn.execute(
            "UPDATE audit_log SET llm_explanation = 'LEGACY_GROUND_TRUTH_MARKER' WHERE id = ?",
            (aid,),
        )
        conn.commit()
    save_analysis(
        aid,
        "LLM_EXPLANATION",
        {"explanation": "CLEAN_INCIDENT_ANALYSIS_MARKER", "groundedness": {"ok": True}},
        "llm",
        db_path=db_path,
    )

    detail = client.get(f"/api/decisions/{aid}").json()
    assert detail["llm_explanation"] == "CLEAN_INCIDENT_ANALYSIS_MARKER"
    assert detail["llm_groundedness"] == {"ok": True}
    assert "LEGACY_GROUND_TRUTH_MARKER" not in (detail["llm_explanation"] or "")


def test_last_admin_cannot_be_disabled_or_demoted(api_ctx):
    client, _, _, _ = api_ctx
    assert _login(client, "admin", "StrongTestPassword!987").status_code == 200
    users = client.get("/api/users").json()
    admins = [u for u in users if u["role"] == "ADMIN" and not u["disabled"]]
    assert len(admins) == 1
    admin_id = admins[0]["id"]

    r_dis = client.patch(f"/api/users/{admin_id}", json={"disabled": True}, headers=CSRF)
    assert r_dis.status_code == 422
    assert r_dis.json()["error"]["code"] == "LAST_ADMIN_GUARD"

    r_dem = client.patch(f"/api/users/{admin_id}", json={"role": "ANALYST"}, headers=CSRF)
    assert r_dem.status_code == 422
    assert r_dem.json()["error"]["code"] == "LAST_ADMIN_GUARD"

"""Smoke tests for all API routes + route coverage guard (Phase 2D A3)."""

import json
from pathlib import Path
import sys

from fastapi.testclient import TestClient
import joblib
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from api.auth import reset_login_throttle
from api.export_openapi import build_openapi_json
from api.main import create_app
from api.settings import Settings
from tests.conftest import ROUTE_HITS, write_route_coverage_report

CSRF = {"X-Requested-With": "cockpit"}


@pytest.fixture(scope="module")
def smoke_client(tmp_path_factory):
    mp = pytest.MonkeyPatch()
    mp.setenv("DISABLE_LLM", "1")
    mp.setenv("NOTIFICATIONS_DISABLED", "1")
    reset_login_throttle()
    tmp_dir = tmp_path_factory.mktemp("smoke")
    db_path = tmp_dir / "smoke.db"

    nm = joblib.load(PROJECT_ROOT / "models" / "threat_detector.pkl")
    hm = joblib.load(PROJECT_ROOT / "models" / "host_detector.pkl")
    im = joblib.load(PROJECT_ROOT / "models" / "iam_detector.pkl")
    models = {
        "NETWORK": nm,
        "HOST": (hm, list(hm.feature_names_in_)),
        "IAM": (im, list(im.feature_names_in_)),
    }

    settings = Settings(
        db_path=str(db_path),
        models_dir=str(PROJECT_ROOT / "models"),
        gui_origin="http://localhost:5173",
        admin_username="admin",
        admin_password="StrongTestPassword!987",
        jwt_secret="test-jwt-secret-key-xyz-0123456789abcdef",
    )
    app = create_app(settings_override=settings, models_override=models, auto_build_pools=False)
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client
    mp.undo()


def test_smoke_all_remaining_routes_no_5xx(smoke_client: TestClient):
    lr = smoke_client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "StrongTestPassword!987"},
    )
    assert lr.status_code == 200

    # Create & patch a user
    cu = smoke_client.post(
        "/api/users",
        json={"username": "smoke_analyst", "password": "StrongPassword!123", "role": "ANALYST"},
        headers=CSRF,
    )
    assert cu.status_code == 201
    uid = cu.json()["id"]
    assert smoke_client.get("/api/users").status_code == 200
    assert smoke_client.patch(f"/api/users/{uid}", json={"disabled": True}, headers=CSRF).status_code == 200
    assert smoke_client.get("/api/auth/me").status_code == 200

    # Submit event to generate decision + incident
    ev = smoke_client.post(
        "/api/events",
        json={
            "domain": "HOST",
            "event": {
                "event_id": 7701,
                "computer": "PC-0004",
                "process_name": "rundll32.exe",
                "parent_process": "explorer.exe",
            },
        },
        headers=CSRF,
    )
    assert ev.status_code == 200
    inc_id = ev.json()["result"]["incident"]["incident_id"]

    # Read endpoints across all route groups
    for path in (
        "/api/metrics/outcomes",
        "/api/incidents",
        f"/api/incidents/{inc_id}",
        "/api/assets",
        "/api/audit/head",
        "/api/audit/chain",
        "/api/policy/versions",
        "/api/autonomy",
        "/api/notifications/log",
    ):
        r = smoke_client.get(path)
        assert r.status_code == 200, f"GET {path} -> {r.status_code}: {r.text}"

    # Unauthenticated hit on SSE endpoint (verifies auth guard without blocking stream)
    with TestClient(smoke_client.app) as anon_client:
        sr = anon_client.get("/api/stream")
        assert sr.status_code == 401


def test_every_route_has_a_test(request):
    """Fails if any OpenAPI route has zero TestClient hits in the full suite."""
    markexpr = (request.config.getoption("-m") or "").strip()
    if request.config.getoption("-k") or (markexpr and markexpr != "not slow"):
        pytest.skip("Route coverage guard runs only on the full un-filtered fast suite.")

    spec = json.loads(build_openapi_json())
    all_routes = write_route_coverage_report()
    uncovered = [f"{m} {p}" for (m, p), cnt in sorted(all_routes.items()) if cnt == 0]
    assert not uncovered, f"Uncovered OpenAPI routes (0 TestClient hits): {uncovered}"
    assert len(all_routes) == sum(len(ms) for ms in spec["paths"].values())

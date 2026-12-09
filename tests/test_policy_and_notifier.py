"""Tests for Phase 1G versioned policy management and non-blocking notifications."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import sys
import threading
import time
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from modules.audit_chain import verify_chain
from modules.audit_log import get_connection, init_db
from modules.coordinator import run_agent_pipeline
import modules.notifier as notifier
from modules.policy import get_active, rollback, set_policy
from modules.risk_engine import compute_risk_score
from modules.safety_gate import evaluate_gate


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.setenv("DISABLE_LLM", "1")
    monkeypatch.setenv("NOTIFICATIONS_DISABLED", "1")
    notifier.reset_notifier_state()
    yield
    notifier.reset_notifier_state()


def test_policy_versioning_rollback_and_chain_verify(tmp_path):
    db_path = tmp_path / "policy.db"
    init_db(db_path=db_path)

    p0 = get_active(db_path=db_path)
    assert p0["version"] == 0
    assert p0["allow_autonomous_act"] is False

    p1 = set_policy({"observe_threshold": 0.25, "allow_autonomous_act": True}, "admin1", "Tune observe", db_path=db_path)
    assert p1["version"] == 1 and p1["observe_threshold"] == 0.25 and p1["allow_autonomous_act"] is True

    p2 = set_policy({"observe_threshold": 0.35}, "admin1", "Raise observe", db_path=db_path)
    assert p2["version"] == 2 and p2["observe_threshold"] == 0.35

    p3 = rollback(1, "admin2", "Revert to v1", db_path=db_path)
    assert p3["version"] == 3 and p3["observe_threshold"] == 0.25 and p3["allow_autonomous_act"] is True

    assert get_active(db_path=db_path)["version"] == 3
    assert verify_chain(db_path=db_path)["ok"] is True

    # Explicit policy dict passed to evaluate_gate & compute_risk_score
    r = compute_risk_score({"event_id": 1, "action": "FLAG_FOR_REVIEW", "detection_confidence": 0.6}, policy=p0)
    assert r["risk_score"] == 0.3
    g = evaluate_gate(r, policy={"observe_threshold": 0.35})
    assert g["autonomy_tier"] == "OBSERVE"


def test_policy_validation_and_protected_invariants(tmp_path):
    db_path = tmp_path / "policy_inv.db"
    init_db(db_path=db_path)

    with pytest.raises(ValueError):
        set_policy({"observe_threshold": 0.9}, "u", "Too high", db_path=db_path)
    with pytest.raises(ValueError):
        set_policy({"autonomous_max_per_hour": 0}, "u", "Zero cap", db_path=db_path)

    for destructive in ("ISOLATE_FLOW", "TERMINATE_PROCESS", "RESET_CREDENTIALS"):
        with pytest.raises(ValueError):
            set_policy({"severity_weights": {destructive: 0.5}}, "u", "Lower destructive", db_path=db_path)

    for forbidden in ("fail_open_unknown_action", "skip_missing_risk_check", "allow_human_decision_overwrite", "always_review_severity"):
        with pytest.raises(ValueError):
            set_policy({forbidden: True}, "u", "Bypass invariant", db_path=db_path)

    with get_connection(db_path) as conn:
        rej_cnt = conn.execute("SELECT COUNT(*) FROM audit_chain WHERE event_type = 'POLICY_CHANGE_REJECTED'").fetchone()[0]
    assert rej_cnt == 7
    assert verify_chain(db_path=db_path)["ok"] is True


def test_unreadable_policy_table_fallback_forces_autonomy_off(tmp_path, capsys):
    db_path = tmp_path / "corrupt_policy.db"
    init_db(db_path=db_path)
    set_policy({"allow_autonomous_act": True}, "admin", "Enable", db_path=db_path)

    with get_connection(db_path) as conn:
        conn.execute("UPDATE policy_versions SET config_json = '{CORRUPT_JSON' WHERE version = 1")
        conn.commit()

    active = get_active(db_path=db_path)
    out = capsys.readouterr().out
    assert "Warning: Failed to read policy_versions" in out
    assert active["allow_autonomous_act"] is False


@pytest.mark.loopback
def test_notifier_webhook_success_retry_timeout_dedupe_and_disabled(monkeypatch, tmp_path):
    db_path = tmp_path / "notify.db"
    init_db(db_path=db_path)

    received = []
    mode = {"behavior": "ok", "fail_count": 0}

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            if mode["behavior"] == "retry" and mode["fail_count"] < 2:
                mode["fail_count"] += 1
                self.send_response(500)
                self.end_headers()
                return
            if mode["behavior"] == "timeout":
                time.sleep(0.5)
            received.append(body)
            self.send_response(200)
            self.end_headers()

        def log_message(self, format, *args):
            pass

    import socket
    try:
        server = HTTPServer(("127.0.0.1", 0), _Handler)
    except OSError as exc:
        pytest.skip(f"Loopback HTTPServer bind unavailable: {exc}")
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    try:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                pass
        except OSError as exc:
            pytest.skip(f"Loopback connection unavailable: {exc}")

        monkeypatch.setenv("NOTIFY_WEBHOOK_URL", f"http://127.0.0.1:{port}/hook")
        monkeypatch.setenv("GUI_BASE_URL", "http://soc.local:8501")

        # 1. Disabled -> no-op
        assert notifier.notify("ESCALATION_HIGH", {"event_id": 1}, db_path=db_path, wait=True) is None
        assert len(received) == 0

        monkeypatch.delenv("NOTIFICATIONS_DISABLED", raising=False)

        # 2. Success + dedupe + digest
        notifier.notify(
            "ESCALATION_HIGH",
            {"event_id": 42, "source": "HOST", "action": "TERMINATE_PROCESS", "risk_level": "HIGH", "tier": "ASSIST"},
            db_path=db_path,
            wait=True,
        )
        assert len(received) == 1
        assert "event_id=42" in received[0]["text"]
        assert "http://soc.local:8501/?event_id=42" in received[0]["text"]

        # Suppressed within 60s window
        assert notifier.notify("ESCALATION_HIGH", {"event_id": 43}, db_path=db_path, wait=True) is None
        assert len(received) == 1

        # Advance past dedupe window -> digest shows (+1 suppressed in last 60s)
        with notifier._dedupe_lock:
            notifier._last_sent_ts["ESCALATION_HIGH"] -= 120.0
        notifier.notify("ESCALATION_HIGH", {"event_id": 44}, db_path=db_path, wait=True)
        assert len(received) == 2
        assert "(+1 suppressed in last 60s)" in received[1]["text"]

        # 3. Retry (2x 500 then 200)
        mode["behavior"] = "retry"
        notifier.notify("POLICY_CHANGED", {"event_id": "v1"}, db_path=db_path, wait=True)
        assert len(received) == 3

        # 4. Timeout
        monkeypatch.setattr(notifier, "REQUEST_TIMEOUT_SECONDS", 0.1)
        mode["behavior"] = "timeout"
        notifier.notify("CIRCUIT_BREAKER_TRIPPED", {"event_id": "cb"}, db_path=db_path, wait=True)

        with get_connection(db_path) as conn:
            logs = conn.execute("SELECT event_type, channel, ok FROM notification_log").fetchall()
        assert any(r[0] == "CIRCUIT_BREAKER_TRIPPED" and r[1] == "webhook" and r[2] == 0 for r in logs)

        # 5. Pipeline continues cleanly when webhook is completely down
        monkeypatch.setenv("NOTIFY_WEBHOOK_URL", "http://127.0.0.1:59999/dead")
        res = run_agent_pipeline(
            source_agent="HOST",
            event={"event_id": 999, "label": "SUSPICIOUS_PROCESS_INJECTION", "computer": "PC-0001", "process_name": "rundll32.exe"},
            model=None,
            detect_fn=lambda e: {"event_id": 999, "prediction": "THREAT", "confidence": 1.0},
            propose_fn=lambda d, e: {"event_id": 999, "action": "TERMINATE_PROCESS", "detection_confidence": 1.0, "asset_id": "PC-0001", "target": "PC-0001|rundll32.exe"},
            db_path=db_path,
        )
        assert res["gate_decision"] == "NEEDS_HUMAN_APPROVAL"
    finally:
        server.shutdown()
        server.server_close()


def test_notifier_email_channel_recorder_and_failure_handling(monkeypatch, tmp_path):
    import smtplib

    db_path = tmp_path / "email_notify.db"
    init_db(db_path=db_path)

    recorded = []
    should_fail = {"flag": False}

    class _FakeSMTP:
        def __init__(self, host, port, timeout=None):
            self.host = host
            self.port = port
            self.timeout = timeout
            self.starttls_called = False
            self.login_args = None
            self.sendmail_args = None
            recorded.append(self)

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def starttls(self):
            self.starttls_called = True

        def login(self, user, password):
            self.login_args = (user, password)

        def sendmail(self, from_addr, to_addrs, msg):
            if should_fail["flag"]:
                raise smtplib.SMTPException("simulated SMTP failure")
            self.sendmail_args = (from_addr, to_addrs, msg)

    monkeypatch.setattr(smtplib, "SMTP", _FakeSMTP)
    monkeypatch.delenv("NOTIFICATIONS_DISABLED", raising=False)
    monkeypatch.delenv("NOTIFY_WEBHOOK_URL", raising=False)
    monkeypatch.setenv("NOTIFY_SMTP_HOST", "smtp.example.local")
    monkeypatch.setenv("NOTIFY_SMTP_PORT", "587")
    monkeypatch.setenv("NOTIFY_SMTP_USER", "soc-bot")
    monkeypatch.setenv("NOTIFY_SMTP_PASSWORD", "super-secret-smtp-pass")
    monkeypatch.setenv("NOTIFY_SMTP_TO", "analyst@example.local")
    monkeypatch.setenv("NOTIFY_SMTP_FROM", "alerts@example.local")

    # 1. Success path
    notifier.notify(
        "ESCALATION_HIGH",
        {"event_id": 77, "source": "IAM", "action": "RESET_CREDENTIALS", "risk_level": "HIGH", "tier": "ASSIST"},
        db_path=db_path,
        wait=True,
    )
    assert len(recorded) == 1
    smtp_rec = recorded[0]
    assert smtp_rec.host == "smtp.example.local"
    assert smtp_rec.port == 587
    assert smtp_rec.starttls_called is True
    assert smtp_rec.login_args == ("soc-bot", "super-secret-smtp-pass")
    assert smtp_rec.sendmail_args is not None
    from_addr, to_addrs, body = smtp_rec.sendmail_args
    assert from_addr == "alerts@example.local"
    assert to_addrs == ["analyst@example.local"]
    import email
    decoded_body = email.message_from_string(body).get_payload(decode=True).decode("utf-8")
    assert "event_id=77" in decoded_body
    assert "super-secret-smtp-pass" not in body
    assert "super-secret-smtp-pass" not in decoded_body

    # 2. Failure handling (retries + logged as ok=0, never raises)
    should_fail["flag"] = True
    notifier.notify(
        "POLICY_CHANGED",
        {"event_id": "v2", "source": "POLICY", "action": "POLICY_CHANGED", "risk_level": "MEDIUM", "tier": "ASSIST"},
        db_path=db_path,
        wait=True,
    )
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT event_type, channel, ok, error FROM notification_log WHERE channel='email'"
        ).fetchall()
    assert any(r[0] == "ESCALATION_HIGH" and r[2] == 1 for r in rows)
    assert any(r[0] == "POLICY_CHANGED" and r[2] == 0 and "simulated SMTP failure" in (r[3] or "") for r in rows)


def test_notifier_bounded_queue_flush_shutdown_and_200_escalations(monkeypatch, tmp_path):
    db_path = tmp_path / "bulk_notify.db"
    init_db(db_path=db_path)

    sent = []
    monkeypatch.delenv("NOTIFICATIONS_DISABLED", raising=False)
    monkeypatch.delenv("NOTIFY_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("NOTIFY_SMTP_HOST", raising=False)
    monkeypatch.setattr(notifier, "DEDUPE_WINDOW_SECONDS", 0.0)
    monkeypatch.setattr(notifier, "_send_webhook", lambda url, et, msg: sent.append((et, msg)))
    monkeypatch.setenv("NOTIFY_WEBHOOK_URL", "http://stub.local/hook")

    # 1. 200 escalations with stubbed sender -> flush() completes and queue drains
    for i in range(200):
        notifier.notify(
            "ESCALATION_HIGH",
            {"event_id": i, "source": "HOST", "action": "TERMINATE_PROCESS", "risk_level": "HIGH", "tier": "ASSIST"},
            db_path=db_path,
        )
    assert notifier.flush(timeout=10.0) is True
    assert notifier.get_notifier_stats()["queue_depth"] == 0
    assert len(sent) == 200

    # 2. Dedupe / digest still works with single worker
    monkeypatch.setattr(notifier, "DEDUPE_WINDOW_SECONDS", 60.0)
    notifier.reset_notifier_state()
    sent.clear()
    notifier.notify("POLICY_CHANGED", {"event_id": 1}, db_path=db_path)
    notifier.notify("POLICY_CHANGED", {"event_id": 2}, db_path=db_path)
    notifier.notify("POLICY_CHANGED", {"event_id": 3}, db_path=db_path)
    with notifier._dedupe_lock:
        notifier._last_sent_ts["POLICY_CHANGED"] -= 120.0
    notifier.notify("POLICY_CHANGED", {"event_id": 4}, db_path=db_path)
    assert notifier.flush(timeout=5.0) is True
    assert len(sent) == 2
    assert "(+2 suppressed in last 60s)" in sent[1][1]

    # 3. No write after shutdown()
    notifier.shutdown(timeout=5.0)
    count_before = len(sent)
    assert notifier.notify("AUTONOMOUS_ACTION", {"event_id": 999}, db_path=db_path) is None
    assert notifier.get_notifier_stats()["worker_alive"] is False
    assert len(sent) == count_before

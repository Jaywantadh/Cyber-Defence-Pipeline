"""Non-Blocking Notification & Alerting Module (Phase 1G).

Supports console, Slack/Discord-compatible webhook, and SMTP email channels.
Never blocks or raises into the detection/response pipeline: sends in a daemon
background thread with a 5 s timeout, 2 retries, per-event-type 60 s dedupe
with suppressed-count digest, and logs every attempt to `notification_log`.
"""

from datetime import datetime, timezone
from email.message import EmailMessage
import os
from pathlib import Path
import queue
import smtplib
import sqlite3
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Union
import requests

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from modules.audit_log import get_connection

VALID_EVENTS = frozenset({
    "ESCALATION_HIGH",
    "AUTONOMOUS_ACTION",
    "CIRCUIT_BREAKER_TRIPPED",
    "CHAIN_VERIFY_FAILED",
    "POLICY_CHANGED",
})

DEDUPE_WINDOW_SECONDS: float = 60.0
REQUEST_TIMEOUT_SECONDS: float = 5.0
MAX_RETRIES: int = 2  # initial attempt + 2 retries = 3 total attempts
MAX_QUEUE_SIZE: int = 256

_dedupe_lock = threading.Lock()
_last_sent_ts: Dict[str, float] = {}
_suppressed_counts: Dict[str, int] = {}

_worker_lock = threading.Lock()
_notify_queue: queue.Queue = queue.Queue(maxsize=MAX_QUEUE_SIZE)
_worker_thread: Optional[threading.Thread] = None
_stop_event = threading.Event()
_dropped_count: int = 0


def reset_notifier_state() -> None:
    """Clears in-memory dedupe/digest/queue state (for isolated testing)."""
    global _dropped_count
    with _dedupe_lock:
        _last_sent_ts.clear()
        _suppressed_counts.clear()
    with _worker_lock:
        _stop_event.clear()
        _dropped_count = 0
        while not _notify_queue.empty():
            try:
                _notify_queue.get_nowait()
                _notify_queue.task_done()
            except queue.Empty:
                break


def get_notifier_stats() -> Dict[str, Any]:
    """Returns queue depth, dropped count, and worker liveness."""
    with _worker_lock:
        alive = _worker_thread is not None and _worker_thread.is_alive()
        dropped = _dropped_count
    return {
        "queue_depth": _notify_queue.qsize(),
        "dropped_count": dropped,
        "worker_alive": alive,
    }


def ensure_notification_log_table(conn: sqlite3.Connection) -> None:
    """Creates `notification_log` table if it does not exist."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS notification_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            event_type TEXT NOT NULL,
            channel TEXT NOT NULL,
            ok INTEGER NOT NULL,
            error TEXT
        )
        """
    )


def _log_attempt(
    db_path: Union[str, Path],
    event_type: str,
    channel: str,
    ok: bool,
    error: Optional[str] = None,
) -> None:
    try:
        now_utc = datetime.now(timezone.utc).isoformat()
        with get_connection(db_path) as conn:
            ensure_notification_log_table(conn)
            conn.execute(
                """
                INSERT INTO notification_log (ts, event_type, channel, ok, error)
                VALUES (?, ?, ?, ?, ?)
                """,
                (now_utc, event_type, channel, 1 if ok else 0, error),
            )
            conn.commit()
    except Exception:
        pass


def format_notification_message(
    event_type: str,
    context: Dict[str, Any],
    suppressed_count: int = 0,
) -> str:
    """Formats a concise alert message without secrets or raw telemetry."""
    base_url = os.environ.get("GUI_BASE_URL", "http://localhost:8501").rstrip("/")
    ev_id = context.get("event_id", "N/A")
    source = context.get("source", context.get("source_agent", "SYSTEM"))
    action = context.get("action", context.get("final_action", "N/A"))
    risk_level = context.get("risk_level", "N/A")
    tier = context.get("tier", context.get("autonomy_tier", "N/A"))
    link = f"{base_url}/?event_id={ev_id}"

    digest_note = f" (+{suppressed_count} suppressed in last 60s)" if suppressed_count > 0 else ""
    return (
        f"[{event_type}]{digest_note} event_id={ev_id} source={source} "
        f"action={action} risk_level={risk_level} tier={tier} link={link}"
    )


def _send_webhook(url: str, event_type: str, message: str) -> None:
    payload = {
        "text": message,
        "content": message,
        "event_type": event_type,
    }
    resp = requests.post(url, json=payload, timeout=REQUEST_TIMEOUT_SECONDS)
    if resp.status_code < 200 or resp.status_code >= 300:
        raise RuntimeError(f"HTTP {resp.status_code}")


def _send_email(message: str, event_type: str) -> None:
    host = os.environ["NOTIFY_SMTP_HOST"]
    port = int(os.environ.get("NOTIFY_SMTP_PORT", "587"))
    user = os.environ.get("NOTIFY_SMTP_USER", "")
    password = os.environ.get("NOTIFY_SMTP_PASSWORD", "")
    to_addr = os.environ["NOTIFY_SMTP_TO"]
    from_addr = os.environ.get("NOTIFY_SMTP_FROM", user or "soc-alert@localhost")

    msg = EmailMessage()
    msg["Subject"] = f"[Cyber Defense Alert] {event_type}"
    msg["From"] = from_addr
    msg["To"] = to_addr
    msg.set_content(message)

    with smtplib.SMTP(host, port, timeout=REQUEST_TIMEOUT_SECONDS) as smtp:
        if user and password:
            smtp.starttls()
            smtp.login(user, password)
        to_addrs = [addr.strip() for addr in to_addr.split(",") if addr.strip()]
        smtp.sendmail(from_addr, to_addrs, msg.as_string())


def _deliver_with_retries(
    db_path: Union[str, Path],
    event_type: str,
    channel: str,
    send_fn: Any,
) -> None:
    for attempt in range(MAX_RETRIES + 1):
        try:
            send_fn()
            _log_attempt(db_path, event_type, channel, ok=True, error=None)
            return
        except Exception as exc:
            _log_attempt(db_path, event_type, channel, ok=False, error=str(exc))
            if attempt < MAX_RETRIES:
                time.sleep(0.05)


def _dispatch_worker(
    event_type: str,
    message: str,
    db_path: Union[str, Path],
) -> None:
    # 1. Console channel
    _deliver_with_retries(db_path, event_type, "console", lambda: print(f"[NOTIFY] {message}"))

    # 2. Webhook channel (if configured)
    webhook_url = os.environ.get("NOTIFY_WEBHOOK_URL", "").strip()
    if webhook_url:
        _deliver_with_retries(
            db_path,
            event_type,
            "webhook",
            lambda: _send_webhook(webhook_url, event_type, message),
        )

    # 3. Email channel (if configured)
    if os.environ.get("NOTIFY_SMTP_HOST") and os.environ.get("NOTIFY_SMTP_TO"):
        _deliver_with_retries(
            db_path,
            event_type,
            "email",
            lambda: _send_email(message, event_type),
        )


def _worker_loop() -> None:
    while True:
        try:
            item = _notify_queue.get(timeout=0.2)
        except queue.Empty:
            if _stop_event.is_set():
                break
            continue
        try:
            kind = item[0]
            if kind == "__STOP__":
                break
            if kind == "__FLUSH__":
                item[1].set()
                continue
            event_type, message, db_path = item
            _dispatch_worker(event_type, message, db_path)
        finally:
            _notify_queue.task_done()


def _ensure_worker_started() -> Optional[threading.Thread]:
    global _worker_thread
    with _worker_lock:
        if _stop_event.is_set():
            return None
        if _worker_thread is None or not _worker_thread.is_alive():
            _worker_thread = threading.Thread(
                target=_worker_loop, daemon=True, name="notifier-worker"
            )
            _worker_thread.start()
        return _worker_thread


def _enqueue_item(item: tuple) -> None:
    global _dropped_count
    with _worker_lock:
        if _notify_queue.full():
            try:
                _notify_queue.get_nowait()
                _notify_queue.task_done()
                _dropped_count += 1
            except queue.Empty:
                pass
        _notify_queue.put_nowait(item)


def flush(timeout: float = 10.0) -> bool:
    """Blocks until all currently queued notifications have been processed."""
    with _worker_lock:
        alive = _worker_thread is not None and _worker_thread.is_alive()
    if not alive:
        return True
    done = threading.Event()
    _enqueue_item(("__FLUSH__", done))
    return done.wait(timeout=timeout)


def shutdown(timeout: float = 5.0) -> None:
    """Flushes/stops the single background notifier worker cleanly."""
    global _worker_thread
    _stop_event.set()
    with _worker_lock:
        t = _worker_thread
    if t is not None and t.is_alive():
        _enqueue_item(("__STOP__",))
        t.join(timeout=timeout)
    with _worker_lock:
        _worker_thread = None


def notify(
    event_type: str,
    context: Optional[Dict[str, Any]] = None,
    db_path: Union[str, Path] = "logs/audit.db",
    policy: Optional[Dict[str, Any]] = None,
    wait: bool = False,
) -> Optional[threading.Thread]:
    """Dispatches a non-blocking notification onto the bounded worker queue."""
    if os.environ.get("NOTIFICATIONS_DISABLED") == "1":
        return None
    if _stop_event.is_set():
        return None

    if policy is not None:
        allowed = policy.get("notify_on", [])
        if event_type not in allowed:
            return None

    now_mono = time.monotonic()
    with _dedupe_lock:
        last_ts = _last_sent_ts.get(event_type)
        if last_ts is not None and (now_mono - last_ts) < DEDUPE_WINDOW_SECONDS:
            _suppressed_counts[event_type] = _suppressed_counts.get(event_type, 0) + 1
            return None
        suppressed = _suppressed_counts.pop(event_type, 0)
        _last_sent_ts[event_type] = now_mono

    message = format_notification_message(event_type, context or {}, suppressed_count=suppressed)
    worker = _ensure_worker_started()
    if worker is None:
        return None
    _enqueue_item((event_type, message, db_path))
    if wait:
        flush(timeout=20.0)
    return worker


def _cli_main(argv: Optional[List[str]] = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="python -m modules.notifier",
        description="Send a test notification via email or webhook.",
    )
    parser.add_argument("command", choices=["test-email", "test-webhook"])
    args = parser.parse_args(argv)

    ts = datetime.now(timezone.utc).isoformat()
    if args.command == "test-webhook":
        url = os.environ.get("NOTIFY_WEBHOOK_URL", "").strip()
        if not url:
            print("[ERROR] NOTIFY_WEBHOOK_URL is not set.")
            return 1
        msg = format_notification_message(
            "ESCALATION_HIGH",
            {"event_id": "cli-test", "source": "CLI", "action": "TEST_WEBHOOK", "risk_level": "HIGH", "tier": "ASSIST"},
        )
        try:
            _send_webhook(url, "ESCALATION_HIGH", f"{msg} ts={ts}")
            print("[OK] Test webhook delivered.")
            return 0
        except Exception as exc:
            print(f"[ERROR] Test webhook failed: {exc}")
            return 1

    if args.command == "test-email":
        if not os.environ.get("NOTIFY_SMTP_HOST") or not os.environ.get("NOTIFY_SMTP_TO"):
            print("[ERROR] NOTIFY_SMTP_HOST and NOTIFY_SMTP_TO must be set.")
            return 1
        msg = format_notification_message(
            "ESCALATION_HIGH",
            {"event_id": "cli-test", "source": "CLI", "action": "TEST_EMAIL", "risk_level": "HIGH", "tier": "ASSIST"},
        )
        try:
            _send_email(f"{msg} ts={ts}", "ESCALATION_HIGH")
            print("[OK] Test email delivered.")
            return 0
        except Exception as exc:
            print(f"[ERROR] Test email failed: {exc}")
            return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(_cli_main())

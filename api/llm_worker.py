"""Rate-Limited Background LLM Explanation Worker (Phase 2C).

- Bounded queue, max 10 requests/minute (free tier is 15).
- Auto-enqueues ASSIST items with risk_level == HIGH when LLM is enabled.
- Supports on-demand enqueue via `POST /api/decisions/{id}/explain`.
- Persists job state in `llm_jobs(audit_id, status, error, updated_at)`.
- Requeues PENDING jobs on startup.
- Stores results in `incident_analysis` (kind='LLM_EXPLANATION'); never mutates `audit_log`.
"""

from datetime import datetime, timezone
import os
import queue
import sqlite3
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Union

from modules.audit_log import get_connection
from modules.llm_reasoning import explain_incident
from modules.red_team import save_analysis

MAX_REQUESTS_PER_MIN = 10
RATE_WINDOW_SECONDS = 60.0


def ensure_llm_jobs_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS llm_jobs (
            audit_id INTEGER PRIMARY KEY,
            status TEXT NOT NULL CHECK(status IN ('PENDING','READY','FAILED','DISABLED')),
            error TEXT,
            updated_at TEXT NOT NULL
        )
        """
    )


class LLMWorker:
    """Bounded, rate-limited background worker for LLM explanations."""

    def __init__(
        self,
        *,
        db_path: str,
        event_bus: Any = None,
        max_queue_size: int = 64,
        max_per_min: int = MAX_REQUESTS_PER_MIN,
        explain_fn: Callable[[Dict[str, Any]], Dict[str, Any]] = explain_incident,
        clock_fn: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
        auto_start: bool = True,
    ) -> None:
        self._db_path = db_path
        self._event_bus = event_bus
        self._queue: queue.Queue = queue.Queue(maxsize=max(1, max_queue_size))
        self._max_per_min = max(1, int(max_per_min))
        self._explain_fn = explain_fn
        self._clock = clock_fn
        self._sleep = sleep_fn

        self._rate_lock = threading.Lock()
        self._request_times: List[float] = []

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        with get_connection(self._db_path) as conn:
            ensure_llm_jobs_table(conn)
            conn.commit()

        if auto_start:
            self.start()

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, daemon=True, name="llm-worker")
        self._thread.start()
        self.requeue_pending()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._thread = None

    def _set_job_status(
        self, audit_id: int, status: str, error: Optional[str] = None
    ) -> Dict[str, Any]:
        now_utc = datetime.now(timezone.utc).isoformat()
        with get_connection(self._db_path) as conn:
            ensure_llm_jobs_table(conn)
            conn.execute(
                """
                INSERT INTO llm_jobs (audit_id, status, error, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(audit_id) DO UPDATE SET
                    status = excluded.status,
                    error = excluded.error,
                    updated_at = excluded.updated_at
                """,
                (int(audit_id), status, error, now_utc),
            )
            conn.commit()
        payload = {
            "audit_id": int(audit_id),
            "status": status,
            "error": error,
            "updated_at": now_utc,
        }
        if self._event_bus is not None:
            self._event_bus.publish("llm.job", payload)
        return payload

    def get_job(self, audit_id: int) -> Optional[Dict[str, Any]]:
        with get_connection(self._db_path) as conn:
            conn.row_factory = sqlite3.Row
            ensure_llm_jobs_table(conn)
            row = conn.execute(
                "SELECT audit_id, status, error, updated_at FROM llm_jobs WHERE audit_id = ?",
                (audit_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def requeue_pending(self) -> int:
        with get_connection(self._db_path) as conn:
            ensure_llm_jobs_table(conn)
            rows = conn.execute(
                "SELECT audit_id FROM llm_jobs WHERE status = 'PENDING' ORDER BY updated_at ASC"
            ).fetchall()
        count = 0
        for (aid,) in rows:
            try:
                self._queue.put_nowait(int(aid))
                count += 1
            except queue.Full:
                break
        return count

    def enqueue(self, audit_id: int, auto: bool = False) -> Dict[str, Any]:
        if os.environ.get("DISABLE_LLM") == "1":
            if auto:
                return {"audit_id": int(audit_id), "status": "DISABLED", "queued": False}
            return self._set_job_status(audit_id, "DISABLED", error="DISABLE_LLM=1")

        st = self._set_job_status(audit_id, "PENDING", error=None)
        try:
            self._queue.put_nowait(int(audit_id))
            return {**st, "queued": True}
        except queue.Full:
            return self._set_job_status(audit_id, "FAILED", error="LLM job queue is full")

    def _wait_for_rate_slot(self) -> None:
        while not self._stop_event.is_set():
            with self._rate_lock:
                now = self._clock()
                cutoff = now - RATE_WINDOW_SECONDS
                self._request_times = [t for t in self._request_times if t > cutoff]
                if len(self._request_times) < self._max_per_min:
                    self._request_times.append(now)
                    return
                wait_for = max(0.01, (self._request_times[0] + RATE_WINDOW_SECONDS) - now)
            self._sleep(min(wait_for, 1.0))

    def process_one(self, audit_id: int) -> Dict[str, Any]:
        if os.environ.get("DISABLE_LLM") == "1":
            return self._set_job_status(audit_id, "DISABLED", error="DISABLE_LLM=1")

        with get_connection(self._db_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM audit_log WHERE id = ?", (audit_id,)).fetchone()
            if row is None:
                return self._set_job_status(audit_id, "FAILED", error=f"audit_id={audit_id} not found")
            dec = dict(row)

        self._wait_for_rate_slot()
        if self._stop_event.is_set():
            return self._set_job_status(audit_id, "PENDING", error="Worker stopping")

        try:
            res = self._explain_fn(dec)
            save_analysis(
                audit_id=int(audit_id),
                kind="LLM_EXPLANATION",
                payload={
                    "explanation": res.get("explanation"),
                    "source": res.get("source"),
                    "groundedness": res.get("groundedness"),
                },
                source=str(res.get("source", "llm")),
                db_path=self._db_path,
            )
            return self._set_job_status(audit_id, "READY", error=None)
        except Exception as exc:
            return self._set_job_status(audit_id, "FAILED", error=str(exc))

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                aid = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue
            try:
                self.process_one(aid)
            finally:
                self._queue.task_done()

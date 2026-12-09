"""Background Evaluation Benchmark Runner (Phase 2C).

Only one evaluation run may execute at a time. Persists the latest structured
JSON result to `docs/evaluation_latest.json` alongside `docs/EVALUATION_REPORT.md`.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
import threading
from typing import Any, Callable, Dict, Optional

from modules.evaluation import (
    build_feedback_loop_report,
    generate_full_report,
    run_detection_accuracy_benchmark,
    run_false_action_rate_benchmark,
    run_latency_benchmark,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_EVAL_JSON = PROJECT_ROOT / "docs" / "evaluation_latest.json"
DEFAULT_EVAL_MD = PROJECT_ROOT / "docs" / "EVALUATION_REPORT.md"


def _default_run_evaluations() -> Dict[str, Any]:
    accuracy = run_detection_accuracy_benchmark()
    latency = run_latency_benchmark(n_events_per_domain=200)
    false_action = run_false_action_rate_benchmark(n_events_per_domain=1000)
    feedback = build_feedback_loop_report()
    _ = generate_full_report()
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "accuracy": accuracy,
        "latency": latency,
        "false_action_rates": false_action,
        "feedback_loop": feedback,
        "markdown_path": str(DEFAULT_EVAL_MD),
    }


class EvaluationRunner:
    """Single-flight background runner for evaluation benchmarks."""

    def __init__(
        self,
        *,
        event_bus: Any = None,
        json_path: Path = DEFAULT_EVAL_JSON,
        md_path: Path = DEFAULT_EVAL_MD,
        eval_fn: Callable[[], Dict[str, Any]] = _default_run_evaluations,
    ) -> None:
        self._event_bus = event_bus
        self._json_path = json_path
        self._md_path = md_path
        self._eval_fn = eval_fn

        self._lock = threading.RLock()
        self._state: str = "IDLE"  # IDLE | RUNNING | READY | FAILED
        self._started_at: Optional[str] = None
        self._finished_at: Optional[str] = None
        self._error: Optional[str] = None
        self._thread: Optional[threading.Thread] = None

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "state": self._state,
                "started_at": self._started_at,
                "finished_at": self._finished_at,
                "error": self._error,
                "json_path": str(self._json_path),
                "markdown_path": str(self._md_path),
            }

    def _publish(self) -> None:
        if self._event_bus is not None:
            self._event_bus.publish("evaluation.status", self.status())

    def start_run(self) -> tuple[bool, Dict[str, Any]]:
        with self._lock:
            if self._state == "RUNNING":
                return False, self.status()
            self._state = "RUNNING"
            self._started_at = datetime.now(timezone.utc).isoformat()
            self._finished_at = None
            self._error = None
            self._thread = threading.Thread(
                target=self._run_bg, daemon=True, name="eval-runner"
            )
            self._thread.start()
        self._publish()
        return True, self.status()

    def _run_bg(self) -> None:
        try:
            result = self._eval_fn()
            if "markdown_path" not in result:
                result["markdown_path"] = str(self._md_path)
            self._json_path.parent.mkdir(parents=True, exist_ok=True)
            self._json_path.write_text(
                json.dumps(result, indent=2, default=str), encoding="utf-8"
            )
            with self._lock:
                self._state = "READY"
                self._finished_at = datetime.now(timezone.utc).isoformat()
        except Exception as exc:
            with self._lock:
                self._state = "FAILED"
                self._error = str(exc)
                self._finished_at = datetime.now(timezone.utc).isoformat()
        self._publish()

    def get_latest(self) -> Optional[Dict[str, Any]]:
        if not self._json_path.exists():
            return None
        data = json.loads(self._json_path.read_text(encoding="utf-8"))
        return {
            "result": data,
            "markdown_path": data.get("markdown_path", str(self._md_path)),
        }

    def wait(self, timeout: float = 10.0) -> None:
        t = self._thread
        if t is not None and t.is_alive():
            t.join(timeout=timeout)

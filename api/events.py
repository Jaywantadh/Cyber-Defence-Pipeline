"""In-process bounded SSE Event Bus (Phase 2B).

Requires single-worker uvicorn (`--workers 1`) because subscribers are held in process memory.
"""

import asyncio
from datetime import datetime, timezone
import json
from typing import Any, Callable, Dict, List, Optional, Set

EVENT_TYPES = frozenset({
    "decision.created",
    "decision.decided",
    "execution",
    "undo",
    "incident.updated",
    "policy.changed",
    "autonomy.changed",
    "chain.status",
    "simulator.status",
    "llm.job",
    "evaluation.status",
    "resync",
})


class EventBus:
    """Bounded per-subscriber async event bus with resync on overflow."""

    def __init__(self, max_queue_size: int = 64) -> None:
        self._max_queue_size = max(2, int(max_queue_size))
        self._subscribers: Set[asyncio.Queue] = set()
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._listeners: List[Callable[[str], None]] = []

    def add_publish_listener(self, cb: Callable[[str], None]) -> None:
        self._listeners.append(cb)

    def set_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=self._max_queue_size)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        self._subscribers.discard(q)

    def _enqueue(self, payload: Dict[str, Any]) -> None:
        for q in list(self._subscribers):
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
                try:
                    # Drop oldest and notify client to resync if still full after drop
                    resync_evt = {
                        "type": "resync",
                        "ts": datetime.now(timezone.utc).isoformat(),
                        "data": {"reason": "subscriber_queue_overflow"},
                    }
                    if q.full():
                        q.get_nowait()
                    q.put_nowait(resync_evt)
                except asyncio.QueueFull:
                    pass
            try:
                q.put_nowait(payload)
            except asyncio.QueueFull:
                pass

    def publish(self, event_type: str, data: Optional[Dict[str, Any]] = None) -> None:
        """Publishes an event to all active SSE subscribers (thread-safe)."""
        for cb in list(self._listeners):
            try:
                cb(event_type)
            except Exception:
                pass
        payload = {
            "type": event_type,
            "ts": datetime.now(timezone.utc).isoformat(),
            "data": data or {},
        }
        try:
            running_loop = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None

        if running_loop is not None:
            self._loop = running_loop
            self._enqueue(payload)
        elif self._loop is not None and self._loop.is_running():
            self._loop.call_soon_threadsafe(self._enqueue, payload)
        else:
            # No active loop (e.g. synchronous test setup before stream connects)
            self._enqueue(payload)


def format_sse(event: Dict[str, Any]) -> str:
    """Formats an event dictionary into an SSE frame."""
    evt_type = event.get("type", "message")
    data_str = json.dumps(event, ensure_ascii=False)
    return f"event: {evt_type}\ndata: {data_str}\n\n"

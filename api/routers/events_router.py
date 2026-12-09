"""Event Ingestion & SSE Stream Routes (Phase 2B)."""

import asyncio
from typing import Any, AsyncGenerator, Dict
from fastapi import APIRouter, Depends, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse

from api.auth import ApiError, require_analyst, require_csrf_header, require_viewer
from api.events import format_sse
from api.schemas import EventSubmitRequest, EventSubmitResponse
from modules.pipeline_core import process_event

router = APIRouter(tags=["events"])


@router.post(
    "/api/events",
    response_model=EventSubmitResponse,
    summary="Validate and run an event through process_event behind a write lock",
    dependencies=[Depends(require_csrf_header)],
)
async def submit_event(
    body: EventSubmitRequest,
    request: Request,
    _: dict = Depends(require_analyst),
) -> EventSubmitResponse:
    state = request.app.state
    settings = state.settings
    models = state.models

    ev = dict(body.event)
    if body.label is not None:
        ev["label"] = body.label

    if body.domain == "NETWORK":
        net_model = models["NETWORK"]
        expected_cols = {
            c for c in getattr(net_model, "feature_names_in_", []) if c != "Destination Port"
        }
        provided_cols = set(ev["features"].keys())
        if expected_cols and provided_cols != expected_cols:
            missing = sorted(expected_cols - provided_cols)
            extra = sorted(provided_cols - expected_cols)
            raise ApiError(
                422,
                "INVALID_NETWORK_FEATURES",
                f"NETWORK features must match the model's {len(expected_cols)} columns.",
                details={"missing": missing[:10], "extra": extra[:10]},
            )

    if state.event_inflight >= settings.event_queue_maxsize:
        raise ApiError(429, "EVENT_QUEUE_FULL", "Event processing queue is full; retry later.")

    state.event_inflight += 1
    try:
        def _run_sync() -> Dict[str, Any]:
            with state.write_lock:
                return process_event(
                    body.domain,
                    ev,
                    models=models,
                    db_path=settings.db_path,
                    source="api",
                )

        result = await run_in_threadpool(_run_sync)
    except ValueError as exc:
        raise ApiError(422, "INVALID_EVENT", str(exc)) from exc
    finally:
        state.event_inflight -= 1

    bus = state.event_bus
    bus.publish(
        "decision.created",
        {
            "audit_id": result["audit_id"],
            "domain": result["domain"],
            "event_id": result["event_id"],
            "action": result["gate"].get("final_action"),
            "tier": result["gate"].get("autonomy_tier"),
            "risk_level": result["risk"].get("risk_level"),
        },
    )
    if result.get("execution") and result["execution"].get("executed"):
        bus.publish("execution", result["execution"])
    if result.get("incident") is not None:
        bus.publish("incident.updated", result["incident"])

    llm_worker = getattr(state, "llm_worker", None)
    if (
        llm_worker is not None
        and result["gate"].get("autonomy_tier") == "ASSIST"
        and result["risk"].get("risk_level") == "HIGH"
    ):
        llm_worker.enqueue(result["audit_id"], auto=True)

    return EventSubmitResponse(result=result)


@router.get(
    "/api/stream",
    summary="Server-Sent Events (SSE) stream of control-plane updates",
)
async def stream_events(
    request: Request,
    _: dict = Depends(require_viewer),
) -> StreamingResponse:
    bus = request.app.state.event_bus
    bus.set_loop(asyncio.get_running_loop())
    q = bus.subscribe()

    async def _gen() -> AsyncGenerator[str, None]:
        try:
            yield ": connected\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    evt = await asyncio.wait_for(q.get(), timeout=15.0)
                    yield format_sse(evt)
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            bus.unsubscribe(q)

    return StreamingResponse(
        _gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )

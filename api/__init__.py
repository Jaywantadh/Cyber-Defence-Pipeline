"""FastAPI Control Plane for Cyber Defense AI (Phase 2B).

NOTE: Must be run with exactly ONE worker (e.g. `uvicorn api.main:app --workers 1`)
because the SSE event bus (`api.events.EventBus`) is in-process.
"""

"""FastAPI Control Plane Application (Phase 2B).

IMPORTANT: Run with exactly ONE worker:
    uvicorn api.main:app --host 127.0.0.1 --port 8000 --workers 1
The SSE EventBus (`api.events.EventBus`) and write lock are in-process.
"""

from contextlib import asynccontextmanager
from datetime import datetime, timezone
import json
import logging
import math
from pathlib import Path
import sqlite3
import sys
import threading
import time
from typing import Any, Dict, Optional
import uuid

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import joblib

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from api.auth import ApiError, seed_admin_user
from api.eval_runner import EvaluationRunner
from api.events import EventBus
from api.llm_worker import LLMWorker
from api.routers import (
    analytics_router,
    auth_router,
    decisions_router,
    evaluation_router,
    events_router,
    governance_router,
    incidents_router,
    overview_router,
    simulator_router,
)
from api.schemas import HealthResponse, ReadyResponse
from api.settings import Settings, validate_startup_security
from api.simulator import SimulatorService
from modules.audit_log import get_connection, init_db
from modules.model_loader import load_models
from modules.policy import get_active

logger = logging.getLogger("cyber_defense.api")


def load_and_verify_models(models_dir: str) -> Dict[str, Any]:
    """Loads the 3 trained classifiers with n_jobs=1 and verifies feature alignment."""
    return load_models(models_dir=models_dir, n_jobs=1)


def create_app(
    settings_override: Optional[Settings] = None,
    models_override: Optional[Dict[str, Any]] = None,
    auto_build_pools: bool = True,
) -> FastAPI:
    """Builds and configures the FastAPI application."""

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        settings = settings_override or Settings()
        validate_startup_security(settings)

        models = models_override if models_override is not None else load_and_verify_models(settings.models_dir)

        try:
            init_db(settings.db_path)
            with get_connection(settings.db_path) as conn:
                conn.execute("SELECT 1").fetchone()
        except Exception as exc:
            raise RuntimeError(
                f"Database initialization/read failed at '{settings.db_path}': {exc}. "
                f"Remediation: check permissions or run `python -c \"from modules.audit_log import init_db; init_db('{settings.db_path}')\"`."
            ) from exc

        seed_admin_user(settings.db_path, settings.admin_username, settings.admin_password or "")
        _ = get_active(db_path=settings.db_path)

        write_lock = threading.Lock()
        event_bus = EventBus(max_queue_size=settings.sse_client_queue_maxsize)
        analytics_cache = analytics_router.AnalyticsCache(ttl_seconds=5.0)
        event_bus.add_publish_listener(analytics_cache.invalidate)
        llm_worker = LLMWorker(db_path=settings.db_path, event_bus=event_bus)
        simulator = SimulatorService(
            models=models,
            db_path=settings.db_path,
            write_lock=write_lock,
            event_bus=event_bus,
            llm_worker=llm_worker,
            auto_build_pools=auto_build_pools,
        )
        eval_runner = EvaluationRunner(event_bus=event_bus)

        app.state.settings = settings
        app.state.models = models
        app.state.write_lock = write_lock
        app.state.event_inflight = 0
        app.state.event_bus = event_bus
        app.state.analytics_cache = analytics_cache
        app.state.llm_worker = llm_worker
        app.state.simulator = simulator
        app.state.eval_runner = eval_runner
        try:
            yield
        finally:
            simulator.stop(timeout=5.0)
            llm_worker.stop(timeout=5.0)
            eval_runner.wait(timeout=2.0)

    app = FastAPI(
        title="Cyber Defense AI Control Plane",
        version="2.0.0",
        description="Single-worker SOC control plane (`uvicorn api.main:app --workers 1`).",
        lifespan=lifespan,
    )

    init_settings = settings_override or Settings()
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[init_settings.gui_origin],
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def request_id_and_json_logging(request: Request, call_next):
        req_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex
        request.state.request_id = req_id
        t0 = time.perf_counter()
        response = await call_next(request)
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        response.headers["X-Request-ID"] = req_id
        log_record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "request_id": req_id,
            "method": request.method,
            "path": request.url.path,
            "status": response.status_code,
            "duration_ms": duration_ms,
        }
        logger.info(json.dumps(log_record))
        return response

    def _error_response(
        status_code: int, code: str, message: str, details: Any = None, req_id: Optional[str] = None
    ) -> JSONResponse:
        headers = {"X-Request-ID": req_id} if req_id else {}
        return JSONResponse(
            status_code=status_code,
            content={"error": {"code": code, "message": message, "details": details}},
            headers=headers,
        )

    @app.exception_handler(ApiError)
    async def handle_api_error(request: Request, exc: ApiError) -> JSONResponse:
        return _error_response(
            exc.status_code,
            exc.code,
            exc.message,
            exc.details,
            getattr(request.state, "request_id", None),
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        def _sanitize(obj: Any) -> Any:
            if isinstance(obj, float):
                return obj if math.isfinite(obj) else str(obj)
            if isinstance(obj, dict):
                return {k: _sanitize(v) for k, v in obj.items()}
            if isinstance(obj, list):
                return [_sanitize(v) for v in obj]
            if isinstance(obj, tuple):
                return [_sanitize(v) for v in obj]
            return obj

        safe_details = json.loads(json.dumps(_sanitize(exc.errors()), default=str))
        return _error_response(
            422,
            "VALIDATION_ERROR",
            "Request validation failed.",
            safe_details,
            getattr(request.state, "request_id", None),
        )

    @app.exception_handler(HTTPException)
    async def handle_http_error(request: Request, exc: HTTPException) -> JSONResponse:
        return _error_response(
            exc.status_code,
            f"HTTP_{exc.status_code}",
            str(exc.detail),
            None,
            getattr(request.state, "request_id", None),
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        logger.error(
            json.dumps(
                {
                    "ts": datetime.now(timezone.utc).isoformat(),
                    "request_id": getattr(request.state, "request_id", None),
                    "error": str(exc),
                }
            ),
            exc_info=True,
        )
        return _error_response(
            500,
            "INTERNAL_ERROR",
            "Internal server error.",
            None,
            getattr(request.state, "request_id", None),
        )

    @app.get(
        "/api/health",
        response_model=HealthResponse,
        summary="Liveness check",
        tags=["system"],
    )
    def health() -> HealthResponse:
        return HealthResponse(status="ok")

    @app.get(
        "/api/ready",
        response_model=ReadyResponse,
        summary="Readiness check (models loaded + DB readable)",
        tags=["system"],
    )
    def ready(request: Request) -> ReadyResponse:
        models = getattr(request.app.state, "models", None)
        settings = getattr(request.app.state, "settings", None)
        if not models or settings is None:
            raise ApiError(503, "NOT_READY", "Models or settings not initialized.")
        try:
            with get_connection(settings.db_path) as conn:
                conn.execute("SELECT 1").fetchone()
            policy = get_active(db_path=settings.db_path)
        except sqlite3.Error as exc:
            raise ApiError(503, "DB_NOT_READY", f"Database check failed: {exc}") from exc
        return ReadyResponse(
            status="ready",
            models_loaded=sorted(models.keys()),
            db_ok=True,
            policy_version=int(policy.get("version", 0)),
        )

    app.include_router(auth_router.router)
    app.include_router(overview_router.router)
    app.include_router(decisions_router.router)
    app.include_router(incidents_router.router)
    app.include_router(events_router.router)
    app.include_router(governance_router.router)
    app.include_router(simulator_router.router)
    app.include_router(evaluation_router.router)
    app.include_router(analytics_router.router)
    return app


app = create_app()

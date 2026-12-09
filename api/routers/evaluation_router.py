"""Evaluation Runner Routes (Phase 2C)."""

from fastapi import APIRouter, Depends, Request

from api.auth import ApiError, require_admin, require_csrf_header, require_viewer

router = APIRouter(tags=["evaluation"])


@router.post(
    "/api/evaluation/run",
    response_model=dict,
    summary="Start a background evaluation benchmark run (ADMIN, single-flight)",
    dependencies=[Depends(require_csrf_header)],
)
def start_evaluation(request: Request, _: dict = Depends(require_admin)) -> dict:
    started, st = request.app.state.eval_runner.start_run()
    if not started:
        raise ApiError(
            409,
            "EVALUATION_ALREADY_RUNNING",
            "An evaluation run is already in progress.",
            details=st,
        )
    return st


@router.get(
    "/api/evaluation/status",
    response_model=dict,
    summary="Get background evaluation run status",
)
def get_evaluation_status(request: Request, _: dict = Depends(require_viewer)) -> dict:
    return request.app.state.eval_runner.status()


@router.get(
    "/api/evaluation",
    response_model=dict,
    summary="Get latest evaluation result JSON and markdown report path",
)
def get_latest_evaluation(request: Request, _: dict = Depends(require_viewer)) -> dict:
    latest = request.app.state.eval_runner.get_latest()
    if latest is None:
        raise ApiError(
            404,
            "EVALUATION_NOT_FOUND",
            "No evaluation results available yet. Trigger POST /api/evaluation/run.",
        )
    return latest

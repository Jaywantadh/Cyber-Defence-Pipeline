"""Simulator Control Routes (Phase 2C, ANALYST+)."""

from typing import Union
from fastapi import APIRouter, Depends, Request

from api.auth import require_analyst, require_csrf_header, require_viewer
from api.simulator import BurstRequest, CampaignConfig, ReplayConfig

router = APIRouter(tags=["simulator"])


@router.get(
    "/api/simulator",
    response_model=dict,
    summary="Get simulator status and active configuration",
)
def get_simulator_status(request: Request, _: dict = Depends(require_viewer)) -> dict:
    return request.app.state.simulator.status()


@router.post(
    "/api/simulator/start",
    response_model=dict,
    summary="Start simulator in replay or campaign mode (idempotent)",
    dependencies=[Depends(require_csrf_header)],
)
def start_simulator(
    body: Union[ReplayConfig, CampaignConfig],
    request: Request,
    _: dict = Depends(require_analyst),
) -> dict:
    return request.app.state.simulator.start(body)


@router.post(
    "/api/simulator/pause",
    response_model=dict,
    summary="Pause running simulator (idempotent)",
    dependencies=[Depends(require_csrf_header)],
)
def pause_simulator(request: Request, _: dict = Depends(require_analyst)) -> dict:
    return request.app.state.simulator.pause()


@router.post(
    "/api/simulator/resume",
    response_model=dict,
    summary="Resume paused simulator (idempotent)",
    dependencies=[Depends(require_csrf_header)],
)
def resume_simulator(request: Request, _: dict = Depends(require_analyst)) -> dict:
    return request.app.state.simulator.resume()


@router.post(
    "/api/simulator/stop",
    response_model=dict,
    summary="Stop simulator and return to IDLE (idempotent)",
    dependencies=[Depends(require_csrf_header)],
)
def stop_simulator(request: Request, _: dict = Depends(require_analyst)) -> dict:
    return request.app.state.simulator.stop()


@router.post(
    "/api/simulator/burst",
    response_model=dict,
    summary="Inject N attack events for a chosen domain",
    dependencies=[Depends(require_csrf_header)],
)
def trigger_burst(
    body: BurstRequest,
    request: Request,
    _: dict = Depends(require_analyst),
) -> dict:
    return request.app.state.simulator.burst(body)

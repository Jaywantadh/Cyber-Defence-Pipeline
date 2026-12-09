"""Analytics API Routes with 5s TTL Cache & SQL Aggregates (Phase 2D)."""

import threading
import time
from typing import Any, Callable, Dict, List, Literal, Optional
from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel

from api.auth import require_viewer
from modules.analytics import (
    get_analytics_assets_risk,
    get_analytics_attack_matrix,
    get_analytics_funnel,
    get_analytics_heatmap,
    get_analytics_outcomes,
    get_analytics_response_times,
    get_analytics_risk_distribution,
    get_analytics_summary,
    get_analytics_timeseries,
)

router = APIRouter(tags=["analytics"])

WindowType = Literal["1h", "24h", "7d", "30d"]

MUTATION_EVENTS = frozenset({
    "decision.created",
    "decision.decided",
    "execution",
    "undo",
    "incident.updated",
    "policy.changed",
    "autonomy.changed",
    "simulator.status",
})


class AnalyticsCache:
    """Thread-safe 5s TTL cache invalidated by mutation events."""

    def __init__(self, ttl_seconds: float = 5.0, clock_fn: Callable[[], float] = time.monotonic) -> None:
        self._ttl = ttl_seconds
        self._clock = clock_fn
        self._lock = threading.Lock()
        self._store: Dict[str, tuple[float, Any]] = {}

    def get_or_compute(self, key: str, fn: Callable[[], Any]) -> Any:
        now = self._clock()
        with self._lock:
            entry = self._store.get(key)
            if entry is not None and (now - entry[0]) < self._ttl:
                return entry[1]
        val = fn()
        with self._lock:
            self._store[key] = (self._clock(), val)
        return val

    def invalidate(self, event_type: Optional[str] = None) -> None:
        if event_type is None or event_type in MUTATION_EVENTS:
            with self._lock:
                self._store.clear()


class KpiMetric(BaseModel):
    value: float
    previous_period: float
    delta: float
    sparkline: List[float]


class AnalyticsSummaryResponse(BaseModel):
    window: str
    decisions: KpiMetric
    pending_review: KpiMetric
    autonomous_actions: KpiMetric
    false_action_rate: KpiMetric
    mean_seconds_to_respond: KpiMetric
    analyst_accuracy: KpiMetric


class TimeseriesPoint(BaseModel):
    bucket: str
    counts: Dict[str, int]


class TimeseriesAnnotation(BaseModel):
    ts: str
    type: str
    detail: Optional[str] = None


class AnalyticsTimeseriesResponse(BaseModel):
    window: str
    bucket_seconds: int
    group: str
    points: List[TimeseriesPoint]
    annotations: List[TimeseriesAnnotation]


class FunnelNode(BaseModel):
    id: str
    value: int


class FunnelLink(BaseModel):
    source: str
    target: str
    value: int


class AnalyticsFunnelResponse(BaseModel):
    window: str
    total_events: int
    nodes: List[FunnelNode]
    links: List[FunnelLink]


class HeatmapCell(BaseModel):
    x: str
    source: str
    count: int


class AnalyticsHeatmapResponse(BaseModel):
    window: str
    x_axis: str
    cells: List[HeatmapCell]


class AnalyticsRiskDistributionResponse(BaseModel):
    window: str
    bins: int
    edges: List[float]
    by_source: Dict[str, List[int]]


class AttackTechniqueCount(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    count: int


class AnalyticsAttackMatrixResponse(BaseModel):
    window: str
    basis: str
    techniques: List[AttackTechniqueCount]


class ResponseTimeStats(BaseModel):
    count: int
    p50: Optional[float] = None
    p90: Optional[float] = None
    p95: Optional[float] = None
    histogram: Dict[str, int]


class AnalyticsResponseTimesResponse(BaseModel):
    window: str
    time_to_decision: ResponseTimeStats
    time_to_execution: ResponseTimeStats


class AnalyticsOutcomesResponse(BaseModel):
    window: str
    uses_dataset_labels: bool
    totals: Dict[str, int]
    false_action_rate: float
    analyst_accuracy: float
    series: List[TimeseriesPoint]


class AssetRiskItem(BaseModel):
    asset_id: str
    role: Optional[str] = None
    criticality_tier: Optional[int] = None
    decisions: int
    max_risk: float
    open_incidents: int
    sim_states: List[Dict[str, Any]]


class AnalyticsAssetsRiskResponse(BaseModel):
    window: str
    assets: List[AssetRiskItem]


def _cached(request: Request, key: str, fn: Callable[[], Any]) -> Any:
    cache: Optional[AnalyticsCache] = getattr(request.app.state, "analytics_cache", None)
    if cache is None:
        return fn()
    return cache.get_or_compute(key, fn)


@router.get(
    "/api/analytics/summary",
    response_model=AnalyticsSummaryResponse,
    summary="Return KPI summary with previous-period delta and <=24-point sparklines",
)
def analytics_summary(
    request: Request,
    window: WindowType = Query(default="24h"),
    _: dict = Depends(require_viewer),
) -> AnalyticsSummaryResponse:
    db_path = request.app.state.settings.db_path
    data = _cached(request, f"summary:{window}", lambda: get_analytics_summary(db_path, window=window))
    return AnalyticsSummaryResponse(**data)


@router.get(
    "/api/analytics/timeseries",
    response_model=AnalyticsTimeseriesResponse,
    summary="Return bucketed time-series counts and governance/simulator annotations",
)
def analytics_timeseries(
    request: Request,
    window: WindowType = Query(default="24h"),
    group: Literal["tier", "source", "risk_level"] = Query(default="tier"),
    _: dict = Depends(require_viewer),
) -> AnalyticsTimeseriesResponse:
    db_path = request.app.state.settings.db_path
    data = _cached(
        request,
        f"ts:{window}:{group}",
        lambda: get_analytics_timeseries(db_path, window=window, group=group),
    )
    return AnalyticsTimeseriesResponse(**data)


@router.get(
    "/api/analytics/funnel",
    response_model=AnalyticsFunnelResponse,
    summary="Return Sankey funnel nodes and conserving links across decision stages",
)
def analytics_funnel(
    request: Request,
    window: WindowType = Query(default="24h"),
    _: dict = Depends(require_viewer),
) -> AnalyticsFunnelResponse:
    db_path = request.app.state.settings.db_path
    data = _cached(request, f"funnel:{window}", lambda: get_analytics_funnel(db_path, window=window))
    return AnalyticsFunnelResponse(**data)


@router.get(
    "/api/analytics/heatmap",
    response_model=AnalyticsHeatmapResponse,
    summary="Return hour/day by source event matrix",
)
def analytics_heatmap(
    request: Request,
    window: WindowType = Query(default="24h"),
    x: Literal["hour", "day"] = Query(default="hour"),
    _: dict = Depends(require_viewer),
) -> AnalyticsHeatmapResponse:
    db_path = request.app.state.settings.db_path
    data = _cached(
        request,
        f"heatmap:{window}:{x}",
        lambda: get_analytics_heatmap(db_path, window=window, x=x),
    )
    return AnalyticsHeatmapResponse(**data)


@router.get(
    "/api/analytics/risk-distribution",
    response_model=AnalyticsRiskDistributionResponse,
    summary="Return risk score histogram per telemetry source",
)
def analytics_risk_distribution(
    request: Request,
    window: WindowType = Query(default="24h"),
    bins: int = Query(default=20, ge=1, le=100),
    _: dict = Depends(require_viewer),
) -> AnalyticsRiskDistributionResponse:
    db_path = request.app.state.settings.db_path
    data = _cached(
        request,
        f"riskdist:{window}:{bins}",
        lambda: get_analytics_risk_distribution(db_path, window=window, bins=bins),
    )
    return AnalyticsRiskDistributionResponse(**data)


@router.get(
    "/api/analytics/attack-matrix",
    response_model=AnalyticsAttackMatrixResponse,
    summary="Return inferred ATT&CK tactic/technique counts (inferred, not ground truth)",
)
def analytics_attack_matrix(
    request: Request,
    window: WindowType = Query(default="24h"),
    _: dict = Depends(require_viewer),
) -> AnalyticsAttackMatrixResponse:
    db_path = request.app.state.settings.db_path
    data = _cached(
        request,
        f"attck:{window}",
        lambda: get_analytics_attack_matrix(db_path, window=window),
    )
    return AnalyticsAttackMatrixResponse(**data)


@router.get(
    "/api/analytics/response-times",
    response_model=AnalyticsResponseTimesResponse,
    summary="Return p50/p90/p95 and histograms for time-to-decision and time-to-execution",
)
def analytics_response_times(
    request: Request,
    window: WindowType = Query(default="24h"),
    _: dict = Depends(require_viewer),
) -> AnalyticsResponseTimesResponse:
    db_path = request.app.state.settings.db_path
    data = _cached(
        request,
        f"resptimes:{window}",
        lambda: get_analytics_response_times(db_path, window=window),
    )
    return AnalyticsResponseTimesResponse(**data)


@router.get(
    "/api/analytics/outcomes",
    response_model=AnalyticsOutcomesResponse,
    summary="Return bucketed outcome metrics using dataset ground-truth labels",
)
def analytics_outcomes(
    request: Request,
    window: WindowType = Query(default="24h"),
    _: dict = Depends(require_viewer),
) -> AnalyticsOutcomesResponse:
    db_path = request.app.state.settings.db_path
    data = _cached(
        request,
        f"outcomes:{window}",
        lambda: get_analytics_outcomes(db_path, window=window),
    )
    return AnalyticsOutcomesResponse(**data)


@router.get(
    "/api/analytics/assets/risk",
    response_model=AnalyticsAssetsRiskResponse,
    summary="Return per-asset decision counts, max risk, open incidents, and sim state",
)
def analytics_assets_risk(
    request: Request,
    window: WindowType = Query(default="24h"),
    _: dict = Depends(require_viewer),
) -> AnalyticsAssetsRiskResponse:
    db_path = request.app.state.settings.db_path
    data = _cached(
        request,
        f"assetsrisk:{window}",
        lambda: get_analytics_assets_risk(db_path, window=window),
    )
    return AnalyticsAssetsRiskResponse(**data)

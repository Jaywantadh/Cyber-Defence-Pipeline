"""Pydantic v2 Request & Response Schemas for the Cyber Defense API (Phase 2B)."""

import math
import re
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SAFE_STR_RE = re.compile(r"^[A-Za-z0-9_.\-\\/:@ ]+$")
MAX_FIELD_LEN = 128


class ErrorDetail(BaseModel):
    code: str
    message: str
    details: Optional[Any] = None


class ErrorResponse(BaseModel):
    error: ErrorDetail


class HealthResponse(BaseModel):
    status: Literal["ok"]
    service: str = "cyber-defense-api"


class ReadyResponse(BaseModel):
    status: Literal["ready"]
    models_loaded: List[str]
    db_ok: bool
    policy_version: int


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=256)


class UserOut(BaseModel):
    id: int
    username: str
    role: Literal["VIEWER", "ANALYST", "ADMIN"]
    created_at: str
    disabled: bool


class UserCreateRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(..., min_length=8, max_length=256)
    role: Literal["VIEWER", "ANALYST", "ADMIN"]


class UserPatchRequest(BaseModel):
    role: Optional[Literal["VIEWER", "ANALYST", "ADMIN"]] = None
    disabled: Optional[bool] = None
    password: Optional[str] = Field(default=None, min_length=8, max_length=256)


class OverviewResponse(BaseModel):
    total_decisions: int
    pending_count: int
    counts_by_tier: Dict[str, int]
    counts_by_decision: Dict[str, int]
    counts_by_source: Dict[str, int]
    autonomy: Dict[str, Any]
    chain_status: Dict[str, Any]
    hourly_series_24h: List[Dict[str, Any]]


class OutcomeMetricsResponse(BaseModel):
    total_outcomes: int
    by_outcome: Dict[str, int]
    autonomous_outcomes: Dict[str, int]
    false_positive_disruption_rate: float


class QueueItem(BaseModel):
    id: int
    event_id: Any
    timestamp: Optional[str] = None
    source_agent: Optional[str] = None
    proposed_action: Optional[str] = None
    final_action: Optional[str] = None
    risk_score: Optional[float] = None
    risk_level: Optional[str] = None
    autonomy_tier: Optional[str] = None
    gate_decision: Optional[str] = None
    human_decision: Optional[str] = None
    target_entity: Optional[str] = None
    asset_id: Optional[str] = None
    campaign_id: Optional[str] = None
    priority: float
    group_key: str
    asset_role: Optional[str] = None
    asset_tier: Optional[int] = None
    red_team_verdict: Optional[str] = None
    autonomy_blocked_by: Optional[List[str]] = None


class QueueResponse(BaseModel):
    items: List[QueueItem]
    total: int


class DecisionsListResponse(BaseModel):
    items: List[Dict[str, Any]]
    next_cursor: Optional[int] = None


class DecisionDetailResponse(BaseModel):
    decision: Dict[str, Any]
    asset_context: Optional[Dict[str, Any]] = None
    attck_mapping: Optional[Dict[str, Any]] = None
    d3fend_mapping: Optional[Dict[str, Any]] = None
    feature_contribution: List[Dict[str, Any]] = Field(default_factory=list)
    llm_explanation: Optional[str] = None
    llm_groundedness: Optional[Dict[str, Any]] = None
    red_team: List[Dict[str, Any]] = Field(default_factory=list)
    counterfactual: List[Dict[str, Any]] = Field(default_factory=list)
    human_decision: Dict[str, Any]
    execution: Optional[Dict[str, Any]] = None
    outcome: Optional[Dict[str, Any]] = None
    chain_events: List[Dict[str, Any]] = Field(default_factory=list)


class DecideRequest(BaseModel):
    decision: Literal["APPROVED", "REJECTED", "OVERRIDDEN"]
    note: Optional[str] = Field(default=None, max_length=1000)
    override_action: Optional[str] = Field(default=None, max_length=64)


class DecideResponse(BaseModel):
    audit_id: int
    recorded: bool
    decision: str
    analyst_id: str
    execution: Optional[Dict[str, Any]] = None


class BulkDecideRequest(BaseModel):
    ids: List[int] = Field(..., min_length=1, max_length=200)
    decision: Literal["APPROVED", "REJECTED"]
    note: str = Field(..., min_length=1, max_length=1000)


class BulkDecideItemResult(BaseModel):
    audit_id: int
    ok: bool
    reason: str
    execution: Optional[Dict[str, Any]] = None


class BulkDecideResponse(BaseModel):
    results: List[BulkDecideItemResult]


class UndoResponse(BaseModel):
    undone: bool
    audit_id: int
    reason: Optional[str] = None
    detail: Dict[str, Any] = Field(default_factory=dict)


class ChallengeResponse(BaseModel):
    audit_id: int
    heuristic: Dict[str, Any]
    llm: Optional[Dict[str, Any]] = None
    combined_verdict: str


class IncidentDecideRequest(BaseModel):
    decision: Literal["APPROVED", "REJECTED", "OVERRIDDEN"]
    note: Optional[str] = Field(default=None, max_length=1000)
    override_action: Optional[str] = Field(default=None, max_length=64)


class IncidentDecideResponse(BaseModel):
    incident_id: int
    stopped_early: bool
    results: List[Dict[str, Any]]


class IncidentsListResponse(BaseModel):
    items: List[Dict[str, Any]]
    next_cursor: Optional[int] = None


class IncidentDetailResponse(BaseModel):
    incident: Dict[str, Any]
    members: List[Dict[str, Any]]


def _validate_safe_str(val: Any, field_name: str) -> str:
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"Field '{field_name}' must be a non-empty string.")
    if len(val) > MAX_FIELD_LEN:
        raise ValueError(f"Field '{field_name}' exceeds max length {MAX_FIELD_LEN}.")
    if not SAFE_STR_RE.match(val):
        raise ValueError(f"Field '{field_name}' contains disallowed characters.")
    return val


class EventSubmitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain: Literal["NETWORK", "HOST", "IAM"]
    event: Dict[str, Any]
    label: Optional[str] = Field(default=None, max_length=MAX_FIELD_LEN)

    @field_validator("label")
    @classmethod
    def check_label(cls, v: Optional[str]) -> Optional[str]:
        if v is not None:
            _validate_safe_str(v, "label")
        return v

    @model_validator(mode="after")
    def validate_domain_event(self) -> "EventSubmitRequest":
        ev = self.event
        if not isinstance(ev, dict):
            raise ValueError("event must be a dictionary.")
        if ev.get("event_id") is None:
            raise ValueError("Missing required field 'event.event_id'.")

        if self.domain == "NETWORK":
            feats = ev.get("features")
            if not isinstance(feats, dict) or not feats:
                raise ValueError("NETWORK event requires a non-empty 'features' dict.")
            for k, v in feats.items():
                if not isinstance(k, str) or len(k) > MAX_FIELD_LEN:
                    raise ValueError(f"Invalid feature key: {k!r}")
                if isinstance(v, bool) or not isinstance(v, (int, float)):
                    raise ValueError(f"Feature '{k}' must be a finite number.")
                if not math.isfinite(float(v)):
                    raise ValueError(f"Feature '{k}' must be finite (no NaN/Inf).")
        elif self.domain == "HOST":
            _validate_safe_str(ev.get("process_name"), "event.process_name")
            _validate_safe_str(ev.get("parent_process"), "event.parent_process")
            for opt in ("computer", "asset_id", "user"):
                if ev.get(opt) is not None:
                    _validate_safe_str(ev.get(opt), f"event.{opt}")
        elif self.domain == "IAM":
            _validate_safe_str(ev.get("auth_type"), "event.auth_type")
            _validate_safe_str(ev.get("logon_type"), "event.logon_type")
            _validate_safe_str(ev.get("auth_result"), "event.auth_result")
            for opt in ("user", "target_computer", "computer", "asset_id"):
                if ev.get(opt) is not None:
                    _validate_safe_str(ev.get(opt), f"event.{opt}")
        return self


class EventSubmitResponse(BaseModel):
    result: Dict[str, Any]


class AssetsResponse(BaseModel):
    assets: List[Dict[str, Any]]
    sim_state: Dict[str, Any]
    open_incidents: List[Dict[str, Any]]


class SimStateResponse(BaseModel):
    entities: List[Dict[str, Any]]
    counts: Dict[str, int]


class SimResetResponse(BaseModel):
    cleared: int
    simulated: bool = True


class AuditVerifyResponse(BaseModel):
    ok: bool
    events: int
    first_bad_seq: Optional[int] = None
    reason: Optional[str] = None
    head_hash: Optional[str] = None


class AuditHeadResponse(BaseModel):
    seq: int
    hash: Optional[str] = None
    events: int


class AuditChainResponse(BaseModel):
    items: List[Dict[str, Any]]
    next_cursor: Optional[int] = None


class PolicyResponse(BaseModel):
    policy: Dict[str, Any]


class PolicyVersionsResponse(BaseModel):
    versions: List[Dict[str, Any]]


class PolicyUpdateRequest(BaseModel):
    changes: Dict[str, Any]
    reason: str = Field(..., min_length=1, max_length=500)


class PolicyRollbackRequest(BaseModel):
    version: int = Field(..., ge=0)
    reason: str = Field(..., min_length=1, max_length=500)


class AutonomyStatusResponse(BaseModel):
    allow_autonomous_act: bool
    circuit_breaker_open: bool
    circuit_breaker_reason: Optional[str] = None
    autonomous_last_hour: int
    autonomous_max_per_hour: int


class BreakerResetRequest(BaseModel):
    reason: str = Field(..., min_length=1, max_length=500)


class NotificationsLogResponse(BaseModel):
    items: List[Dict[str, Any]]
    next_cursor: Optional[int] = None

"""Canonical Single-Event Processing Pipeline (Phase 2A).

Provides `process_event(...)` as the single deterministic code path for
validating, detecting, proposing actions, scoring risk, evaluating the safety
gate, finalizing autonomy, building explainability/red-team/counterfactual
advisories (no LLM calls), logging to the audit chain, executing eligible ACT
decisions, and correlating incidents.
"""

from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Tuple, Union

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from modules.audit_log import log_decision
from modules.autonomy import finalize_tier
from modules.correlator import correlate_event
from modules.detection import detect as network_detect
from modules.explainability import build_explainability_report, infer_attack_hint
from modules.host_agent import propose_action as host_propose
from modules.host_detection import detect as host_detect
from modules.iam_agent import propose_action as iam_propose
from modules.iam_detection import detect as iam_detect
from modules.network_agent import propose_action as network_propose
from modules.notifier import notify
from modules.policy import get_active
from modules.red_team import counterfactual, heuristic_challenge, save_analysis
from modules.response_executor import maybe_autonomous_execute
from modules.risk_engine import compute_risk_score
from modules.safety_gate import evaluate_gate

VALID_DOMAINS = frozenset({"NETWORK", "HOST", "IAM"})


def _resolve_model(
    domain: str,
    models: Any,
) -> Tuple[Any, List[str]]:
    """Extracts (model, feature_columns) for `domain` from `models`."""
    if isinstance(models, dict):
        entry = models.get(domain)
        if entry is None:
            entry = models.get(domain.lower())
        if entry is None:
            raise ValueError(f"Missing model for domain '{domain}'")
    else:
        entry = models

    if isinstance(entry, tuple) and len(entry) == 2:
        model, feature_cols = entry
        return model, list(feature_cols)

    model = entry
    raw_cols = getattr(model, "feature_names_in_", None)
    feature_cols = list(raw_cols) if raw_cols is not None else []
    return model, feature_cols


def validate_event(domain: str, event: Any, model: Any = None) -> str:
    """Validates domain and required observable fields, raising ValueError on bad input."""
    dom = str(domain or "").upper()
    if dom not in VALID_DOMAINS:
        raise ValueError(f"Unsupported domain {domain!r}; expected one of {sorted(VALID_DOMAINS)}")

    if not isinstance(event, dict):
        raise ValueError("Malformed event: expected a dictionary")

    if event.get("event_id") is None:
        raise ValueError("Malformed event: missing required field 'event_id'")

    if dom == "NETWORK":
        features = event.get("features")
        if not isinstance(features, dict) or not features:
            raise ValueError("Malformed NETWORK event: missing or invalid field 'features'")
        if model is not None and hasattr(model, "feature_names_in_"):
            for col in model.feature_names_in_:
                if col == "Destination Port":
                    continue
                if col not in features or features[col] is None:
                    raise ValueError(f"Malformed NETWORK event: missing required feature '{col}'")
                val = features[col]
                if isinstance(val, bool) or not isinstance(val, (int, float)):
                    try:
                        float(val)
                    except (TypeError, ValueError) as exc:
                        raise ValueError(
                            f"Malformed NETWORK event: invalid non-numeric feature '{col}'"
                        ) from exc
    elif dom == "HOST":
        for field in ("process_name", "parent_process"):
            val = event.get(field)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"Malformed HOST event: missing or invalid field '{field}'")
    elif dom == "IAM":
        for field in ("auth_type", "logon_type", "auth_result"):
            val = event.get(field)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"Malformed IAM event: missing or invalid field '{field}'")

    return dom


def process_event(
    domain: str,
    event: Dict[str, Any],
    *,
    models: Any,
    db_path: Union[str, Path] = "logs/audit.db",
    policy: Optional[Dict[str, Any]] = None,
    source: str = "direct",
    campaign_id: Optional[str] = None,
    campaign_stage: Optional[str] = None,
) -> Dict[str, Any]:
    """Runs the complete single-event defense pipeline without any LLM calls."""
    dom = str(domain or "").upper()
    if dom not in VALID_DOMAINS:
        raise ValueError(f"Unsupported domain {domain!r}; expected one of {sorted(VALID_DOMAINS)}")

    model, feature_cols = _resolve_model(dom, models)
    validate_event(dom, event, model=model)

    active_policy = policy if policy is not None else get_active(db_path=db_path)

    # 1. Detect
    if dom == "NETWORK":
        detection = network_detect(model, event)
        proposal = network_propose(detection, event)
    elif dom == "HOST":
        detection = host_detect(model, feature_cols, event)
        proposal = host_propose(detection, event)
    else:
        detection = iam_detect(model, feature_cols, event)
        proposal = iam_propose(detection, event)

    # 2. Risk & Safety Gate & Autonomy
    risk_result = compute_risk_score(proposal, policy=active_policy)
    gate_result = evaluate_gate(risk_result, policy=active_policy)
    gate_result = finalize_tier(
        gate_result,
        risk_result,
        db_path=db_path,
        domain=dom,
        event=event,
        detection=detection,
        proposal=proposal,
        policy=active_policy,
    )

    # 3. Observable-only ATT&CK/D3FEND inference & explainability
    attack_hint = infer_attack_hint(dom, event, proposal)
    explainability = build_explainability_report(
        detection_result=detection,
        event=event,
        model=model,
        feature_columns=feature_cols,
        label=attack_hint["label"],
        action=gate_result.get("final_action"),
    )
    explainability["attack_hint"] = attack_hint

    # 4. Offline deterministic red-team & counterfactual (no LLM calls)
    red_team = heuristic_challenge(
        domain=dom,
        event=event,
        detection=detection,
        proposal=proposal,
        risk_result=risk_result,
    )
    cf_result = counterfactual(
        domain=dom,
        event=event,
        detection=detection,
        proposal=proposal,
        risk_result=risk_result,
        attack_label=attack_hint["label"],
        use_event_label=False,
        allow_llm=False,
    )

    # 5. Audit log
    attck = explainability.get("attck_mapping") or {}
    d3fend = explainability.get("d3fend_mapping") or {}
    audit_id = log_decision(
        event=event,
        detection_result=detection,
        action_proposal=proposal,
        risk_result=risk_result,
        gate_result=gate_result,
        source_agent=dom,
        mitre_technique_id=attck.get("technique_id"),
        d3fend_corrective_id=d3fend.get("d3fend_id"),
        db_path=db_path,
        campaign_id=campaign_id,
        campaign_stage=campaign_stage,
    )

    if gate_result.get("final_action", "NO_ACTION") != "NO_ACTION":
        save_analysis(audit_id, "RED_TEAM", red_team, "heuristic", db_path=db_path)
        save_analysis(audit_id, "COUNTERFACTUAL", cf_result, "deterministic", db_path=db_path)

    # 6. Autonomous execution (ACT tier only)
    execution: Optional[Dict[str, Any]] = None
    if gate_result.get("autonomy_tier") == "ACT":
        execution = maybe_autonomous_execute(audit_id, db_path=db_path)

    # 7. High-risk ASSIST notification
    if gate_result.get("autonomy_tier") == "ASSIST" and risk_result.get("risk_level") == "HIGH":
        notify(
            "ESCALATION_HIGH",
            context={
                "event_id": event.get("event_id"),
                "source": dom,
                "action": gate_result.get("final_action"),
                "risk_level": risk_result.get("risk_level"),
                "tier": "ASSIST",
            },
            db_path=db_path,
            policy=active_policy,
        )

    # 8. Cross-domain incident correlation
    incident = correlate_event(
        audit_id=audit_id,
        domain=dom,
        event=event,
        gate_result=gate_result,
        campaign_id=campaign_id,
        db_path=db_path,
    )

    return {
        "domain": dom,
        "source_agent": dom,
        "source": source,
        "event_id": event.get("event_id"),
        "true_label": event.get("label"),
        "campaign_id": campaign_id,
        "campaign_stage": campaign_stage,
        "detection": detection,
        "proposal": proposal,
        "risk": risk_result,
        "gate": gate_result,
        "attack_hint": attack_hint,
        "explainability": explainability,
        "red_team": red_team,
        "counterfactual": cf_result,
        "audit_id": audit_id,
        "execution": execution,
        "incident": incident,
    }

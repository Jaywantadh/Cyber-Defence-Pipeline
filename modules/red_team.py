"""Red-Team Challenge & Counterfactual Advisory Module (Phase 1F).

ARCHITECTURAL NOTICE:
---------------------
Outputs from this module are strictly ADVISORY and must NEVER lower anyone's
caution. Heuristic challenges are deterministic, offline, and free. Optional
LLM challenges/narratives use prompt sanitization, groundedness checking, and
can only raise (never lower) the heuristic caution verdict.
"""

from datetime import datetime, timezone
from functools import lru_cache
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from typing import Any, Dict, List, Optional, Tuple, Union
import requests

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import config
from modules.asset_inventory import get_asset
from modules.audit_log import get_connection
from modules.explainability import get_attck_mapping, infer_attack_hint
from modules.guardrails import check_groundedness, sanitize_for_prompt
from modules.network_agent import HIGH_RATE_THRESHOLD

VERDICT_ORDER: Dict[str, int] = {
    "SUPPORTS": 0,
    "CAUTION": 1,
    "CHALLENGES": 2,
}

TACTIC_NEXT_STEPS: Dict[str, str] = {
    "Credential Access": "The attacker may harvest or crack valid credentials to authenticate across additional accounts or hosts.",
    "Defense Evasion": "The attacker may impair security controls, masquerade processes, or clear logs to remain undetected.",
    "Privilege Escalation": "The attacker may elevate to SYSTEM or administrative privileges to gain unrestricted host control.",
    "Discovery": "The attacker may enumerate local users, groups, shares, and network topology to identify high-value targets.",
    "Lateral Movement": "The attacker may pivot to adjacent workstations or servers using compromised credentials or remote services.",
}

_COMMAND_PATTERN = re.compile(
    r"(`[^`]+`|\b(?:powershell(?:\.exe)?|cmd(?:\.exe)?|bash|sh|taskkill|kill\s+-?\d*|netsh|iptables|sc\s+stop)\b[^\n.;]*)",
    re.IGNORECASE,
)


def _strip_commands(text: str) -> str:
    """Strips anything that reads like a CLI command from advisory LLM output."""
    if not text:
        return ""
    cleaned = _COMMAND_PATTERN.sub("[COMMAND_REDACTED]", text)
    return cleaned.strip()


@lru_cache(maxsize=1)
def _load_host_benign_priors() -> Dict[Tuple[str, str], float]:
    """Computes cached share of BENIGN rows per (process_name, parent_process) signature."""
    csv_path = PROJECT_ROOT / "data" / "raw" / "synthetic_host_events.csv"
    if csv_path.exists():
        from modules.host_dataset_generator import load_synthetic_host_events
        df = load_synthetic_host_events(csv_path)
    else:
        from modules.host_dataset_generator import generate_host_events
        df = generate_host_events(n_events=50000, attack_ratio=0.03, random_state=42)

    priors: Dict[Tuple[str, str], float] = {}
    grouped = df.groupby(["process_name", "parent_process"])["is_malicious"]
    for sig, series in grouped:
        benign_share = float((series == 0).mean())
        priors[(str(sig[0]), str(sig[1]))] = round(benign_share, 4)
    return priors


@lru_cache(maxsize=1)
def _load_iam_benign_priors() -> Dict[Tuple[str, str, str], float]:
    """Computes cached share of BENIGN rows per (auth_type, logon_type, auth_result) signature."""
    csv_path = PROJECT_ROOT / "data" / "raw" / "synthetic_iam_events.csv"
    if csv_path.exists():
        from modules.iam_dataset_generator import load_synthetic_iam_events
        df = load_synthetic_iam_events(csv_path)
    else:
        from modules.iam_dataset_generator import generate_iam_events
        df = generate_iam_events(n_events=50000, attack_ratio=0.03, random_state=42)

    priors: Dict[Tuple[str, str, str], float] = {}
    grouped = df.groupby(["auth_type", "logon_type", "auth_result"])["is_malicious"]
    for sig, series in grouped:
        benign_share = float((series == 0).mean())
        priors[(str(sig[0]), str(sig[1]), str(sig[2]))] = round(benign_share, 4)
    return priors


def heuristic_challenge(
    domain: str,
    event: Dict[str, Any],
    detection: Dict[str, Any],
    proposal: Dict[str, Any],
    risk_result: Dict[str, Any],
) -> Dict[str, Any]:
    """Deterministic, offline red-team challenge against a proposed defensive decision."""
    dom = str(domain or "UNKNOWN").upper()
    signals: List[str] = []

    conf = float(
        detection.get("confidence")
        if detection.get("confidence") is not None
        else risk_result.get("detection_confidence", 1.0)
    )
    if conf < 0.90:
        signals.append(f"Low detection confidence ({conf:.4f} < 0.90)")

    benign_prior: Optional[float] = None
    if dom == "HOST":
        proc = str(event.get("process_name", ""))
        parent = str(event.get("parent_process", ""))
        if proc and parent:
            benign_prior = _load_host_benign_priors().get((proc, parent))
            if benign_prior is not None and benign_prior >= 0.5:
                signals.append(f"signature is mostly benign in training data ({benign_prior * 100:.1f}%)")
    elif dom == "IAM":
        atype = str(event.get("auth_type", ""))
        ltype = str(event.get("logon_type", ""))
        ares = str(event.get("auth_result", ""))
        if atype and ltype and ares:
            benign_prior = _load_iam_benign_priors().get((atype, ltype, ares))
            if benign_prior is not None and benign_prior >= 0.5:
                signals.append(f"signature is mostly benign in training data ({benign_prior * 100:.1f}%)")

    asset_id = (
        (risk_result.get("asset_context") or {}).get("asset_id")
        or risk_result.get("asset_id")
        or proposal.get("asset_id")
    )
    if asset_id:
        asset = get_asset(str(asset_id))
        if asset is not None and int(asset.get("criticality_tier", 0)) >= 2:
            signals.append(f"Target asset '{asset_id}' is criticality tier 2 ({asset['role']})")

    action = proposal.get("action") or risk_result.get("action")
    reversible_actions = getattr(config, "REVERSIBLE_ACTIONS", set())
    if action and action != "NO_ACTION" and action not in reversible_actions:
        signals.append(f"Action '{action}' is not reversible")

    if dom == "NETWORK":
        features = event.get("features") if isinstance(event.get("features"), dict) else event
        fps = features.get("Flow Packets/s")
        if fps is not None:
            fps_val = float(fps)
            if (HIGH_RATE_THRESHOLD / 2.0) <= fps_val <= (HIGH_RATE_THRESHOLD * 2.0):
                signals.append(
                    f"Flow Packets/s ({fps_val:.2f}) is within 2x of HIGH_RATE_THRESHOLD ({HIGH_RATE_THRESHOLD})"
                )

    if (benign_prior is not None and benign_prior >= 0.5) or conf < 0.70:
        verdict = "CHALLENGES"
    elif signals:
        verdict = "CAUTION"
    else:
        verdict = "SUPPORTS"

    return {
        "verdict": verdict,
        "signals": signals,
        "benign_prior": benign_prior,
        "source": "heuristic",
    }


def _call_gemini_json(prompt: str, timeout_seconds: float = 10.0) -> Optional[Dict[str, Any]]:
    """Calls Gemini API for strict JSON advisory output, returning None on any failure."""
    if os.environ.get("DISABLE_LLM") == "1":
        return None
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        return None

    from modules.llm_reasoning import GEMINI_MODEL
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent"
    headers = {"x-goog-api-key": api_key, "Content-Type": "application/json"}
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "maxOutputTokens": 600,
            "temperature": 0.2,
            "responseMimeType": "application/json",
            "thinkingConfig": {"thinkingBudget": 0},
        },
    }
    try:
        resp = requests.post(url, headers=headers, json=payload, timeout=timeout_seconds)
        if resp.status_code != 200:
            return None
        data = resp.json()
        candidates = data.get("candidates", [])
        if not candidates:
            return None
        parts = candidates[0].get("content", {}).get("parts", [])
        if not parts or "text" not in parts[0]:
            return None
        parsed = json.loads(parts[0]["text"].strip())
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def _build_sanitized_evidence(
    domain: str,
    event: Dict[str, Any],
    detection: Dict[str, Any],
    proposal: Dict[str, Any],
    risk_result: Dict[str, Any],
) -> Tuple[str, Dict[str, Any]]:
    """Sanitizes untrusted event/proposal strings before prompt construction."""
    safe_domain = sanitize_for_prompt(str(domain), "domain")["sanitized_text"]
    safe_action = sanitize_for_prompt(str(proposal.get("action", "NO_ACTION")), "action")["sanitized_text"]
    safe_reason = sanitize_for_prompt(str(proposal.get("reason", "")), "reason")["sanitized_text"]
    hint = infer_attack_hint(domain, event, proposal)
    hint_label = hint.get("label") or "NONE"
    safe_hint = sanitize_for_prompt(f"{hint_label} ({hint['basis']})", "attack_hint")["sanitized_text"]
    safe_target = sanitize_for_prompt(str(proposal.get("target", "")), "target")["sanitized_text"]

    evidence_dict = {
        "domain": safe_domain,
        "event_id": event.get("event_id"),
        "action": safe_action,
        "risk_score": risk_result.get("risk_score"),
        "confidence": detection.get("confidence"),
        "attack_hint": safe_hint,
        "target": safe_target,
    }
    evidence_str = (
        f"Domain: {safe_domain}\n"
        f"Event ID: {event.get('event_id')}\n"
        f"Proposed Action: {safe_action}\n"
        f"Target: {safe_target}\n"
        f"Risk Score: {risk_result.get('risk_score')}\n"
        f"Confidence: {detection.get('confidence')}\n"
        f"Attack Hint: {safe_hint}\n"
        f"Reason: {safe_reason}\n"
    )
    return evidence_str, evidence_dict


def llm_challenge(
    domain: str,
    event: Dict[str, Any],
    detection: Dict[str, Any],
    proposal: Dict[str, Any],
    risk_result: Dict[str, Any],
    heuristic_result: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """Optional LLM red-team challenge; can only raise caution above heuristic verdict."""
    if os.environ.get("DISABLE_LLM") == "1":
        return None

    heur = heuristic_result or heuristic_challenge(domain, event, detection, proposal, risk_result)
    heur_verdict = heur["verdict"]
    evidence_str, evidence_dict = _build_sanitized_evidence(domain, event, detection, proposal, risk_result)

    prompt = (
        "You are a red-team security reviewer challenging an automated defense decision.\n"
        f"EVIDENCE:\n{evidence_str}\n"
        f"Heuristic Verdict: {heur_verdict}\n"
        "Return strict JSON with keys: false_positive_hypotheses (list of strings), "
        "missing_evidence (list of strings), verdict ('SUPPORTS'|'CAUTION'|'CHALLENGES'). "
        "Do NOT output any CLI commands."
    )
    parsed = _call_gemini_json(prompt)
    if parsed is None:
        return None

    llm_verdict = str(parsed.get("verdict", "")).upper()
    if llm_verdict not in VERDICT_ORDER:
        return None

    # Monotonic caution: LLM may only raise caution, never lower heuristic verdict
    final_verdict = (
        llm_verdict
        if VERDICT_ORDER[llm_verdict] > VERDICT_ORDER[heur_verdict]
        else heur_verdict
    )

    hypotheses = [_strip_commands(str(h)) for h in (parsed.get("false_positive_hypotheses") or [])]
    missing = [_strip_commands(str(m)) for m in (parsed.get("missing_evidence") or [])]
    combined_text = " ".join(hypotheses + missing)
    groundedness = check_groundedness(combined_text, evidence_dict)

    return {
        "verdict": final_verdict,
        "llm_raw_verdict": llm_verdict,
        "false_positive_hypotheses": hypotheses,
        "missing_evidence": missing,
        "groundedness": groundedness,
        "source": "llm",
    }


def counterfactual(
    domain: str,
    event: Dict[str, Any],
    detection: Dict[str, Any],
    proposal: Dict[str, Any],
    risk_result: Dict[str, Any],
    attack_label: Optional[str] = None,
    use_event_label: bool = True,
    allow_llm: bool = True,
) -> Dict[str, Any]:
    """Deterministic counterfactual advisory estimate (if_executed vs if_ignored)."""
    action = proposal.get("action") or risk_result.get("action") or "NO_ACTION"
    target = proposal.get("target") or f"event:{event.get('event_id')}"
    asset_id = (
        (risk_result.get("asset_context") or {}).get("asset_id")
        or risk_result.get("asset_id")
        or proposal.get("asset_id")
    )
    asset = get_asset(str(asset_id)) if asset_id else None
    reversible = action in getattr(config, "REVERSIBLE_ACTIONS", set())

    if_executed = {
        "target": target,
        "asset_role": asset["role"] if asset else "NETWORK_FLOW",
        "blast_radius": asset["blast_radius_norm"] if asset else 0.0,
        "neighbor_count": len(asset["neighbors"]) if asset else 0,
        "reversible": reversible,
        "undo_available": reversible,
    }

    label = attack_label if attack_label is not None else infer_attack_hint(domain, event, proposal).get("label")
    attck = get_attck_mapping(label)
    tactic_str = attck["tactic"] if attck else "Unknown"
    technique_str = (
        f"{attck['technique_id']} - {attck['technique_name']}" if attck else "Unmapped"
    )
    tactics = [t.strip() for t in tactic_str.split(",") if t.strip()]
    next_steps = {
        t: TACTIC_NEXT_STEPS.get(
            t, f"The attacker may advance {t.lower()} objectives against the target environment."
        )
        for t in tactics
    }

    if_ignored = {
        "attack_tactic": tactic_str,
        "technique": technique_str,
        "next_steps_by_tactic": next_steps,
    }

    llm_narrative = None
    if allow_llm and os.environ.get("DISABLE_LLM") != "1":
        evidence_str, evidence_dict = _build_sanitized_evidence(domain, event, detection, proposal, risk_result)
        prompt = (
            "Provide a 2-sentence advisory counterfactual narrative comparing executing vs ignoring.\n"
            f"EVIDENCE:\n{evidence_str}\n"
            "Return strict JSON: {\"narrative\": \"...\"}. Do NOT include CLI commands."
        )
        parsed = _call_gemini_json(prompt)
        if parsed and isinstance(parsed.get("narrative"), str):
            raw_nar = _strip_commands(parsed["narrative"])
            groundedness = check_groundedness(raw_nar, evidence_dict)
            llm_narrative = {"text": raw_nar, "groundedness": groundedness}

    return {
        "advisory_label": "advisory estimate, not a simulation",
        "if_executed": if_executed,
        "if_ignored": if_ignored,
        "llm_narrative": llm_narrative,
    }


def ensure_incident_analysis_table(conn: sqlite3.Connection) -> None:
    """Creates `incident_analysis` table if it does not exist."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS incident_analysis (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            audit_id INTEGER NOT NULL,
            kind TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            source TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )


def save_analysis(
    audit_id: int,
    kind: str,
    payload: Dict[str, Any],
    source: str,
    db_path: Union[str, Path] = "logs/audit.db",
) -> int:
    """Persists a RED_TEAM, COUNTERFACTUAL, or LLM_EXPLANATION advisory payload to `incident_analysis`."""
    if kind not in ("RED_TEAM", "COUNTERFACTUAL", "LLM_EXPLANATION"):
        raise ValueError(
            f"Invalid analysis kind '{kind}'. Must be 'RED_TEAM', 'COUNTERFACTUAL', or 'LLM_EXPLANATION'."
        )
    from modules.clock import utc_now_iso

    now_utc = utc_now_iso()
    payload_json = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    with get_connection(db_path) as conn:
        ensure_incident_analysis_table(conn)
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO incident_analysis (audit_id, kind, payload_json, source, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (audit_id, kind, payload_json, source, now_utc),
        )
        conn.commit()
        return int(cur.lastrowid)


def get_analysis(
    audit_id: int,
    kind: Optional[str] = None,
    db_path: Union[str, Path] = "logs/audit.db",
) -> List[Dict[str, Any]]:
    """Retrieves stored advisory analyses for `audit_id` (optionally filtered by `kind`)."""
    with get_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='incident_analysis'")
        if cur.fetchone() is None:
            return []
        if kind:
            cur.execute(
                "SELECT * FROM incident_analysis WHERE audit_id = ? AND kind = ? ORDER BY id ASC",
                (audit_id, kind),
            )
        else:
            cur.execute(
                "SELECT * FROM incident_analysis WHERE audit_id = ? ORDER BY id ASC",
                (audit_id,),
            )
        results = []
        for row in cur.fetchall():
            d = dict(row)
            d["payload"] = json.loads(d["payload_json"])
            results.append(d)
        return results

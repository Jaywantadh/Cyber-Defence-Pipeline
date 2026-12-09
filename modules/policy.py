"""Versioned Policy Management Module (Phase 1G).

Stores immutable policy versions in SQLite (`policy_versions` table) and records
every policy change (and rejected protected-invariant attempt) in `audit_chain`.
Secrets (webhook URLs, SMTP credentials) live strictly in `.env` / environment
variables and are NEVER stored in policy versions.
"""

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
from typing import Any, Dict, List, Optional, Tuple, Union

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import config
from modules.audit_chain import append_event, canonical_json, ensure_chain_table
from modules.audit_log import get_connection

PROTECTED_DESTRUCTIVE_ACTIONS = frozenset({
    "ISOLATE_FLOW",
    "TERMINATE_PROCESS",
    "RESET_CREDENTIALS",
})

PROTECTED_FORBIDDEN_KEYS = frozenset({
    "fail_open_unknown_action",
    "skip_missing_risk_check",
    "allow_human_decision_overwrite",
    "always_review_severity",
})

VALID_NOTIFY_EVENTS = frozenset({
    "ESCALATION_HIGH",
    "AUTONOMOUS_ACTION",
    "CIRCUIT_BREAKER_TRIPPED",
    "CHAIN_VERIFY_FAILED",
    "POLICY_CHANGED",
})


def get_default_policy() -> Dict[str, Any]:
    """Builds the default policy dictionary (version 0) from config.py."""
    return {
        "version": 0,
        "observe_threshold": 0.3,
        "high_risk_band": float(getattr(config, "RISK_THRESHOLD", 0.7)),
        "allow_autonomous_act": bool(getattr(config, "ALLOW_AUTONOMOUS_ACT", False)),
        "autonomous_min_confidence": float(getattr(config, "AUTONOMOUS_MIN_CONFIDENCE", 0.90)),
        "autonomous_max_per_hour": int(getattr(config, "AUTONOMOUS_MAX_PER_HOUR", 20)),
        "circuit_breaker_max_false_actions": int(getattr(config, "CIRCUIT_BREAKER_MAX_FALSE_ACTIONS", 3)),
        "reversible_proposal_min_confidence": float(getattr(config, "REVERSIBLE_PROPOSAL_MIN_CONFIDENCE", 0.90)),
        "asset_aware_risk": bool(getattr(config, "ASSET_AWARE_RISK", False)),
        "criticality_weight": float(getattr(config, "CRITICALITY_WEIGHT", 0.15)),
        "blast_weight": float(getattr(config, "BLAST_WEIGHT", 0.15)),
        "severity_weights": {
            "RATE_LIMIT_FLOW": 0.6,
            "SANDBOX_PROCESS": 0.6,
            "REQUIRE_MFA_STEPUP": 0.6,
            "FLAG_FOR_REVIEW": 0.5,
        },
        "notify_on": sorted(VALID_NOTIFY_EVENTS),
    }


def ensure_policy_table(conn: sqlite3.Connection) -> None:
    """Creates `policy_versions` table if it does not exist."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS policy_versions (
            version INTEGER PRIMARY KEY,
            created_at TEXT NOT NULL,
            changed_by TEXT NOT NULL,
            reason TEXT NOT NULL,
            config_json TEXT NOT NULL,
            config_hash TEXT NOT NULL
        )
        """
    )


def _validate_policy_dict(candidate: Dict[str, Any], raw_changes: Dict[str, Any]) -> None:
    """Validates policy types, ranges, and protected invariants."""
    # 1. Protected invariant checks
    for forbidden_key in PROTECTED_FORBIDDEN_KEYS:
        if forbidden_key in raw_changes:
            raise ValueError(
                f"Protected invariant violation: '{forbidden_key}' cannot be modified by policy."
            )

    sev_changes = raw_changes.get("severity_weights")
    if isinstance(sev_changes, dict):
        for act in PROTECTED_DESTRUCTIVE_ACTIONS:
            if act in sev_changes and float(sev_changes[act]) != 1.0:
                raise ValueError(
                    f"Protected invariant violation: '{act}' must remain severity 1.0 (always human review)."
                )
        for act, w in sev_changes.items():
            if act in PROTECTED_DESTRUCTIVE_ACTIONS:
                raise ValueError(
                    f"Protected invariant violation: '{act}' severity cannot be overridden in policy."
                )

    # 2. Type and range checks
    if not isinstance(candidate["allow_autonomous_act"], bool):
        raise ValueError("allow_autonomous_act must be a bool")
    if not isinstance(candidate["asset_aware_risk"], bool):
        raise ValueError("asset_aware_risk must be a bool")

    obs_t = float(candidate["observe_threshold"])
    high_b = float(candidate["high_risk_band"])
    if not (0.0 <= obs_t <= 0.7):
        raise ValueError("observe_threshold must be in [0.0, 0.7]")
    if not (0.0 < high_b <= 1.0):
        raise ValueError("high_risk_band must be in (0.0, 1.0]")
    if obs_t > high_b:
        raise ValueError("observe_threshold cannot exceed high_risk_band")

    for conf_key in ("autonomous_min_confidence", "reversible_proposal_min_confidence"):
        val = float(candidate[conf_key])
        if not (0.5 <= val <= 1.0):
            raise ValueError(f"{conf_key} must be in [0.5, 1.0]")

    for int_key in ("autonomous_max_per_hour", "circuit_breaker_max_false_actions"):
        if isinstance(candidate[int_key], bool) or not isinstance(candidate[int_key], int) or candidate[int_key] < 1:
            raise ValueError(f"{int_key} must be an integer >= 1")

    for w_key in ("criticality_weight", "blast_weight"):
        val = float(candidate[w_key])
        if not (0.0 <= val <= 1.0):
            raise ValueError(f"{w_key} must be in [0.0, 1.0]")

    sev_weights = candidate.get("severity_weights")
    if not isinstance(sev_weights, dict):
        raise ValueError("severity_weights must be a dict")
    for act, w in sev_weights.items():
        if act in PROTECTED_DESTRUCTIVE_ACTIONS:
            raise ValueError(f"Protected invariant violation: '{act}' must remain severity 1.0")
        wf = float(w)
        if not (0.0 < wf < 1.0):
            raise ValueError(f"severity_weights['{act}'] must be strictly in (0.0, 1.0)")

    notify_on = candidate.get("notify_on")
    if not isinstance(notify_on, list) or any(ev not in VALID_NOTIFY_EVENTS for ev in notify_on):
        raise ValueError(f"notify_on must be a list of valid event names: {sorted(VALID_NOTIFY_EVENTS)}")


def get_active(db_path: Union[str, Path] = "logs/audit.db") -> Dict[str, Any]:
    """Returns the active policy from `policy_versions`, or version-0 defaults if none/unreadable."""
    defaults = get_default_policy()
    try:
        resolved = Path(db_path)
        if not resolved.is_absolute():
            resolved = PROJECT_ROOT / resolved
        if not resolved.exists():
            return defaults

        with get_connection(resolved) as conn:
            conn.row_factory = sqlite3.Row
            cur = conn.cursor()
            cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='policy_versions'")
            if cur.fetchone() is None:
                return defaults
            cur.execute("SELECT * FROM policy_versions ORDER BY version DESC LIMIT 1")
            row = cur.fetchone()
            if row is None:
                return defaults
            parsed = json.loads(row["config_json"])
            merged = dict(defaults)
            merged.update(parsed)
            merged["version"] = int(row["version"])
            return merged
    except Exception as exc:
        print(
            f"Warning: Failed to read policy_versions table ({exc}). "
            f"Falling back to config.py defaults with allow_autonomous_act=False."
        )
        defaults["allow_autonomous_act"] = False
        return defaults


def set_policy(
    changes: Dict[str, Any],
    changed_by: str,
    reason: str,
    db_path: Union[str, Path] = "logs/audit.db",
) -> Dict[str, Any]:
    """Validates and persists a new policy version, logging POLICY_CHANGE to audit_chain."""
    if not isinstance(changes, dict) or not changes:
        raise ValueError("changes must be a non-empty dictionary.")

    current = get_active(db_path=db_path)
    candidate = json.loads(json.dumps(current))
    for k, v in changes.items():
        if k == "severity_weights" and isinstance(v, dict):
            merged_sev = dict(candidate.get("severity_weights", {}))
            merged_sev.update(v)
            candidate["severity_weights"] = merged_sev
        elif k in candidate:
            candidate[k] = v
        elif k not in PROTECTED_FORBIDDEN_KEYS:
            raise ValueError(f"Unknown policy key '{k}'.")

    try:
        _validate_policy_dict(candidate, changes)
    except ValueError as exc:
        # Record protected invariant / validation rejection in the audit chain
        if "Protected invariant violation" in str(exc):
            try:
                with get_connection(db_path) as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    ensure_chain_table(conn)
                    append_event(
                        conn=conn,
                        event_type="POLICY_CHANGE_REJECTED",
                        ref_id=None,
                        payload={
                            "changed_by": changed_by,
                            "reason": reason,
                            "attempted_changes": changes,
                            "error": str(exc),
                        },
                    )
                    conn.commit()
            except Exception:
                pass
        raise

    with get_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN IMMEDIATE")
        try:
            ensure_policy_table(conn)
            ensure_chain_table(conn)
            cur = conn.cursor()
            cur.execute("SELECT COALESCE(MAX(version), 0) FROM policy_versions")
            max_ver = int(cur.fetchone()[0])
            new_ver = max_ver + 1

            candidate["version"] = new_ver
            config_json = canonical_json(candidate)
            config_hash = hashlib.sha256(config_json.encode("utf-8")).hexdigest()
            from modules.clock import utc_now_iso

            now_utc = utc_now_iso()

            diff = {k: {"old": current.get(k), "new": candidate.get(k)} for k in changes}
            cur.execute(
                """
                INSERT INTO policy_versions (version, created_at, changed_by, reason, config_json, config_hash)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (new_ver, now_utc, changed_by, reason, config_json, config_hash),
            )
            append_event(
                conn=conn,
                event_type="POLICY_CHANGE",
                ref_id=new_ver,
                payload={
                    "version": new_ver,
                    "changed_by": changed_by,
                    "reason": reason,
                    "diff": diff,
                    "config_hash": config_hash,
                },
                ts=now_utc,
            )
            conn.commit()
            from modules.notifier import notify
            notify(
                "POLICY_CHANGED",
                context={"source": "POLICY", "action": f"POLICY_V{new_ver}", "risk_level": "MEDIUM", "tier": "GOVERNANCE"},
                db_path=db_path,
                policy=candidate,
            )
            return candidate
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise


def rollback(
    version: int,
    changed_by: str,
    reason: str,
    db_path: Union[str, Path] = "logs/audit.db",
) -> Dict[str, Any]:
    """Rolls back active policy by creating a new version matching historical `version`."""
    if version == 0:
        target_cfg = get_default_policy()
    else:
        with get_connection(db_path) as conn:
            conn.row_factory = sqlite3.Row
            cur = conn.cursor()
            cur.execute("SELECT config_json FROM policy_versions WHERE version = ?", (version,))
            row = cur.fetchone()
            if row is None:
                raise ValueError(f"Policy version {version} not found.")
            target_cfg = json.loads(row["config_json"])

    target_cfg.pop("version", None)
    return set_policy(
        changes=target_cfg,
        changed_by=changed_by,
        reason=f"Rollback to version {version}: {reason}",
        db_path=db_path,
    )

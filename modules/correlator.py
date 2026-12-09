"""Cross-Domain Event Correlator & Incidents Table (Phase 2A).

Groups actionable events (`final_action != NO_ACTION`) into incidents by
`campaign_id` (when present) or by endpoint `computer` (`host.computer`,
`iam.target_computer`) within `CORRELATION_WINDOW_MINUTES = 10`.
Network events join only via `campaign_id` because they carry no host entity.
When an incident contains both HOST and IAM members, `resolve_conflict` is
invoked and its `combined_decision` and `execution_order` are persisted.
"""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import sys
from typing import Any, Dict, List, Optional, Union

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import config
from modules.audit_chain import append_event, ensure_chain_table
from modules.audit_log import get_connection
from modules.conflict_resolver import resolve_conflict

CORRELATION_WINDOW_MINUTES: int = 10


def ensure_incidents_table(conn: sqlite3.Connection) -> None:
    """Creates the `incidents` table if it does not already exist."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS incidents (
            incident_id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_key TEXT NOT NULL,
            computer TEXT,
            campaign_id TEXT,
            opened_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'OPEN',
            combined_decision TEXT,
            execution_order_json TEXT,
            audit_ids_json TEXT NOT NULL,
            continues INTEGER
        )
        """
    )
    cols = {r[1] for r in conn.execute("PRAGMA table_info(incidents)").fetchall()}
    if "continues" not in cols:
        conn.execute("ALTER TABLE incidents ADD COLUMN continues INTEGER")


def _parse_iso(ts_str: Optional[str]) -> Optional[datetime]:
    if not ts_str:
        return None
    try:
        dt = datetime.fromisoformat(str(ts_str))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def _extract_computer(domain: str, event: Dict[str, Any]) -> Optional[str]:
    dom = str(domain or "").upper()
    if dom == "HOST":
        comp = event.get("computer") or event.get("asset_id")
        return str(comp) if comp else None
    if dom == "IAM":
        comp = event.get("target_computer") or event.get("computer") or event.get("asset_id")
        return str(comp) if comp else None
    return None


def compute_group_key(
    domain: str,
    event: Dict[str, Any],
    campaign_id: Optional[str] = None,
) -> Optional[str]:
    """Computes the correlation group key, or None if the event cannot be grouped."""
    if campaign_id:
        return f"campaign:{campaign_id}"
    comp = _extract_computer(domain, event)
    if comp:
        return f"computer:{comp}"
    return None


def correlate_event(
    audit_id: int,
    domain: str,
    event: Dict[str, Any],
    gate_result: Dict[str, Any],
    campaign_id: Optional[str] = None,
    db_path: Union[str, Path] = "logs/audit.db",
    timestamp: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Correlates an actionable decision into an OPEN incident and resolves Host+IAM conflicts."""
    if gate_result.get("final_action", "NO_ACTION") == "NO_ACTION":
        return None

    dom = str(domain or "").upper()
    group_key = compute_group_key(dom, event, campaign_id=campaign_id)
    if group_key is None:
        return None

    from modules.clock import utc_now, utc_now_iso

    computer = _extract_computer(dom, event)
    now_ts = timestamp or utc_now_iso()
    now_dt = _parse_iso(now_ts) or utc_now()
    window = timedelta(minutes=CORRELATION_WINDOW_MINUTES)

    with get_connection(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.row_factory = sqlite3.Row
            ensure_incidents_table(conn)
            ensure_chain_table(conn)
            cur = conn.cursor()

            if campaign_id:
                cur.execute(
                    """
                    SELECT * FROM incidents
                    WHERE status = 'OPEN' AND campaign_id = ?
                    ORDER BY incident_id DESC LIMIT 1
                    """,
                    (campaign_id,),
                )
            else:
                cur.execute(
                    """
                    SELECT * FROM incidents
                    WHERE status = 'OPEN' AND group_key = ?
                    ORDER BY incident_id DESC LIMIT 1
                    """,
                    (group_key,),
                )
            existing = cur.fetchone()

            matched_row = None
            continues_id: Optional[int] = None
            max_members = int(getattr(config, "MAX_INCIDENT_MEMBERS", 12))
            if existing is not None:
                if campaign_id:
                    matched_row = existing
                else:
                    prev_dt = _parse_iso(existing["updated_at"]) or _parse_iso(existing["opened_at"])
                    if prev_dt is not None and abs(now_dt - prev_dt) <= window:
                        matched_row = existing

            if matched_row is not None:
                existing_ids: List[int] = json.loads(matched_row["audit_ids_json"])
                if len(existing_ids) >= max_members and int(audit_id) not in existing_ids:
                    continues_id = int(matched_row["incident_id"])
                    matched_row = None

            if matched_row is not None:
                incident_id = int(matched_row["incident_id"])
                audit_ids: List[int] = json.loads(matched_row["audit_ids_json"])
                if int(audit_id) not in audit_ids:
                    audit_ids.append(int(audit_id))
                eff_computer = matched_row["computer"] or computer
                eff_opened = matched_row["opened_at"]
                continues_id = matched_row["continues"]
            else:
                audit_ids = [int(audit_id)]
                eff_computer = computer
                eff_opened = now_ts
                cur.execute(
                    """
                    INSERT INTO incidents
                        (group_key, computer, campaign_id, opened_at, updated_at,
                         status, combined_decision, execution_order_json, audit_ids_json, continues)
                    VALUES (?, ?, ?, ?, ?, 'OPEN', NULL, NULL, ?, ?)
                    """,
                    (
                        group_key,
                        eff_computer,
                        campaign_id,
                        eff_opened,
                        now_ts,
                        json.dumps(audit_ids),
                        continues_id,
                    ),
                )
                incident_id = int(cur.lastrowid)

            # Check whether this incident now has both HOST and IAM members
            placeholders = ",".join("?" for _ in audit_ids)
            cur.execute(
                f"""
                SELECT id, source_agent, final_action, gate_decision, gate_reason, risk_score
                FROM audit_log
                WHERE id IN ({placeholders})
                ORDER BY id ASC
                """,
                audit_ids,
            )
            latest_by_domain: Dict[str, Dict[str, Any]] = {}
            for r in cur.fetchall():
                latest_by_domain[str(r["source_agent"]).upper()] = {
                    "final_action": r["final_action"],
                    "gate_decision": r["gate_decision"],
                    "gate_reason": r["gate_reason"],
                    "risk_score": r["risk_score"],
                }

            combined_decision: Optional[str] = matched_row["combined_decision"] if matched_row else None
            execution_order: Optional[List[str]] = (
                json.loads(matched_row["execution_order_json"])
                if (matched_row and matched_row["execution_order_json"])
                else None
            )

            if "HOST" in latest_by_domain and "IAM" in latest_by_domain:
                resolved = resolve_conflict(
                    latest_by_domain["HOST"],
                    latest_by_domain["IAM"],
                    computer=eff_computer or "UNKNOWN",
                )
                combined_decision = resolved["combined_gate_decision"]
                execution_order = resolved["execution_order"]

            cur.execute(
                """
                UPDATE incidents
                SET computer = ?, updated_at = ?, combined_decision = ?,
                    execution_order_json = ?, audit_ids_json = ?
                WHERE incident_id = ?
                """,
                (
                    eff_computer,
                    now_ts,
                    combined_decision,
                    json.dumps(execution_order) if execution_order is not None else None,
                    json.dumps(audit_ids),
                    incident_id,
                ),
            )

            append_event(
                conn,
                event_type="INCIDENT_LINK",
                ref_id=incident_id,
                payload={
                    "incident_id": incident_id,
                    "audit_id": int(audit_id),
                    "group_key": group_key,
                    "combined_decision": combined_decision,
                },
                ts=now_ts,
            )

            conn.commit()
            return {
                "incident_id": incident_id,
                "group_key": group_key,
                "computer": eff_computer,
                "campaign_id": campaign_id,
                "opened_at": eff_opened,
                "updated_at": now_ts,
                "status": "OPEN",
                "combined_decision": combined_decision,
                "execution_order": execution_order,
                "audit_ids": audit_ids,
                "continues": continues_id,
            }
        except Exception:
            conn.rollback()
            raise


def get_incident(
    incident_id: int,
    db_path: Union[str, Path] = "logs/audit.db",
) -> Optional[Dict[str, Any]]:
    """Fetches a single incident by ID, or None if not found."""
    with get_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        ensure_incidents_table(conn)
        row = conn.execute(
            "SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)
        ).fetchone()
        if row is None:
            return None
        return {
            "incident_id": int(row["incident_id"]),
            "group_key": row["group_key"],
            "computer": row["computer"],
            "campaign_id": row["campaign_id"],
            "opened_at": row["opened_at"],
            "updated_at": row["updated_at"],
            "status": row["status"],
            "combined_decision": row["combined_decision"],
            "execution_order": (
                json.loads(row["execution_order_json"]) if row["execution_order_json"] else None
            ),
            "audit_ids": json.loads(row["audit_ids_json"]),
            "continues": row["continues"],
        }

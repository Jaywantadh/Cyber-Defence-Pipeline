"""Simulated Sandbox Environment State Store.

ARCHITECTURAL BOUNDARY NOTICE:
------------------------------
Nothing in this module touches real infrastructure, by design. All remediation
effects (blocking network flows, terminating processes, resetting credentials,
or adding watchlist entries) are recorded exclusively in local SQLite tables
(`sim_entities` and `sim_outcomes`) inside the same audit database file.
"""

from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import sys
from typing import Any, Dict, List, Optional, Union

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# Mapping from effective defensive action -> (entity_type, target_state)
ACTION_TO_SIM_EFFECT: Dict[str, tuple[str, str]] = {
    "ISOLATE_FLOW": ("FLOW", "BLOCKED"),
    "TERMINATE_PROCESS": ("PROCESS", "TERMINATED"),
    "RESET_CREDENTIALS": ("ACCOUNT", "CREDENTIALS_RESET"),
    "RATE_LIMIT_FLOW": ("FLOW", "RATE_LIMITED"),
    "SANDBOX_PROCESS": ("PROCESS", "SANDBOXED"),
    "REQUIRE_MFA_STEPUP": ("ACCOUNT", "MFA_STEPUP"),
    "FLAG_FOR_REVIEW": ("WATCHLIST", "WATCHED"),
}


def _resolve_db_path(db_path: Union[str, Path]) -> Path:
    if db_path is None:
        raise ValueError("Database path cannot be None")
    path = Path(db_path)
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    return path


def _open_connection(db_path: Union[str, Path], timeout: float = 30.0) -> sqlite3.Connection:
    resolved = _resolve_db_path(db_path)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(resolved, timeout=timeout)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


def ensure_sim_tables(conn: sqlite3.Connection) -> None:
    """Creates `sim_entities` and `sim_outcomes` tables if they do not exist."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS sim_entities (
            entity_type TEXT NOT NULL,
            entity_id TEXT NOT NULL,
            state TEXT NOT NULL,
            detail TEXT,
            updated_at TEXT NOT NULL,
            last_audit_id INTEGER,
            PRIMARY KEY (entity_type, entity_id)
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS sim_outcomes (
            audit_id INTEGER PRIMARY KEY,
            outcome TEXT NOT NULL,
            detected_at TEXT,
            decided_at TEXT,
            executed_at TEXT,
            seconds_to_respond REAL
        )
        """
    )


def apply_sim_action(
    conn: sqlite3.Connection,
    entity_type: str,
    entity_id: str,
    state: str,
    detail: Optional[str],
    audit_id: int,
    updated_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Upserts an entity's simulated state inside an existing connection/transaction."""
    ensure_sim_tables(conn)
    from modules.clock import utc_now_iso

    ts = updated_at or utc_now_iso()
    conn.execute(
        """
        INSERT INTO sim_entities (entity_type, entity_id, state, detail, updated_at, last_audit_id)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(entity_type, entity_id) DO UPDATE SET
            state = excluded.state,
            detail = excluded.detail,
            updated_at = excluded.updated_at,
            last_audit_id = excluded.last_audit_id
        """,
        (entity_type, entity_id, state, detail, ts, audit_id),
    )
    return {
        "entity_type": entity_type,
        "entity_id": entity_id,
        "state": state,
        "detail": detail,
        "updated_at": ts,
        "last_audit_id": audit_id,
    }


def get_sim_state(db_path: Union[str, Path] = "logs/audit.db") -> List[Dict[str, Any]]:
    """Returns all simulated entity states ordered by updated_at DESC."""
    resolved = _resolve_db_path(db_path)
    if not resolved.exists():
        return []
    with _open_connection(resolved) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='sim_entities'")
        if cur.fetchone() is None:
            return []
        cur.execute("SELECT * FROM sim_entities ORDER BY updated_at DESC, last_audit_id DESC")
        return [dict(r) for r in cur.fetchall()]


def reset_sim_state(db_path: Union[str, Path] = "logs/audit.db") -> None:
    """Clears simulated entity and outcome tables without touching audit_log or audit_chain."""
    resolved = _resolve_db_path(db_path)
    if not resolved.exists():
        return
    with _open_connection(resolved) as conn:
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='sim_entities'")
        if cur.fetchone() is not None:
            cur.execute("DELETE FROM sim_entities")
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='sim_outcomes'")
        if cur.fetchone() is not None:
            cur.execute("DELETE FROM sim_outcomes")
        conn.commit()

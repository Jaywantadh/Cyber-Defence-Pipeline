"""Tamper-Evident Audit Ledger Module.

Provides an append-only cryptographic hash chain (`audit_chain` table) alongside
`audit_log` so unauthorized edits, deletions, or reordering of audit records
can be detected deterministically.

SECURITY SCOPE NOTICE (TAMPER-EVIDENT, NOT TAMPER-PROOF):
---------------------------------------------------------
This ledger is tamper-EVIDENT, NOT tamper-proof. Anyone with direct write access
to the SQLite database file can modify `audit_log` and rebuild the entire
`audit_chain` from genesis without leaving an internal discrepancy.
To close that gap, run `python -m modules.audit_chain head` and anchor the
printed head hash, event count, and timestamp outside the database (for example,
committed to git or sent to an external log/email).
"""

import argparse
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

GENESIS_PREV_HASH: str = "0" * 64

DECISION_FIELDS: Tuple[str, ...] = (
    "event_id",
    "timestamp",
    "true_label",
    "detection_prediction",
    "detection_confidence",
    "proposed_action",
    "risk_score",
    "risk_level",
    "gate_decision",
    "final_action",
    "gate_reason",
    "source_agent",
    "mitre_technique_id",
    "campaign_id",
    "campaign_stage",
    "autonomy_tier",
    "d3fend_corrective_id",
    "asset_id",
    "asset_factor",
    "target_entity",
)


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


def canonical_json(payload: Dict[str, Any]) -> str:
    """Serializes a dictionary as canonical UTF-8 JSON (sorted keys, no whitespace)."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_event_hash(
    prev_hash: str,
    ts: str,
    event_type: str,
    ref_id: Optional[int],
    payload_json: str,
) -> str:
    """Computes SHA-256 over `prev_hash|ts|event_type|ref_id|payload`."""
    ref_str = "" if ref_id is None else str(ref_id)
    preimage = f"{prev_hash}|{ts}|{event_type}|{ref_str}|{payload_json}"
    return hashlib.sha256(preimage.encode("utf-8")).hexdigest()


def ensure_chain_table(conn: sqlite3.Connection) -> None:
    """Creates the append-only `audit_chain` table if it does not exist."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_chain (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            event_type TEXT NOT NULL,
            ref_id INTEGER,
            payload TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            hash TEXT NOT NULL
        )
        """
    )


def build_decision_payload(row: Dict[str, Any], include_human: bool = False) -> Dict[str, Any]:
    """Extracts canonical decision fields from an audit_log row dictionary."""
    payload = {field: row.get(field) for field in DECISION_FIELDS}
    if include_human:
        payload["human_decision"] = row.get("human_decision")
        payload["human_decision_timestamp"] = row.get("human_decision_timestamp")
    return payload


def append_event(
    conn: sqlite3.Connection,
    event_type: str,
    ref_id: Optional[int],
    payload: Dict[str, Any],
    ts: Optional[str] = None,
) -> int:
    """Appends a hash-chained event to `audit_chain` inside BEGIN IMMEDIATE.

    If `conn` is not already inside a transaction, starts `BEGIN IMMEDIATE` and
    commits on completion so reading the last hash and inserting are atomic under
    concurrent writers. If `conn` is already inside a caller-managed transaction
    (e.g., `log_decision` or `record_human_decision`), participates in that same
    transaction without committing early.
    """
    started_tx = False
    if not conn.in_transaction:
        conn.execute("BEGIN IMMEDIATE")
        started_tx = True

    try:
        ensure_chain_table(conn)
        cur = conn.cursor()
        cur.execute("SELECT hash FROM audit_chain ORDER BY seq DESC LIMIT 1")
        last_row = cur.fetchone()
        prev_hash = last_row[0] if last_row else GENESIS_PREV_HASH

        from modules.clock import utc_now_iso

        event_ts = ts or utc_now_iso()
        payload_json = canonical_json(payload)
        event_hash = compute_event_hash(prev_hash, event_ts, event_type, ref_id, payload_json)

        cur.execute(
            """
            INSERT INTO audit_chain (ts, event_type, ref_id, payload, prev_hash, hash)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (event_ts, event_type, ref_id, payload_json, prev_hash, event_hash),
        )
        seq = int(cur.lastrowid)
        if started_tx:
            conn.commit()
        return seq
    except Exception:
        if started_tx and conn.in_transaction:
            conn.rollback()
        raise


def backfill_chain(db_path: Union[str, Path] = "logs/audit.db") -> int:
    """Idempotently backfills existing `audit_log` rows into `audit_chain` as LEGACY_IMPORT."""
    resolved = _resolve_db_path(db_path)
    if not resolved.exists():
        return 0

    with _open_connection(resolved) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN IMMEDIATE")
        try:
            ensure_chain_table(conn)
            cur = conn.cursor()
            cur.execute(
                """
                SELECT ref_id FROM audit_chain
                WHERE event_type IN ('DECISION', 'LEGACY_IMPORT') AND ref_id IS NOT NULL
                """
            )
            chained_ids = {int(r[0]) for r in cur.fetchall()}

            cur.execute("SELECT * FROM audit_log ORDER BY id ASC")
            rows = cur.fetchall()

            imported = 0
            for row in rows:
                row_dict = dict(row)
                row_id = int(row_dict["id"])
                if row_id in chained_ids:
                    continue
                payload = build_decision_payload(row_dict, include_human=True)
                append_event(
                    conn=conn,
                    event_type="LEGACY_IMPORT",
                    ref_id=row_id,
                    payload=payload,
                    ts=row_dict.get("timestamp"),
                )
                imported += 1

            conn.commit()
            return imported
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise


def _values_equal(db_val: Any, chain_val: Any) -> bool:
    if db_val is None and chain_val is None:
        return True
    if isinstance(db_val, (int, float)) and isinstance(chain_val, (int, float)):
        return float(db_val) == float(chain_val)
    return db_val == chain_val


def verify_chain(db_path: Union[str, Path] = "logs/audit.db") -> Dict[str, Any]:
    """Verifies hash continuity of `audit_chain` and cross-checks against `audit_log`."""
    resolved = _resolve_db_path(db_path)
    if not resolved.exists():
        return {
            "ok": False,
            "events": 0,
            "first_bad_seq": None,
            "reason": f"Database not found at {resolved}",
            "head_hash": GENESIS_PREV_HASH,
        }

    with _open_connection(resolved) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='audit_chain'")
        if cur.fetchone() is None:
            return {
                "ok": False,
                "events": 0,
                "first_bad_seq": None,
                "reason": "audit_chain table does not exist",
                "head_hash": GENESIS_PREV_HASH,
            }

        cur.execute("SELECT * FROM audit_chain ORDER BY seq ASC")
        chain_rows = [dict(r) for r in cur.fetchall()]

        expected_prev_hash = GENESIS_PREV_HASH
        expected_seq = 1
        decision_events: Dict[int, Tuple[int, str, Dict[str, Any]]] = {}
        latest_human_events: Dict[int, Tuple[int, Dict[str, Any]]] = {}
        execution_events: Dict[int, Tuple[int, Dict[str, Any]]] = {}
        outcome_events: Dict[int, Tuple[int, Dict[str, Any]]] = {}
        undo_events: Dict[int, Tuple[int, Dict[str, Any]]] = {}
        policy_events: Dict[int, Tuple[int, Dict[str, Any]]] = {}

        for crow in chain_rows:
            seq = int(crow["seq"])
            if seq != expected_seq:
                return {
                    "ok": False,
                    "events": len(chain_rows),
                    "first_bad_seq": seq,
                    "reason": f"Sequence gap detected: expected seq={expected_seq}, found seq={seq}",
                    "head_hash": expected_prev_hash,
                }

            if crow["prev_hash"] != expected_prev_hash:
                return {
                    "ok": False,
                    "events": len(chain_rows),
                    "first_bad_seq": seq,
                    "reason": f"Broken prev_hash link at seq={seq}",
                    "head_hash": expected_prev_hash,
                }

            recomputed = compute_event_hash(
                crow["prev_hash"],
                crow["ts"],
                crow["event_type"],
                crow["ref_id"],
                crow["payload"],
            )
            if recomputed != crow["hash"]:
                return {
                    "ok": False,
                    "events": len(chain_rows),
                    "first_bad_seq": seq,
                    "reason": f"Hash mismatch at seq={seq} (event_type={crow['event_type']})",
                    "head_hash": expected_prev_hash,
                }

            try:
                parsed_payload = json.loads(crow["payload"])
            except json.JSONDecodeError:
                return {
                    "ok": False,
                    "events": len(chain_rows),
                    "first_bad_seq": seq,
                    "reason": f"Invalid JSON payload at seq={seq}",
                    "head_hash": expected_prev_hash,
                }

            ref_id = crow["ref_id"]
            ev_type = crow["event_type"]
            if ev_type in ("DECISION", "LEGACY_IMPORT") and ref_id is not None:
                decision_events[int(ref_id)] = (seq, ev_type, parsed_payload)
            elif ev_type == "HUMAN_DECISION" and ref_id is not None:
                latest_human_events[int(ref_id)] = (seq, parsed_payload)
            elif ev_type == "EXECUTION" and ref_id is not None:
                execution_events[int(ref_id)] = (seq, parsed_payload)
            elif ev_type == "OUTCOME" and ref_id is not None:
                outcome_events[int(ref_id)] = (seq, parsed_payload)
            elif ev_type == "UNDO" and ref_id is not None:
                undo_events[int(ref_id)] = (seq, parsed_payload)
            elif ev_type == "POLICY_CHANGE" and ref_id is not None:
                policy_events[int(ref_id)] = (seq, parsed_payload)
            # AUTONOMY_DISABLED, CIRCUIT_BREAKER_RESET, POLICY_CHANGE_REJECTED are governance events

            expected_prev_hash = crow["hash"]
            expected_seq += 1

        # Cross-check every audit_log row against its chain events
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='audit_log'")
        if cur.fetchone() is not None:
            cur.execute("SELECT * FROM audit_log ORDER BY id ASC")
            for arow in cur.fetchall():
                arow_dict = dict(arow)
                row_id = int(arow_dict["id"])
                if row_id not in decision_events:
                    return {
                        "ok": False,
                        "events": len(chain_rows),
                        "first_bad_seq": None,
                        "reason": f"audit_log row id={row_id} has no DECISION/LEGACY_IMPORT chain event",
                        "head_hash": expected_prev_hash,
                    }

                ev_seq, ev_type, ev_payload = decision_events[row_id]
                for field in DECISION_FIELDS:
                    if not _values_equal(arow_dict.get(field), ev_payload.get(field)):
                        return {
                            "ok": False,
                            "events": len(chain_rows),
                            "first_bad_seq": ev_seq,
                            "reason": (
                                f"audit_log row id={row_id} decision field '{field}' mismatch "
                                f"(db={arow_dict.get(field)!r}, chain={ev_payload.get(field)!r})"
                            ),
                            "head_hash": expected_prev_hash,
                        }

                if row_id in latest_human_events:
                    h_seq, h_payload = latest_human_events[row_id]
                    for h_field in ("human_decision", "human_decision_timestamp"):
                        if not _values_equal(arow_dict.get(h_field), h_payload.get(h_field)):
                            return {
                                "ok": False,
                                "events": len(chain_rows),
                                "first_bad_seq": h_seq,
                                "reason": (
                                    f"audit_log row id={row_id} human field '{h_field}' mismatch "
                                    f"against HUMAN_DECISION event seq={h_seq}"
                                ),
                                "head_hash": expected_prev_hash,
                            }
                    for db_col, p_key in (
                        ("human_analyst_id", "analyst_id"),
                        ("human_note", "note"),
                        ("human_override_action", "override_action"),
                    ):
                        if p_key in h_payload and not _values_equal(arow_dict.get(db_col), h_payload.get(p_key)):
                            return {
                                "ok": False,
                                "events": len(chain_rows),
                                "first_bad_seq": h_seq,
                                "reason": (
                                    f"audit_log row id={row_id} human field '{db_col}' mismatch "
                                    f"against HUMAN_DECISION event seq={h_seq}"
                                ),
                                "head_hash": expected_prev_hash,
                            }
                else:
                    if ev_type == "LEGACY_IMPORT":
                        expected_hd = ev_payload.get("human_decision")
                        expected_hts = ev_payload.get("human_decision_timestamp")
                    else:
                        expected_hd = (
                            "PENDING"
                            if ev_payload.get("gate_decision") == "NEEDS_HUMAN_APPROVAL"
                            else None
                        )
                        expected_hts = None

                    if not _values_equal(arow_dict.get("human_decision"), expected_hd) or not _values_equal(
                        arow_dict.get("human_decision_timestamp"), expected_hts
                    ):
                        return {
                            "ok": False,
                            "events": len(chain_rows),
                            "first_bad_seq": ev_seq,
                            "reason": (
                                f"audit_log row id={row_id} human_decision modified without HUMAN_DECISION event"
                            ),
                            "head_hash": expected_prev_hash,
                        }

        # Cross-check EXECUTION and OUTCOME events against audit_log / sim tables
        for exec_ref_id, (ex_seq, ex_payload) in execution_events.items():
            if exec_ref_id not in decision_events:
                return {
                    "ok": False,
                    "events": len(chain_rows),
                    "first_bad_seq": ex_seq,
                    "reason": f"EXECUTION event seq={ex_seq} references unknown audit_log id={exec_ref_id}",
                    "head_hash": expected_prev_hash,
                }

        for undo_ref_id, (un_seq, un_payload) in undo_events.items():
            if undo_ref_id not in execution_events:
                return {
                    "ok": False,
                    "events": len(chain_rows),
                    "first_bad_seq": un_seq,
                    "reason": f"UNDO event seq={un_seq} references unexecuted audit_log id={undo_ref_id}",
                    "head_hash": expected_prev_hash,
                }

        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='sim_entities'")
        if cur.fetchone() is not None:
            cur.execute("SELECT * FROM sim_entities")
            for srow in cur.fetchall():
                sdict = dict(srow)
                last_aid = sdict.get("last_audit_id")
                if last_aid is not None:
                    aid_int = int(last_aid)
                    if aid_int not in execution_events:
                        return {
                            "ok": False,
                            "events": len(chain_rows),
                            "first_bad_seq": None,
                            "reason": f"sim_entities row last_audit_id={last_aid} has no EXECUTION chain event",
                            "head_hash": expected_prev_hash,
                        }
                    if aid_int in undo_events:
                        un_seq, un_payload = undo_events[aid_int]
                        if not _values_equal(sdict.get("state"), un_payload.get("sim_state")):
                            return {
                                "ok": False,
                                "events": len(chain_rows),
                                "first_bad_seq": un_seq,
                                "reason": f"sim_entities undone state mismatch for audit_id={last_aid} at seq={un_seq}",
                                "head_hash": expected_prev_hash,
                            }
                    else:
                        ex_seq, ex_payload = execution_events[aid_int]
                        if not _values_equal(sdict.get("state"), ex_payload.get("sim_state")):
                            return {
                                "ok": False,
                                "events": len(chain_rows),
                                "first_bad_seq": ex_seq,
                                "reason": f"sim_entities state mismatch for audit_id={last_aid} at seq={ex_seq}",
                                "head_hash": expected_prev_hash,
                            }

        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='sim_outcomes'")
        if cur.fetchone() is not None:
            cur.execute("SELECT * FROM sim_outcomes")
            sim_outcome_rows = {int(r["audit_id"]): dict(r) for r in cur.fetchall()}
            for out_aid, (out_seq, out_payload) in outcome_events.items():
                if out_aid not in sim_outcome_rows:
                    return {
                        "ok": False,
                        "events": len(chain_rows),
                        "first_bad_seq": out_seq,
                        "reason": f"OUTCOME event seq={out_seq} missing from sim_outcomes (audit_id={out_aid})",
                        "head_hash": expected_prev_hash,
                    }
                if not _values_equal(sim_outcome_rows[out_aid].get("outcome"), out_payload.get("outcome")):
                    return {
                        "ok": False,
                        "events": len(chain_rows),
                        "first_bad_seq": out_seq,
                        "reason": f"sim_outcomes mismatch for audit_id={out_aid} at seq={out_seq}",
                        "head_hash": expected_prev_hash,
                    }
            for out_aid in sim_outcome_rows:
                if out_aid not in outcome_events:
                    return {
                        "ok": False,
                        "events": len(chain_rows),
                        "first_bad_seq": None,
                        "reason": f"sim_outcomes row audit_id={out_aid} has no OUTCOME chain event",
                        "head_hash": expected_prev_hash,
                    }

        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='policy_versions'")
        if cur.fetchone() is not None and policy_events:
            cur.execute("SELECT version, config_hash FROM policy_versions")
            pv_hashes = {int(r["version"]): r["config_hash"] for r in cur.fetchall()}
            for ver, (p_seq, p_payload) in policy_events.items():
                if ver not in pv_hashes:
                    return {
                        "ok": False,
                        "events": len(chain_rows),
                        "first_bad_seq": p_seq,
                        "reason": f"POLICY_CHANGE event seq={p_seq} missing from policy_versions (version={ver})",
                        "head_hash": expected_prev_hash,
                    }
                if not _values_equal(pv_hashes[ver], p_payload.get("config_hash")):
                    return {
                        "ok": False,
                        "events": len(chain_rows),
                        "first_bad_seq": p_seq,
                        "reason": f"policy_versions hash mismatch for version={ver} at seq={p_seq}",
                        "head_hash": expected_prev_hash,
                    }

        return {
            "ok": True,
            "events": len(chain_rows),
            "first_bad_seq": None,
            "reason": None,
            "head_hash": expected_prev_hash,
        }


def get_chain_head(db_path: Union[str, Path] = "logs/audit.db") -> Dict[str, Any]:
    """Returns current head hash, total event count, and latest event timestamp."""
    resolved = _resolve_db_path(db_path)
    if not resolved.exists():
        return {"events": 0, "head_hash": GENESIS_PREV_HASH, "ts": None}

    with _open_connection(resolved) as conn:
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='audit_chain'")
        if cur.fetchone() is None:
            return {"events": 0, "head_hash": GENESIS_PREV_HASH, "ts": None}

        cur.execute("SELECT COUNT(*), MAX(seq) FROM audit_chain")
        count, max_seq = cur.fetchone()
        if not count or max_seq is None:
            return {"events": 0, "head_hash": GENESIS_PREV_HASH, "ts": None}

        cur.execute("SELECT hash, ts FROM audit_chain WHERE seq = ?", (max_seq,))
        row = cur.fetchone()
        return {
            "events": int(count),
            "head_hash": row[0] if row else GENESIS_PREV_HASH,
            "ts": row[1] if row else None,
        }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Tamper-evident audit_chain CLI")
    parser.add_argument("command", choices=["verify", "backfill", "head"], help="Ledger command")
    parser.add_argument("--db", default="logs/audit.db", help="Path to SQLite audit database")
    args = parser.parse_args(argv)

    if args.command == "verify":
        res = verify_chain(db_path=args.db)
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    elif args.command == "backfill":
        count = backfill_chain(db_path=args.db)
        print(f"Backfilled {count} legacy audit_log row(s) as LEGACY_IMPORT.")
        return 0
    elif args.command == "head":
        head = get_chain_head(db_path=args.db)
        print(f"head_hash : {head['head_hash']}")
        print(f"events    : {head['events']}")
        print(f"timestamp : {head['ts']}")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

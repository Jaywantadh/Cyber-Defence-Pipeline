"""Audit Log Module.

Responsible for persisting immutable audit events, risk determinations, system
decisions, and pipeline execution trails to an SQLite audit database.

human_decision tracks reviewer approval/rejection for audit and evaluation purposes;
it does not trigger any live remediation action, since this prototype has no connection
to real infrastructure.
"""

from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import sys
from typing import Any, Dict, List, Optional, Union



PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from modules.audit_chain import append_event, build_decision_payload, ensure_chain_table
from modules.sim_environment import ensure_sim_tables

VALID_OVERRIDES_BY_DOMAIN: Dict[str, set[str]] = {
    "NETWORK": {"ISOLATE_FLOW", "FLAG_FOR_REVIEW"},
    "HOST": {"TERMINATE_PROCESS", "FLAG_FOR_REVIEW"},
    "IAM": {"RESET_CREDENTIALS", "FLAG_FOR_REVIEW"},
}


def _resolve_db_path(db_path: Union[str, Path]) -> Path:
    """Resolves relative database paths relative to the project root directory."""
    if db_path is None:
        raise ValueError("Database path cannot be None")
    path = Path(db_path)
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    return path


def get_connection(
    db_path: Union[str, Path] = "logs/audit.db",
    timeout: float = 30.0,
) -> sqlite3.Connection:
    """Creates a connection to the audit database with WAL mode and busy timeout configured."""
    resolved_path = _resolve_db_path(db_path)
    resolved_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(resolved_path, timeout=timeout)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


def init_db(db_path: Union[str, Path] = "logs/audit.db") -> str:
    """Creates the audit database and table if they do not exist.

    Ensures the schema is up-to-date (including 'source_agent' and 'llm_explanation'),
    and configures SQLite Write-Ahead Logging (WAL) for safe multi-process concurrency.

    Parameters
    ----------
    db_path : str or Path, optional
        Filepath for the SQLite database (default: 'logs/audit.db').

    Returns
    -------
    str
        Active SQLite journal mode (e.g. 'wal').
    """
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("PRAGMA journal_mode=WAL;")
        journal_mode = cursor.fetchone()[0]
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id INTEGER NOT NULL,
                timestamp TEXT NOT NULL,
                true_label TEXT,
                detection_prediction TEXT,
                detection_confidence REAL,
                proposed_action TEXT,
                risk_score REAL,
                risk_level TEXT,
                gate_decision TEXT,
                final_action TEXT,
                gate_reason TEXT,
                source_agent TEXT,
                llm_explanation TEXT,
                mitre_technique_id TEXT,
                human_decision TEXT,
                human_decision_timestamp TEXT,
                campaign_id TEXT,
                campaign_stage TEXT,
                autonomy_tier TEXT,
                d3fend_corrective_id TEXT,
                asset_id TEXT,
                asset_factor REAL,
                target_entity TEXT,
                human_analyst_id TEXT,
                human_note TEXT,
                human_override_action TEXT
            )
            """
        )
        # Migrate existing tables: add columns if not already present
        cursor.execute("PRAGMA table_info(audit_log)")
        columns = [row[1] for row in cursor.fetchall()]
        if "source_agent" not in columns:
            cursor.execute("ALTER TABLE audit_log ADD COLUMN source_agent TEXT")
        if "llm_explanation" not in columns:
            cursor.execute("ALTER TABLE audit_log ADD COLUMN llm_explanation TEXT")
        if "mitre_technique_id" not in columns:
            cursor.execute("ALTER TABLE audit_log ADD COLUMN mitre_technique_id TEXT")
        if "human_decision" not in columns:
            cursor.execute("ALTER TABLE audit_log ADD COLUMN human_decision TEXT")
        if "human_decision_timestamp" not in columns:
            cursor.execute("ALTER TABLE audit_log ADD COLUMN human_decision_timestamp TEXT")
        if "campaign_id" not in columns:
            cursor.execute("ALTER TABLE audit_log ADD COLUMN campaign_id TEXT")
        if "campaign_stage" not in columns:
            cursor.execute("ALTER TABLE audit_log ADD COLUMN campaign_stage TEXT")
        if "autonomy_tier" not in columns:
            cursor.execute("ALTER TABLE audit_log ADD COLUMN autonomy_tier TEXT")
        if "d3fend_corrective_id" not in columns:
            cursor.execute("ALTER TABLE audit_log ADD COLUMN d3fend_corrective_id TEXT")
        if "asset_id" not in columns:
            cursor.execute("ALTER TABLE audit_log ADD COLUMN asset_id TEXT")
        if "asset_factor" not in columns:
            cursor.execute("ALTER TABLE audit_log ADD COLUMN asset_factor REAL")
        if "target_entity" not in columns:
            cursor.execute("ALTER TABLE audit_log ADD COLUMN target_entity TEXT")
        if "human_analyst_id" not in columns:
            cursor.execute("ALTER TABLE audit_log ADD COLUMN human_analyst_id TEXT")
        if "human_note" not in columns:
            cursor.execute("ALTER TABLE audit_log ADD COLUMN human_note TEXT")
        if "human_override_action" not in columns:
            cursor.execute("ALTER TABLE audit_log ADD COLUMN human_override_action TEXT")

        cursor.execute("CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp ON audit_log(timestamp)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_audit_log_autonomy_tier ON audit_log(autonomy_tier)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_audit_log_source_agent ON audit_log(source_agent)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_audit_log_human_decision ON audit_log(human_decision)")
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_log_analytics_cover ON audit_log("
            "timestamp, source_agent, autonomy_tier, risk_level, gate_decision, "
            "human_decision, detection_prediction, risk_score, mitre_technique_id, "
            "asset_id, human_decision_timestamp)"
        )

        ensure_chain_table(conn)
        ensure_sim_tables(conn)
        conn.commit()
        return str(journal_mode)


def log_decision(
    event: Dict[str, Any],
    detection_result: Dict[str, Any],
    action_proposal: Dict[str, Any],
    risk_result: Dict[str, Any],
    gate_result: Dict[str, Any],
    source_agent: str,
    llm_explanation: Optional[str] = None,
    mitre_technique_id: Optional[str] = None,
    db_path: Union[str, Path] = "logs/audit.db",
    campaign_id: Optional[str] = None,
    campaign_stage: Optional[str] = None,
    autonomy_tier: Optional[str] = None,
    d3fend_corrective_id: Optional[str] = None,
    target_entity: Optional[str] = None,
) -> int:
    """Inserts a complete end-to-end decision trail into the audit database.

    Parameters
    ----------
    event : Dict[str, Any]
        Original normalized event dictionary (contains 'event_id' and 'label').
    detection_result : Dict[str, Any]
        Output dictionary from detection.detect().
    action_proposal : Dict[str, Any]
        Output dictionary from network_agent.propose_action().
    risk_result : Dict[str, Any]
        Output dictionary from risk_engine.compute_risk_score().
    gate_result : Dict[str, Any]
        Output dictionary from safety_gate.evaluate_gate().
    source_agent : str
        Source agent tag indicating telemetry domain ("NETWORK", "HOST", or "IAM").
    llm_explanation : str, optional
        Human-readable incident reasoning generated by LLM explanation layer.
    mitre_technique_id : str, optional
        MITRE ATT&CK technique identifier (e.g. 'T1110', 'T1055', 'T1550.002').
    db_path : str or Path, optional
        Target SQLite database path.
    campaign_id : str, optional
        Identifier of the cyber range campaign (e.g. 'INTRUSION-01', 'NORMALDAY-01').
    campaign_stage : str, optional
        Campaign stage description or identifier.
    autonomy_tier : str, optional
        Three-tier autonomy classification ("OBSERVE", "ASSIST", or "ACT").
        Defaults to gate_result.get("autonomy_tier") if omitted.

    Returns
    -------
    int
        The auto-generated primary key ID of the inserted row.
    """
    from modules.clock import utc_now_iso

    now_utc = utc_now_iso()
    gate_decision = gate_result.get("gate_decision")
    if autonomy_tier is None:
        autonomy_tier = gate_result.get("autonomy_tier")

    asset_ctx = risk_result.get("asset_context") or {}
    asset_id = asset_ctx.get("asset_id")
    asset_factor = asset_ctx.get("factor")
    if target_entity is None:
        target_entity = action_proposal.get("target")

    # Workflow rule: escalated decisions start in PENDING state; auto-executed actions require no human tracking
    human_decision = "PENDING" if gate_decision == "NEEDS_HUMAN_APPROVAL" else None
    human_decision_timestamp = None

    with get_connection(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            cursor = conn.cursor()
            row_values = {
                "event_id": event["event_id"],
                "timestamp": now_utc,
                "true_label": event.get("label"),
                "detection_prediction": detection_result.get("prediction"),
                "detection_confidence": detection_result.get("confidence"),
                "proposed_action": action_proposal.get("action"),
                "risk_score": risk_result.get("risk_score"),
                "risk_level": risk_result.get("risk_level"),
                "gate_decision": gate_decision,
                "final_action": gate_result.get("final_action"),
                "gate_reason": gate_result.get("gate_reason"),
                "source_agent": source_agent,
                "llm_explanation": llm_explanation,
                "mitre_technique_id": mitre_technique_id,
                "campaign_id": campaign_id,
                "campaign_stage": campaign_stage,
                "autonomy_tier": autonomy_tier,
                "d3fend_corrective_id": d3fend_corrective_id,
                "asset_id": asset_id,
                "asset_factor": asset_factor,
                "target_entity": target_entity,
            }
            cursor.execute(
                """
                INSERT INTO audit_log (
                    event_id,
                    timestamp,
                    true_label,
                    detection_prediction,
                    detection_confidence,
                    proposed_action,
                    risk_score,
                    risk_level,
                    gate_decision,
                    final_action,
                    gate_reason,
                    source_agent,
                    llm_explanation,
                    mitre_technique_id,
                    human_decision,
                    human_decision_timestamp,
                    campaign_id,
                    campaign_stage,
                    autonomy_tier,
                    d3fend_corrective_id,
                    asset_id,
                    asset_factor,
                    target_entity
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row_values["event_id"],
                    row_values["timestamp"],
                    row_values["true_label"],
                    row_values["detection_prediction"],
                    row_values["detection_confidence"],
                    row_values["proposed_action"],
                    row_values["risk_score"],
                    row_values["risk_level"],
                    row_values["gate_decision"],
                    row_values["final_action"],
                    row_values["gate_reason"],
                    row_values["source_agent"],
                    row_values["llm_explanation"],
                    row_values["mitre_technique_id"],
                    human_decision,
                    human_decision_timestamp,
                    row_values["campaign_id"],
                    row_values["campaign_stage"],
                    row_values["autonomy_tier"],
                    row_values["d3fend_corrective_id"],
                    row_values["asset_id"],
                    row_values["asset_factor"],
                    row_values["target_entity"],
                ),
            )
            row_id = int(cursor.lastrowid)
            append_event(
                conn=conn,
                event_type="DECISION",
                ref_id=row_id,
                payload=build_decision_payload(row_values, include_human=False),
                ts=now_utc,
            )
            conn.commit()
            return row_id
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise


def record_human_decision(
    row_id: int,
    decision: str,
    db_path: Union[str, Path] = "logs/audit.db",
    analyst_id: str = "unattributed",
    note: Optional[str] = None,
    override_action: Optional[str] = None,
) -> bool:
    """Records a human analyst's authorization, rejection, or override of an escalated decision.

    Parameters
    ----------
    row_id : int
        The primary key ID of the audit log record.
    decision : str
        Must be strictly "APPROVED", "REJECTED", or "OVERRIDDEN".
    db_path : str or Path, optional
        Target SQLite database path.
    analyst_id : str, optional
        Analyst identifier (default: "unattributed").
    note : str, optional
        Optional analyst rationale note.
    override_action : str, optional
        Required when decision == "OVERRIDDEN"; must be valid for the row's domain.

    Returns
    -------
    bool
        True if the record was in 'PENDING' status and successfully updated;
        False if the record was already decided (idempotent no-op) or not found.

    Raises
    ------
    ValueError
        If decision is invalid, or if decision == "OVERRIDDEN" with missing/invalid override_action.
    """
    if decision not in ("APPROVED", "REJECTED", "OVERRIDDEN"):
        raise ValueError(
            f"Invalid human decision '{decision}'. Decision must be 'APPROVED', 'REJECTED', or 'OVERRIDDEN'."
        )
    if decision == "OVERRIDDEN" and not override_action:
        raise ValueError("override_action is required when decision == 'OVERRIDDEN'.")

    resolved_path = _resolve_db_path(db_path)
    if not resolved_path.exists():
        print(f"Warning: Audit log database not found at {resolved_path}")
        return False

    with get_connection(resolved_path) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN IMMEDIATE")
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT id, human_decision, source_agent FROM audit_log WHERE id = ?", (row_id,))
            row = cursor.fetchone()

            if row is None:
                conn.rollback()
                print(f"Warning: Audit log row with ID {row_id} not found.")
                return False

            current_decision = row["human_decision"]
            if current_decision != "PENDING":
                conn.rollback()
                print(
                    f"Warning: Audit log row {row_id} already has decision '{current_decision}'. "
                    f"Cannot overwrite with '{decision}' (idempotency guard enforced)."
                )
                return False

            if decision == "OVERRIDDEN":
                domain = str(row["source_agent"] or "NETWORK").upper()
                allowed = VALID_OVERRIDES_BY_DOMAIN.get(domain, set())
                if override_action not in allowed:
                    conn.rollback()
                    raise ValueError(
                        f"Invalid override_action '{override_action}' for domain '{domain}'. "
                        f"Allowed: {sorted(allowed)}"
                    )

            from modules.clock import utc_now_iso

            now_utc = utc_now_iso()
            cursor.execute(
                """
                UPDATE audit_log
                SET human_decision = ?,
                    human_decision_timestamp = ?,
                    human_analyst_id = ?,
                    human_note = ?,
                    human_override_action = ?
                WHERE id = ?
                """,
                (decision, now_utc, analyst_id, note, override_action, row_id),
            )
            append_event(
                conn=conn,
                event_type="HUMAN_DECISION",
                ref_id=row_id,
                payload={
                    "human_decision": decision,
                    "human_decision_timestamp": now_utc,
                    "analyst_id": analyst_id,
                    "note": note,
                    "override_action": override_action,
                },
                ts=now_utc,
            )
            conn.commit()
            return True
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise


def get_pending_approvals(
    limit: int = 50,
    db_path: Union[str, Path] = "logs/audit.db",
) -> List[Dict[str, Any]]:
    """Retrieves decisions pending human authorization, newest first.

    Parameters
    ----------
    limit : int, optional
        Maximum number of pending records to return (default: 50).
    db_path : str or Path, optional
        Target SQLite database path.

    Returns
    -------
    List[Dict[str, Any]]
        List of audit log rows awaiting human review.
    """
    resolved_path = _resolve_db_path(db_path)
    if not resolved_path.exists():
        return []

    with get_connection(resolved_path) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT
                id,
                event_id,
                timestamp,
                true_label,
                detection_prediction,
                detection_confidence,
                proposed_action,
                risk_score,
                risk_level,
                gate_decision,
                final_action,
                gate_reason,
                source_agent,
                llm_explanation,
                mitre_technique_id,
                human_decision,
                human_decision_timestamp,
                campaign_id,
                campaign_stage
            FROM audit_log
            WHERE human_decision = 'PENDING'
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )
        rows = cursor.fetchall()
        return [dict(row) for row in rows]


def get_recent_decisions(
    limit: int = 50,
    db_path: Union[str, Path] = "logs/audit.db",
) -> List[Dict[str, Any]]:
    """Retrieves the most recent audit records from the database, newest first.

    Parameters
    ----------
    limit : int, optional
        Maximum number of recent records to return (default: 50).
    db_path : str or Path, optional
        Path to the SQLite database.

    Returns
    -------
    List[Dict[str, Any]]
        List of dictionaries corresponding to recent audit rows.
    """
    resolved_path = _resolve_db_path(db_path)
    if not resolved_path.exists():
        return []

    with get_connection(resolved_path) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT
                id,
                event_id,
                timestamp,
                true_label,
                detection_prediction,
                detection_confidence,
                proposed_action,
                risk_score,
                risk_level,
                gate_decision,
                final_action,
                gate_reason,
                source_agent,
                llm_explanation,
                mitre_technique_id,
                human_decision,
                human_decision_timestamp,
                campaign_id,
                campaign_stage
            FROM audit_log
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )
        rows = cursor.fetchall()
        return [dict(row) for row in rows]


if __name__ == "__main__":
    import joblib
    from modules.dataset_loader import load_raw_data
    from modules.detection import detect, prepare_training_data
    from modules.ingestion import normalize_events
    from modules.network_agent import propose_action
    from modules.risk_engine import compute_risk_score
    from modules.safety_gate import evaluate_gate

    model_path = PROJECT_ROOT / "models" / "threat_detector.pkl"
    csv_path = PROJECT_ROOT / "data" / "raw" / "Tuesday-WorkingHours.pcap_ISCX.csv"

    if not model_path.exists():
        print(f"Error: Trained model not found at {model_path}")
        sys.exit(1)

    if not csv_path.exists():
        print(f"Error: Dataset not found at {csv_path}")
        sys.exit(1)

    print("Initializing audit log database...")
    jmode = init_db()
    print(f"WAL Confirmation: PRAGMA journal_mode = {jmode.upper()}")

    print(f"Loading model from: {model_path} ...")
    model = joblib.load(model_path)

    print(f"Loading dataset from: {csv_path} ...")
    raw_df = load_raw_data(csv_path)

    print("Normalizing events...")
    events = normalize_events(raw_df)

    print("Splitting dataset to identify test set samples...")
    _, X_test, _, _ = prepare_training_data(events)

    # Identify the same 3 test set samples
    sample_benign = None
    sample_ftp = None
    sample_ssh = None

    for idx in X_test.index:
        ev = events[idx]
        lbl = ev.get("label")
        if lbl == "BENIGN" and sample_benign is None:
            sample_benign = ev
        elif lbl == "FTP-Patator" and sample_ftp is None:
            sample_ftp = ev
        elif lbl == "SSH-Patator" and sample_ssh is None:
            sample_ssh = ev

        if sample_benign and sample_ftp and sample_ssh:
            break

    sample_targets = [
        ("BENIGN", sample_benign),
        ("FTP-Patator", sample_ftp),
        ("SSH-Patator", sample_ssh),
    ]

    print("\n" + "=" * 70)
    print("RUNNING 6-STAGE PIPELINE AND LOGGING DECISIONS:")
    print("=" * 70)

    for category, sample_ev in sample_targets:
        if sample_ev is not None:
            det_result = detect(model, sample_ev)
            action_proposal = propose_action(det_result, sample_ev)
            risk_result = compute_risk_score(action_proposal)
            gate_result = evaluate_gate(risk_result)

            row_id = log_decision(
                event=sample_ev,
                detection_result=det_result,
                action_proposal=action_proposal,
                risk_result=risk_result,
                gate_result=gate_result,
                source_agent="NETWORK",
            )
            print(f"Logged {category} (event_id={sample_ev['event_id']}) -> Audit Log Row ID: {row_id}")
        else:
            print(f"Warning: Test sample for {category} could not be found.")

    print("\n" + "=" * 70)
    print("READING RECENT DECISIONS FROM AUDIT LOG (get_recent_decisions):")
    print("=" * 70)
    recent_rows = get_recent_decisions(limit=5)
    for row in recent_rows:
        print(f"\nRow ID: {row['id']}")
        for key, value in row.items():
            if key != "id":
                print(f"  {key:<26}: {value}")

    print("\n" + "=" * 70)
    print("HUMAN APPROVAL WORKFLOW & IDEMPOTENCY TEST:")
    print("=" * 70)
    # 1. Log a decision with NEEDS_HUMAN_APPROVAL
    test_event = {"event_id": 99991, "label": "SSH-Patator"}
    test_det = {"prediction": "THREAT", "confidence": 0.99}
    test_act = {"action": "ISOLATE_FLOW"}
    test_risk = {"risk_score": 0.99, "risk_level": "HIGH"}
    test_gate = {
        "gate_decision": "NEEDS_HUMAN_APPROVAL",
        "final_action": "ISOLATE_FLOW",
        "gate_reason": "High risk requires human authorization.",
    }
    test_row_id = log_decision(
        event=test_event,
        detection_result=test_det,
        action_proposal=test_act,
        risk_result=test_risk,
        gate_result=test_gate,
        source_agent="NETWORK",
        mitre_technique_id="T1110",
    )
    print(f"Logged escalated test event -> Row ID: {test_row_id}")

    # Verify initially PENDING
    pending_list = get_pending_approvals(limit=10)
    matching_pending = [r for r in pending_list if r["id"] == test_row_id]
    assert len(matching_pending) == 1, f"Expected row {test_row_id} in pending approvals!"
    assert matching_pending[0]["human_decision"] == "PENDING"
    print(f"Confirmed: Row {test_row_id} is logged with human_decision='PENDING'.")

    # 2. Record approval -> should return True
    success_approve = record_human_decision(test_row_id, "APPROVED")
    assert success_approve is True, "Expected record_human_decision() to return True!"
    print("Confirmed: Approval recorded successfully (returned True).")

    # Verify row now shows APPROVED
    recent_rows_after = get_recent_decisions(limit=5)
    approved_row = next(r for r in recent_rows_after if r["id"] == test_row_id)
    assert approved_row["human_decision"] == "APPROVED"
    assert approved_row["human_decision_timestamp"] is not None
    print(f"Confirmed: Row {test_row_id} updated to 'APPROVED' at {approved_row['human_decision_timestamp']}.")

    # 3. Idempotency test: attempt to REJECT the SAME row -> should return False
    print("Testing idempotency guard: attempting to overwrite APPROVED with REJECTED...")
    attempt_overwrite = record_human_decision(test_row_id, "REJECTED")
    assert attempt_overwrite is False, "Expected idempotency guard to reject overwrite and return False!"
    recent_rows_final = get_recent_decisions(limit=5)
    final_row = next(r for r in recent_rows_final if r["id"] == test_row_id)
    assert final_row["human_decision"] == "APPROVED", "Row decision was overwritten despite idempotency guard!"
    print("Confirmed: Idempotency guard rejected overwrite (returned False), decision remains 'APPROVED'.")
    print("\n" + "=" * 70)
    print("ALL AUDIT LOG & HUMAN APPROVAL TESTS PASSED SUCCESSFULLY.")
    print("=" * 70)

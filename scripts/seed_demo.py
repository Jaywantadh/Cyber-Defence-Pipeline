"""Seed Demo Database Script (Phase 3A-v2).

Usage:
    $env:DEMO_PASSWORD = "StrongDemoPassword!2026"
    python -m scripts.seed_demo --events 2500 --days 14 --seed 7 --db data/demo/audit_demo.db
"""

import argparse
from datetime import datetime, timedelta, timezone
import math
import os
from pathlib import Path
import sqlite3
import sys
from typing import Any, Dict, List

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from api.auth import ensure_users_table, hash_password
from api.settings import KNOWN_DEFAULT_PASSWORDS
from modules.analytics import ensure_analytics_tables_and_indexes, record_simulator_annotation
from modules.audit_chain import verify_chain
from modules.audit_log import get_connection, init_db, record_human_decision
from modules.autonomy import reset_circuit_breaker
from modules.clock import override_clock
from modules.cyber_range import (
    generate_multi_stage_intrusion_campaign,
    generate_normal_operations_day,
)
from modules.dataset_loader import load_raw_data
from modules.host_dataset_generator import generate_host_events
from modules.iam_dataset_generator import generate_iam_events
from modules.ingestion import normalize_events
from modules.model_loader import load_models
from modules.pipeline_core import process_event
from modules.policy import set_policy
from modules.response_executor import execute_action, monitor_outcome, undo_action


def _validate_demo_password(pw: str) -> None:
    if not pw or len(pw) < 8 or pw.lower() in KNOWN_DEFAULT_PASSWORDS:
        raise SystemExit(
            "ERROR: DEMO_PASSWORD env var must be set, >= 8 chars, and not a known default password."
        )


def _seed_user(conn: sqlite3.Connection, username: str, password: str, role: str) -> None:
    now_utc = datetime.now(timezone.utc).isoformat()
    existing = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
    if existing is None:
        conn.execute(
            "INSERT INTO users (username, password_hash, role, created_at, disabled) VALUES (?, ?, ?, ?, 0)",
            (username, hash_password(password), role, now_utc),
        )


def _diurnal_timestamps(n: int, days: int, end_dt: datetime, rng: np.random.Generator) -> List[datetime]:
    """Generate `n` sorted UTC timestamps over `days` with a realistic diurnal curve."""
    start_dt = end_dt - timedelta(days=days)
    total_secs = int((end_dt - start_dt).total_seconds())
    accepted: List[datetime] = []
    while len(accepted) < n:
        cand_secs = rng.integers(0, max(1, total_secs - 120), size=max(n - len(accepted), 64))
        for s in cand_secs:
            dt = start_dt + timedelta(seconds=int(s))
            # Peak around 14:00 UTC, trough around 02:00 UTC
            weight = 0.28 + 0.72 * (0.5 * (1.0 + math.sin((dt.hour - 8) / 24.0 * 2.0 * math.pi)))
            if rng.random() < weight:
                accepted.append(dt)
                if len(accepted) >= n:
                    break
    accepted.sort()
    return accepted


def seed_demo(
    events: int = 2500,
    days: int = 14,
    seed: int = 7,
    db_path: str = "data/demo/audit_demo.db",
) -> Dict[str, Any]:
    pw = (os.environ.get("DEMO_PASSWORD") or "").strip()
    _validate_demo_password(pw)

    os.environ["NOTIFICATIONS_DISABLED"] = "1"
    resolved_db = Path(db_path)
    if not resolved_db.is_absolute():
        resolved_db = PROJECT_ROOT / resolved_db
    resolved_db.parent.mkdir(parents=True, exist_ok=True)
    if resolved_db.exists():
        resolved_db.unlink()

    init_db(resolved_db)
    with get_connection(resolved_db) as conn:
        ensure_users_table(conn)
        ensure_analytics_tables_and_indexes(conn)
        _seed_user(conn, "admin", pw, "ADMIN")
        _seed_user(conn, "analyst1", pw, "ANALYST")
        _seed_user(conn, "viewer1", pw, "VIEWER")
        conn.commit()

    models = load_models(PROJECT_ROOT / "models", n_jobs=1)
    rng = np.random.default_rng(seed)

    # Prepare pools for all 3 domains
    net_all = normalize_events(load_raw_data(PROJECT_ROOT / "data" / "raw" / "Tuesday-WorkingHours.pcap_ISCX.csv"))
    net_atk = [e for e in net_all if e["label"] != "BENIGN"]
    net_ben = [e for e in net_all if e["label"] == "BENIGN"]

    host_df = generate_host_events(max(events, 2000), 0.12, seed)
    host_records = host_df.to_dict(orient="records")
    host_atk = [e for e in host_records if e.get("label") != "BENIGN"]
    host_ben = [e for e in host_records if e.get("label") == "BENIGN"]

    iam_df = generate_iam_events(max(events, 2000), 0.12, seed + 1)
    iam_records = iam_df.to_dict(orient="records")
    iam_atk = [e for e in iam_records if e.get("label") != "BENIGN"]
    iam_ben = [e for e in iam_records if e.get("label") == "BENIGN"]

    now_dt = datetime.now(timezone.utc)
    start_dt = now_dt - timedelta(days=days)
    timestamps = _diurnal_timestamps(events, days, now_dt, rng)

    # Timeline milestones inside the 14-day window
    policy_on_dt = start_dt + timedelta(days=max(1, int(days * 0.55)))
    policy_off_dt = start_dt + timedelta(days=max(2, int(days * 0.72)))
    burst_windows = [
        (start_dt + timedelta(days=days * 0.20), start_dt + timedelta(days=days * 0.20, hours=1)),
        (start_dt + timedelta(days=days * 0.50), start_dt + timedelta(days=days * 0.50, hours=1)),
        (start_dt + timedelta(days=days * 0.88), start_dt + timedelta(days=days * 0.88, hours=1)),
    ]

    policy_on_applied = False
    breaker_tripped_done = False
    policy_off_applied = False

    record_simulator_annotation(
        resolved_db,
        "SIMULATOR_START",
        "Demo 14-day replay started",
        ts=start_dt.isoformat(),
    )

    seeded_count = 0
    for idx, ts_dt in enumerate(timestamps):
        # Policy change 1: turn autonomy ON for pilot window
        if not policy_on_applied and ts_dt >= policy_on_dt:
            with override_clock(lambda t=ts_dt: t):
                set_policy(
                    {"allow_autonomous_act": True},
                    changed_by="admin",
                    reason="Enable autonomous ACT pilot for reversible containment",
                    db_path=resolved_db,
                )
            policy_on_applied = True

        # Inject autonomous false-positive disruptions during autonomy-ON period to trip circuit breaker
        if policy_on_applied and not breaker_tripped_done and ts_dt >= policy_on_dt + timedelta(hours=2):
            # Pick benign host/iam events that can trigger reversible containment or FP in autonomy mode
            for fp_i in range(4):
                fp_ts = ts_dt + timedelta(seconds=fp_i * 15)
                fp_ev = dict(host_ben[int(rng.integers(0, len(host_ben)))])
                # Force a benign-labeled event that models/rules score as reversible threat or benign FP test
                fp_ev["process_name"] = "powershell.exe"
                fp_ev["parent_process"] = "explorer.exe"
                fp_ev["label"] = "BENIGN"
                with override_clock(lambda t=fp_ts: t):
                    res = process_event("HOST", fp_ev, models=models, db_path=resolved_db, source="demo_seed")
                    seeded_count += 1
                    aid = res.get("audit_id")
                    if aid and (res.get("execution") or {}).get("executed"):
                        monitor_outcome(aid, db_path=resolved_db)
            breaker_tripped_done = True

        # Policy change 2: reset breaker + turn autonomy back OFF after pilot
        if policy_on_applied and not policy_off_applied and ts_dt >= policy_off_dt:
            with override_clock(lambda t=ts_dt: t):
                try:
                    reset_circuit_breaker(
                        analyst_id="admin",
                        reason="Completed pilot review; resetting breaker",
                        db_path=resolved_db,
                    )
                except Exception:
                    pass
                set_policy(
                    {"allow_autonomous_act": False},
                    changed_by="admin",
                    reason="Restore human-in-the-loop default policy",
                    db_path=resolved_db,
                )
            policy_off_applied = True

        in_burst = any(b_start <= ts_dt <= b_end for b_start, b_end in burst_windows)
        atk_prob = 0.45 if in_burst else 0.08
        is_atk = bool(rng.random() < atk_prob)
        dom = ("NETWORK", "HOST", "IAM")[idx % 3]
        if dom == "NETWORK":
            pool = net_atk if is_atk else net_ben
        elif dom == "HOST":
            pool = host_atk if is_atk else host_ben
        else:
            pool = iam_atk if is_atk else iam_ben

        ev = dict(pool[int(rng.integers(0, len(pool)))])
        with override_clock(lambda t=ts_dt: t):
            res = process_event(dom, ev, models=models, db_path=resolved_db, source="demo_seed")
            seeded_count += 1
            aid = res.get("audit_id")
            if aid and (res.get("execution") or {}).get("executed"):
                monitor_outcome(aid, db_path=resolved_db)

    # Inject 3 campaigns at distinct times in the 14-day window
    campaigns = [
        ("INTRUSION-01", start_dt + timedelta(days=days * 0.25), generate_multi_stage_intrusion_campaign(random_state=seed)),
        ("INTRUSION-02", start_dt + timedelta(days=days * 0.65), generate_multi_stage_intrusion_campaign(random_state=seed + 10)),
        ("NORMALDAY-01", start_dt + timedelta(days=days * 0.85), generate_normal_operations_day(random_state=seed + 20)),
    ]
    for cid, c_base_dt, stages in campaigns:
        for s_idx, stg in enumerate(stages):
            s_dt = c_base_dt + timedelta(seconds=s_idx * 45)
            with override_clock(lambda t=s_dt: t):
                process_event(
                    stg["source_agent"],
                    stg["event"],
                    models=models,
                    db_path=resolved_db,
                    source="demo_seed",
                    campaign_id=cid,
                    campaign_stage=f"Stage {stg['stage_number']}: {stg['stage_name']}",
                )
                seeded_count += 1

    # Record ~120 human decisions across historical ASSIST rows (leave recent ~25 PENDING for live triage)
    with get_connection(resolved_db) as conn:
        conn.row_factory = sqlite3.Row
        pending_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT id, timestamp, source_agent, final_action FROM audit_log "
                "WHERE gate_decision = 'NEEDS_HUMAN_APPROVAL' AND human_decision = 'PENDING' "
                "ORDER BY id ASC"
            ).fetchall()
        ]

    # Leave the newest ~25 pending, and distribute ~120 human decisions across the full 14-day window
    # (including recent 24h rows so 24h/7d/30d views all have outcomes & response times).
    pool_rows = pending_rows[:-25] if len(pending_rows) > 35 else pending_rows
    target_decide = min(120, len(pool_rows))
    if target_decide > 0 and len(pool_rows) > target_decide:
        indices = np.linspace(0, len(pool_rows) - 1, num=target_decide, dtype=int)
        chosen_rows = [pool_rows[int(i)] for i in indices]
    else:
        chosen_rows = pool_rows[:target_decide]
    decided_count = 0
    undone_id = None
    for idx, row in enumerate(chosen_rows):
        aid = int(row["id"])
        dom = str(row["source_agent"]).upper()
        det_dt = datetime.fromisoformat(str(row["timestamp"]))
        if det_dt.tzinfo is None:
            det_dt = det_dt.replace(tzinfo=timezone.utc)
        dec_dt = min(now_dt - timedelta(seconds=10), det_dt + timedelta(seconds=int(rng.integers(35, 900))))

        mod = idx % 10
        if mod < 5:
            dec, ovr = "APPROVED", None
        elif mod < 8:
            dec, ovr = "REJECTED", None
        else:
            dec = "OVERRIDDEN"
            ovr = (
                "ISOLATE_FLOW"
                if dom == "NETWORK"
                else ("TERMINATE_PROCESS" if dom == "HOST" else "RESET_CREDENTIALS")
            )

        with override_clock(lambda t=dec_dt: t):
            if record_human_decision(
                aid,
                dec,
                db_path=resolved_db,
                analyst_id="analyst1",
                note=f"Demo triage #{idx+1}",
                override_action=ovr,
            ):
                decided_count += 1
                if dec in ("APPROVED", "OVERRIDDEN"):
                    exec_dt = min(now_dt - timedelta(seconds=5), dec_dt + timedelta(seconds=int(rng.integers(2, 20))))
                    with override_clock(lambda t=exec_dt: t):
                        execute_action(aid, executed_by="analyst1", db_path=resolved_db)
                monitor_outcome(aid, db_path=resolved_db)

    # Perform 1 undo on a reversible action
    with get_connection(resolved_db) as conn:
        rev_row = conn.execute(
            "SELECT id, timestamp FROM audit_log "
            "WHERE final_action IN ('RATE_LIMIT_FLOW', 'SANDBOX_PROCESS', 'REQUIRE_MFA_STEPUP') "
            "AND human_decision = 'PENDING' ORDER BY id ASC LIMIT 1"
        ).fetchone()
    if rev_row is not None:
        u_id = int(rev_row[0])
        u_dt = datetime.fromisoformat(str(rev_row[1]))
        if u_dt.tzinfo is None:
            u_dt = u_dt.replace(tzinfo=timezone.utc)
        with override_clock(lambda t=min(now_dt - timedelta(seconds=5), u_dt + timedelta(seconds=90)): t):
            record_human_decision(u_id, "APPROVED", db_path=resolved_db, analyst_id="analyst1", note="Demo reversible action")
            execute_action(u_id, executed_by="analyst1", db_path=resolved_db)
            undo_res = undo_action(u_id, undone_by="analyst1", reason="Demo rollback verification", db_path=resolved_db)
            if undo_res.get("undone"):
                undone_id = u_id

    record_simulator_annotation(
        resolved_db,
        "SIMULATOR_STOP",
        "Demo 14-day replay completed",
        ts=now_dt.isoformat(),
    )

    chain_res = verify_chain(resolved_db)
    if not chain_res["ok"]:
        raise RuntimeError(f"Demo seed produced invalid audit chain: {chain_res}")

    summary = {
        "db_path": str(resolved_db),
        "events_seeded": seeded_count,
        "days": days,
        "human_decisions_recorded": decided_count,
        "undone_audit_id": undone_id,
        "verify_chain_ok": chain_res["ok"],
        "chain_events": chain_res["events"],
    }
    print(summary)
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed demo SQLite database for Phase 3A-v2 GUI.")
    parser.add_argument("--events", type=int, default=2500)
    parser.add_argument("--days", type=int, default=14)
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--db", type=str, default="data/demo/audit_demo.db")
    args = parser.parse_args()
    seed_demo(events=args.events, days=args.days, seed=args.seed, db_path=args.db)


if __name__ == "__main__":
    main()

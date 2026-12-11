"""SQL-Aggregated Analytics Queries for the SOC Control Plane (Phase 2D).

Uses SQLite SQL aggregates only (no full-table pandas reads).
Ground truth (`sim_outcomes`) is accessed ONLY by `get_analytics_outcomes` and
outcome KPIs in `get_analytics_summary`.
"""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Optional, Tuple, Union

from modules.asset_inventory import ASSET_INVENTORY
from modules.audit_chain import ensure_chain_table
from modules.audit_log import get_connection
from modules.correlator import ensure_incidents_table
from modules.explainability import MITRE_ATTCK_MAPPING
from modules.sim_environment import ensure_sim_tables


def _open_analytics_conn(db_path: Union[str, Path]) -> sqlite3.Connection:
    resolved = Path(db_path)
    if resolved.exists():
        conn = sqlite3.connect(str(resolved), timeout=5.0)
    else:
        conn = get_connection(db_path)
    conn.execute("PRAGMA temp_store = MEMORY")
    conn.execute("PRAGMA mmap_size = 67108864")
    return conn

WINDOW_SECONDS: Dict[str, int] = {
    "1h": 3600,
    "24h": 86400,
    "7d": 7 * 86400,
    "30d": 30 * 86400,
}

WINDOW_BUCKET_SECONDS: Dict[str, int] = {
    "1h": 60,       # 1 min
    "24h": 900,     # 15 min
    "7d": 7200,     # 2 h
    "30d": 21600,   # 6 h
}


def ensure_analytics_tables_and_indexes(conn: sqlite3.Connection) -> None:
    """Ensures `simulator_annotations` table and `audit_log` indexes exist."""
    if (
        conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_audit_log_analytics_cover'"
        ).fetchone()
        is not None
        and conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='simulator_annotations'"
        ).fetchone()
        is not None
    ):
        return
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS simulator_annotations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            event_type TEXT NOT NULL,
            detail TEXT
        )
        """
    )
    cur = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='audit_log'")
    if cur.fetchone() is not None:
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp ON audit_log(timestamp)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_log_autonomy_tier ON audit_log(autonomy_tier)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_log_source_agent ON audit_log(source_agent)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_log_human_decision ON audit_log(human_decision)")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_log_analytics_cover ON audit_log("
            "timestamp, source_agent, autonomy_tier, risk_level, gate_decision, "
            "human_decision, detection_prediction, risk_score, mitre_technique_id, "
            "asset_id, human_decision_timestamp)"
        )


def record_simulator_annotation(
    db_path: Union[str, Path],
    event_type: str,
    detail: Optional[str] = None,
    ts: Optional[str] = None,
) -> None:
    from modules.clock import utc_now_iso

    now_ts = ts or utc_now_iso()
    with _open_analytics_conn(db_path) as conn:
        ensure_analytics_tables_and_indexes(conn)
        conn.execute(
            "INSERT INTO simulator_annotations (ts, event_type, detail) VALUES (?, ?, ?)",
            (now_ts, event_type, detail),
        )
        conn.commit()


def _window_bounds(window: str, now: Optional[datetime] = None) -> Tuple[datetime, datetime, datetime, int]:
    if window not in WINDOW_SECONDS:
        raise ValueError(f"Invalid window {window!r}; expected one of {sorted(WINDOW_SECONDS)}")
    from modules.clock import utc_now

    ref = now or utc_now()
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    secs = WINDOW_SECONDS[window]
    cur_start = ref - timedelta(seconds=secs)
    prev_start = cur_start - timedelta(seconds=secs)
    return prev_start, cur_start, ref, WINDOW_BUCKET_SECONDS[window]


def _bucket_epoch(dt_end: datetime, secs: int, bucket_secs: int) -> int:
    end_epoch = int(dt_end.timestamp())
    return (end_epoch // bucket_secs) * bucket_secs


def _percentile(sorted_vals: List[float], pct: float) -> Optional[float]:
    if not sorted_vals:
        return None
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(sorted_vals) - 1)
    if f == c:
        return round(sorted_vals[f], 3)
    return round(sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f), 3)


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone() is not None


def _kpi_window_stats(
    conn: sqlite3.Connection,
    start_iso: str,
    end_iso: str,
) -> Dict[str, Any]:
    row = conn.execute(
        """
        SELECT
            COUNT(*) AS decisions,
            SUM(CASE WHEN gate_decision = 'NEEDS_HUMAN_APPROVAL' AND human_decision = 'PENDING' THEN 1 ELSE 0 END) AS pending_review,
            SUM(CASE WHEN autonomy_tier = 'ACT' AND gate_decision = 'AUTO_EXECUTE' THEN 1 ELSE 0 END) AS autonomous_actions
        FROM audit_log
        WHERE timestamp >= ? AND timestamp <= ?
        """,
        (start_iso, end_iso),
    ).fetchone()
    decisions = int(row[0] or 0)
    pending = int(row[1] or 0)
    autonomous = int(row[2] or 0)

    false_action_rate = 0.0
    mean_str = 0.0
    analyst_accuracy = 0.0
    if _table_exists(conn, "sim_outcomes"):
        orow = conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN outcome = 'FALSE_POSITIVE_DISRUPTION' THEN 1 ELSE 0 END) AS fp,
                SUM(CASE WHEN outcome IN ('CONTAINED_TRUE_THREAT', 'FALSE_POSITIVE_DISRUPTION') THEN 1 ELSE 0 END) AS executed,
                SUM(CASE WHEN outcome IN ('CONTAINED_TRUE_THREAT', 'CORRECTLY_DISMISSED') THEN 1 ELSE 0 END) AS correct,
                AVG(seconds_to_respond) AS mean_resp
            FROM sim_outcomes o
            JOIN audit_log a ON a.id = o.audit_id
            WHERE a.timestamp >= ? AND a.timestamp <= ?
            """,
            (start_iso, end_iso),
        ).fetchone()
        total_out = int(orow[0] or 0)
        fp = int(orow[1] or 0)
        executed = int(orow[2] or 0)
        correct = int(orow[3] or 0)
        false_action_rate = round(fp / executed, 4) if executed > 0 else 0.0
        analyst_accuracy = round(correct / total_out, 4) if total_out > 0 else 0.0
        mean_str = round(float(orow[4] or 0.0), 3)

    return {
        "decisions": float(decisions),
        "pending_review": float(pending),
        "autonomous_actions": float(autonomous),
        "false_action_rate": float(false_action_rate),
        "mean_seconds_to_respond": float(mean_str),
        "analyst_accuracy": float(analyst_accuracy),
    }


def get_analytics_summary(
    db_path: Union[str, Path],
    window: str = "24h",
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    prev_start, cur_start, ref, _ = _window_bounds(window, now=now)
    prev_iso = prev_start.isoformat()
    cur_iso = cur_start.isoformat()
    end_iso = ref.isoformat()

    with _open_analytics_conn(db_path) as conn:
        ensure_analytics_tables_and_indexes(conn)
        if not _table_exists(conn, "audit_log"):
            empty_kpi = {"value": 0.0, "previous_period": 0.0, "delta": 0.0, "sparkline": []}
            return {
                "window": window,
                "decisions": empty_kpi,
                "pending_review": empty_kpi,
                "autonomous_actions": empty_kpi,
                "false_action_rate": empty_kpi,
                "mean_seconds_to_respond": empty_kpi,
                "analyst_accuracy": empty_kpi,
            }

        prev_stats = _kpi_window_stats(conn, prev_iso, cur_iso)

        # Single SQL pass for current window totals + <=24-bucket sparkline using fast substr
        secs = WINDOW_SECONDS[window]
        spark_rows = conn.execute(
            """
            SELECT
                substr(timestamp, 1, 13) AS hr_key,
                COUNT(*) AS decs,
                SUM(CASE WHEN gate_decision = 'NEEDS_HUMAN_APPROVAL' AND human_decision = 'PENDING' THEN 1 ELSE 0 END) AS pend,
                SUM(CASE WHEN autonomy_tier = 'ACT' AND gate_decision = 'AUTO_EXECUTE' THEN 1 ELSE 0 END) AS auto_act
            FROM audit_log
            WHERE timestamp >= ? AND timestamp <= ?
            GROUP BY hr_key
            ORDER BY hr_key ASC
            """,
            (cur_iso, end_iso),
        ).fetchall()

        total_decs = 0
        total_pend = 0
        total_auto = 0
        spark_decs: List[float] = []
        spark_pend: List[float] = []
        spark_auto: List[float] = []
        for _, decs, pend, auto_act in spark_rows:
            d_i = int(decs or 0)
            p_i = int(pend or 0)
            a_i = int(auto_act or 0)
            total_decs += d_i
            total_pend += p_i
            total_auto += a_i
            spark_decs.append(float(d_i))
            spark_pend.append(float(p_i))
            spark_auto.append(float(a_i))

        # Downsample sparkline to <= 24 points if > 24 hours (7d / 30d)
        if len(spark_decs) > 24:
            step = max(1, (len(spark_decs) + 23) // 24)
            spark_decs = [sum(spark_decs[i : i + step]) for i in range(0, len(spark_decs), step)][:24]
            spark_pend = [sum(spark_pend[i : i + step]) for i in range(0, len(spark_pend), step)][:24]
            spark_auto = [sum(spark_auto[i : i + step]) for i in range(0, len(spark_auto), step)][:24]

        cur_stats = {
            "decisions": float(total_decs),
            "pending_review": float(total_pend),
            "autonomous_actions": float(total_auto),
            "false_action_rate": 0.0,
            "mean_seconds_to_respond": 0.0,
            "analyst_accuracy": 0.0,
        }
        if _table_exists(conn, "sim_outcomes"):
            orow = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN outcome = 'FALSE_POSITIVE_DISRUPTION' THEN 1 ELSE 0 END) AS fp,
                    SUM(CASE WHEN outcome IN ('CONTAINED_TRUE_THREAT', 'FALSE_POSITIVE_DISRUPTION') THEN 1 ELSE 0 END) AS executed,
                    SUM(CASE WHEN outcome IN ('CONTAINED_TRUE_THREAT', 'CORRECTLY_DISMISSED') THEN 1 ELSE 0 END) AS correct,
                    AVG(seconds_to_respond) AS mean_resp
                FROM sim_outcomes o
                JOIN audit_log a ON a.id = o.audit_id
                WHERE a.timestamp >= ? AND a.timestamp <= ?
                """,
                (cur_iso, end_iso),
            ).fetchone()
            total_out = int(orow[0] or 0)
            fp = int(orow[1] or 0)
            executed = int(orow[2] or 0)
            correct = int(orow[3] or 0)
            cur_stats["false_action_rate"] = round(fp / executed, 4) if executed > 0 else 0.0
            cur_stats["analyst_accuracy"] = round(correct / total_out, 4) if total_out > 0 else 0.0
            cur_stats["mean_seconds_to_respond"] = round(float(orow[4] or 0.0), 3)

    def _build_kpi(name: str, spark: List[float]) -> Dict[str, Any]:
        val = cur_stats[name]
        prev = prev_stats[name]
        return {
            "value": val,
            "previous_period": prev,
            "delta": round(val - prev, 4),
            "sparkline": spark,
        }

    return {
        "window": window,
        "decisions": _build_kpi("decisions", spark_decs),
        "pending_review": _build_kpi("pending_review", spark_pend),
        "autonomous_actions": _build_kpi("autonomous_actions", spark_auto),
        "false_action_rate": _build_kpi("false_action_rate", []),
        "mean_seconds_to_respond": _build_kpi("mean_seconds_to_respond", []),
        "analyst_accuracy": _build_kpi("analyst_accuracy", []),
    }


def get_analytics_timeseries(
    db_path: Union[str, Path],
    window: str = "24h",
    group: str = "tier",
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    col_map = {
        "tier": "COALESCE(autonomy_tier, 'UNKNOWN')",
        "source": "COALESCE(source_agent, 'UNKNOWN')",
        "risk_level": "COALESCE(risk_level, 'UNKNOWN')",
    }
    if group not in col_map:
        raise ValueError(f"Invalid group {group!r}; expected one of {sorted(col_map)}")

    _, cur_start, ref, bucket_secs = _window_bounds(window, now=now)
    cur_iso = cur_start.isoformat()
    end_iso = ref.isoformat()
    group_expr = col_map[group]

    points: List[Dict[str, Any]] = []
    annotations: List[Dict[str, Any]] = []

    with _open_analytics_conn(db_path) as conn:
        ensure_analytics_tables_and_indexes(conn)
        if _table_exists(conn, "audit_log"):
            rows = conn.execute(
                f"""
                SELECT
                    (CAST(unixepoch(timestamp) / ? AS INTEGER) * ?) AS b_ep,
                    {group_expr} AS grp,
                    COUNT(*) AS cnt
                FROM audit_log
                WHERE timestamp >= ? AND timestamp <= ?
                GROUP BY b_ep, grp
                ORDER BY b_ep ASC
                """,
                (bucket_secs, bucket_secs, cur_iso, end_iso),
            ).fetchall()
            buckets: Dict[int, Dict[str, int]] = {}
            for b_ep, grp, cnt in rows:
                if b_ep is None:
                    continue
                ep = int(b_ep)
                buckets.setdefault(ep, {})[str(grp)] = int(cnt)
            for ep in sorted(buckets.keys()):
                points.append(
                    {
                        "bucket": datetime.fromtimestamp(ep, tz=timezone.utc).isoformat(),
                        "counts": buckets[ep],
                    }
                )

        if _table_exists(conn, "audit_chain"):
            for ts_str, ev_type, payload_str in conn.execute(
                """
                SELECT ts, event_type, payload FROM audit_chain
                WHERE event_type IN ('POLICY_CHANGE', 'AUTONOMY_DISABLED', 'CIRCUIT_BREAKER_RESET')
                  AND ts >= ? AND ts <= ?
                ORDER BY seq ASC
                """,
                (cur_iso, end_iso),
            ).fetchall():
                annotations.append({"ts": ts_str, "type": ev_type, "detail": payload_str})

        if _table_exists(conn, "simulator_annotations"):
            for ts_str, ev_type, detail in conn.execute(
                """
                SELECT ts, event_type, detail FROM simulator_annotations
                WHERE ts >= ? AND ts <= ?
                ORDER BY id ASC
                """,
                (cur_iso, end_iso),
            ).fetchall():
                annotations.append({"ts": ts_str, "type": ev_type, "detail": detail})

    annotations.sort(key=lambda a: a["ts"])
    return {
        "window": window,
        "bucket_seconds": bucket_secs,
        "group": group,
        "points": points,
        "annotations": annotations,
    }


def get_analytics_funnel(
    db_path: Union[str, Path],
    window: str = "24h",
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    _, cur_start, ref, _ = _window_bounds(window, now=now)
    cur_iso = cur_start.isoformat()
    end_iso = ref.isoformat()

    nodes: Dict[str, int] = {"events": 0}
    links_map: Dict[Tuple[str, str], int] = {}

    with _open_analytics_conn(db_path) as conn:
        ensure_analytics_tables_and_indexes(conn)
        if _table_exists(conn, "audit_log"):
            rows = conn.execute(
                """
                SELECT
                    (CASE WHEN UPPER(COALESCE(detection_prediction, 'BENIGN')) = 'THREAT' THEN 1 ELSE 0 END) * 100
                    + (CASE autonomy_tier WHEN 'OBSERVE' THEN 0 WHEN 'ASSIST' THEN 1 WHEN 'ACT' THEN 2 ELSE 3 END) * 10
                    + (CASE
                        WHEN human_decision = 'APPROVED' THEN 0
                        WHEN human_decision = 'REJECTED' THEN 1
                        WHEN human_decision = 'OVERRIDDEN' THEN 2
                        WHEN human_decision = 'PENDING' THEN 3
                        WHEN autonomy_tier = 'ACT' AND gate_decision = 'AUTO_EXECUTE' THEN 4
                        ELSE 5
                      END) AS code,
                    COUNT(*) AS cnt
                FROM audit_log
                WHERE timestamp >= ? AND timestamp <= ?
                GROUP BY code
                """,
                (cur_iso, end_iso),
            ).fetchall()

            tiers_dec = ("OBSERVE", "ASSIST", "ACT", "OBSERVE")
            outs_dec = ("APPROVED", "REJECTED", "OVERRIDDEN", "PENDING", "AUTONOMOUS", "NONE")
            for code, cnt in rows:
                c = int(cnt)
                code_i = int(code)
                verdict = "THREAT" if code_i >= 100 else "BENIGN"
                tier = tiers_dec[(code_i % 100) // 10]
                outcome = outs_dec[code_i % 10]
                v_node = f"verdict:{verdict}"
                t_node = f"tier:{tier}"
                o_node = f"outcome:{outcome}"
                nodes["events"] = nodes.get("events", 0) + c
                nodes[v_node] = nodes.get(v_node, 0) + c
                nodes[t_node] = nodes.get(t_node, 0) + c
                nodes[o_node] = nodes.get(o_node, 0) + c
                links_map[("events", v_node)] = links_map.get(("events", v_node), 0) + c
                links_map[(v_node, t_node)] = links_map.get((v_node, t_node), 0) + c
                links_map[(t_node, o_node)] = links_map.get((t_node, o_node), 0) + c

    return {
        "window": window,
        "total_events": nodes["events"],
        "nodes": [{"id": k, "value": v} for k, v in nodes.items()],
        "links": [
            {"source": src, "target": dst, "value": val}
            for (src, dst), val in links_map.items()
        ],
    }


def get_analytics_heatmap(
    db_path: Union[str, Path],
    window: str = "24h",
    x: str = "hour",
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    if x not in ("hour", "day"):
        raise ValueError(f"Invalid x {x!r}; expected 'hour' or 'day'")
    _, cur_start, ref, _ = _window_bounds(window, now=now)
    sub_len = 13 if x == "hour" else 10

    cells: List[Dict[str, Any]] = []
    with _open_analytics_conn(db_path) as conn:
        ensure_analytics_tables_and_indexes(conn)
        if _table_exists(conn, "audit_log"):
            rows = conn.execute(
                f"""
                SELECT
                    substr(timestamp, 1, {sub_len}) AS x_bucket,
                    COALESCE(source_agent, 'UNKNOWN') AS src,
                    COUNT(*) AS cnt
                FROM audit_log
                WHERE timestamp >= ? AND timestamp <= ?
                GROUP BY x_bucket, src
                ORDER BY x_bucket ASC, src ASC
                """,
                (cur_start.isoformat(), ref.isoformat()),
            ).fetchall()
            for xb, src, cnt in rows:
                if xb is not None:
                    xb_str = str(xb)
                    x_fmt = f"{xb_str[:10]} {xb_str[11:13]}:00" if x == "hour" and len(xb_str) >= 13 else xb_str
                    cells.append({"x": x_fmt, "source": src, "count": int(cnt)})

    return {"window": window, "x_axis": x, "cells": cells}


def get_analytics_risk_distribution(
    db_path: Union[str, Path],
    window: str = "24h",
    bins: int = 20,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    if bins < 1 or bins > 100:
        raise ValueError("bins must be between 1 and 100")
    _, cur_start, ref, _ = _window_bounds(window, now=now)

    series: Dict[str, List[int]] = {}
    with _open_analytics_conn(db_path) as conn:
        ensure_analytics_tables_and_indexes(conn)
        if _table_exists(conn, "audit_log"):
            rows = conn.execute(
                """
                SELECT
                    (CASE source_agent WHEN 'NETWORK' THEN 0 WHEN 'HOST' THEN 1 WHEN 'IAM' THEN 2 ELSE 3 END) * 1000
                    + MIN(? - 1, MAX(0, CAST(COALESCE(risk_score, 0.0) * ? AS INTEGER))) AS code,
                    COUNT(*) AS cnt
                FROM audit_log
                WHERE timestamp >= ? AND timestamp <= ?
                GROUP BY code
                """,
                (bins, bins, cur_start.isoformat(), ref.isoformat()),
            ).fetchall()
            src_names = ("NETWORK", "HOST", "IAM", "UNKNOWN")
            for code, cnt in rows:
                c_i = int(code)
                src = src_names[min(3, c_i // 1000)]
                b_idx = c_i % 1000
                arr = series.setdefault(src, [0] * bins)
                if 0 <= b_idx < bins:
                    arr[b_idx] = int(cnt)

    edges = [round(i / bins, 4) for i in range(bins + 1)]
    return {"window": window, "bins": bins, "edges": edges, "by_source": series}


def get_analytics_attack_matrix(
    db_path: Union[str, Path],
    window: str = "24h",
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    _, cur_start, ref, _ = _window_bounds(window, now=now)

    tech_meta: Dict[str, Tuple[str, str]] = {}
    for entry in MITRE_ATTCK_MAPPING.values():
        if entry:
            tech_meta[entry["technique_id"]] = (entry["tactic"], entry["technique_name"])

    items: List[Dict[str, Any]] = []
    with _open_analytics_conn(db_path) as conn:
        ensure_analytics_tables_and_indexes(conn)
        if _table_exists(conn, "audit_log"):
            rows = conn.execute(
                """
                SELECT mitre_technique_id, COUNT(*) AS cnt
                FROM audit_log
                WHERE mitre_technique_id IS NOT NULL
                  AND timestamp >= ? AND timestamp <= ?
                GROUP BY mitre_technique_id
                ORDER BY cnt DESC
                """,
                (cur_start.isoformat(), ref.isoformat()),
            ).fetchall()
            for tid, cnt in rows:
                tactic, tname = tech_meta.get(str(tid), ("Unknown", str(tid)))
                items.append(
                    {
                        "technique_id": str(tid),
                        "technique_name": tname,
                        "tactic": tactic,
                        "count": int(cnt),
                    }
                )

    return {
        "window": window,
        "basis": "inferred, not ground truth",
        "techniques": items,
    }


def get_analytics_response_times(
    db_path: Union[str, Path],
    window: str = "24h",
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    _, cur_start, ref, _ = _window_bounds(window, now=now)
    cur_iso = cur_start.isoformat()
    end_iso = ref.isoformat()

    dec_secs: List[float] = []
    exec_secs: List[float] = []

    with _open_analytics_conn(db_path) as conn:
        ensure_analytics_tables_and_indexes(conn)
        if _table_exists(conn, "audit_log"):
            for (delta,) in conn.execute(
                """
                SELECT (unixepoch(human_decision_timestamp) - unixepoch(timestamp)) AS dt
                FROM audit_log
                WHERE human_decision_timestamp IS NOT NULL
                  AND timestamp >= ? AND timestamp <= ?
                """,
                (cur_iso, end_iso),
            ).fetchall():
                if delta is not None:
                    dec_secs.append(max(0.0, float(delta)))

        if _table_exists(conn, "sim_outcomes") and _table_exists(conn, "audit_log"):
            for (delta,) in conn.execute(
                """
                SELECT o.seconds_to_respond
                FROM sim_outcomes o
                JOIN audit_log a ON a.id = o.audit_id
                WHERE o.seconds_to_respond IS NOT NULL
                  AND a.timestamp >= ? AND a.timestamp <= ?
                """,
                (cur_iso, end_iso),
            ).fetchall():
                if delta is not None:
                    exec_secs.append(max(0.0, float(delta)))

    dec_sorted = sorted(dec_secs)
    exec_sorted = sorted(exec_secs)

    def _hist(vals: List[float]) -> Dict[str, int]:
        buckets = {"<10s": 0, "10-60s": 0, "1-5m": 0, "5m+": 0}
        for v in vals:
            if v < 10:
                buckets["<10s"] += 1
            elif v < 60:
                buckets["10-60s"] += 1
            elif v < 300:
                buckets["1-5m"] += 1
            else:
                buckets["5m+"] += 1
        return buckets

    return {
        "window": window,
        "time_to_decision": {
            "count": len(dec_sorted),
            "p50": _percentile(dec_sorted, 50),
            "p90": _percentile(dec_sorted, 90),
            "p95": _percentile(dec_sorted, 95),
            "histogram": _hist(dec_sorted),
        },
        "time_to_execution": {
            "count": len(exec_sorted),
            "p50": _percentile(exec_sorted, 50),
            "p90": _percentile(exec_sorted, 90),
            "p95": _percentile(exec_sorted, 95),
            "histogram": _hist(exec_sorted),
        },
    }


def get_analytics_outcomes(
    db_path: Union[str, Path],
    window: str = "24h",
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Outcome breakdown using ground-truth dataset labels (research mode only)."""
    _, cur_start, ref, bucket_secs = _window_bounds(window, now=now)
    cur_iso = cur_start.isoformat()
    end_iso = ref.isoformat()

    totals = {
        "CONTAINED_TRUE_THREAT": 0,
        "FALSE_POSITIVE_DISRUPTION": 0,
        "MISSED_CONTAINMENT": 0,
        "CORRECTLY_DISMISSED": 0,
    }
    series: List[Dict[str, Any]] = []

    with _open_analytics_conn(db_path) as conn:
        ensure_analytics_tables_and_indexes(conn)
        if _table_exists(conn, "sim_outcomes") and _table_exists(conn, "audit_log"):
            rows = conn.execute(
                """
                SELECT
                    (CAST(unixepoch(a.timestamp) / ? AS INTEGER) * ?) AS b_ep,
                    o.outcome,
                    COUNT(*) AS cnt
                FROM sim_outcomes o
                JOIN audit_log a ON a.id = o.audit_id
                WHERE a.timestamp >= ? AND a.timestamp <= ?
                GROUP BY b_ep, o.outcome
                ORDER BY b_ep ASC
                """,
                (bucket_secs, bucket_secs, cur_iso, end_iso),
            ).fetchall()
            buckets: Dict[int, Dict[str, int]] = {}
            for b_ep, out, cnt in rows:
                c = int(cnt)
                out_str = str(out)
                if out_str in totals:
                    totals[out_str] += c
                if b_ep is not None:
                    ep = int(b_ep)
                    buckets.setdefault(ep, {})[out_str] = c
            for ep in sorted(buckets.keys()):
                series.append(
                    {
                        "bucket": datetime.fromtimestamp(ep, tz=timezone.utc).isoformat(),
                        "counts": buckets[ep],
                    }
                )

    total_all = sum(totals.values())
    executed = totals["CONTAINED_TRUE_THREAT"] + totals["FALSE_POSITIVE_DISRUPTION"]
    correct = totals["CONTAINED_TRUE_THREAT"] + totals["CORRECTLY_DISMISSED"]
    return {
        "window": window,
        "uses_dataset_labels": True,
        "totals": totals,
        "false_action_rate": round(totals["FALSE_POSITIVE_DISRUPTION"] / executed, 4) if executed > 0 else 0.0,
        "analyst_accuracy": round(correct / total_all, 4) if total_all > 0 else 0.0,
        "series": series,
    }


def get_analytics_assets_risk(
    db_path: Union[str, Path],
    window: str = "24h",
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    _, cur_start, ref, _ = _window_bounds(window, now=now)
    cur_iso = cur_start.isoformat()
    end_iso = ref.isoformat()

    by_asset: Dict[str, Dict[str, Any]] = {}
    with _open_analytics_conn(db_path) as conn:
        ensure_analytics_tables_and_indexes(conn)
        if _table_exists(conn, "audit_log"):
            for asset_id, cnt, max_risk in conn.execute(
                """
                SELECT asset_id, COUNT(*) AS cnt, MAX(COALESCE(risk_score, 0.0)) AS max_r
                FROM audit_log
                WHERE asset_id IS NOT NULL AND timestamp >= ? AND timestamp <= ?
                GROUP BY asset_id
                ORDER BY max_r DESC, cnt DESC
                """,
                (cur_iso, end_iso),
            ).fetchall():
                aid = str(asset_id)
                inv = ASSET_INVENTORY.get(aid)
                by_asset[aid] = {
                    "asset_id": aid,
                    "role": inv["role"] if inv else None,
                    "criticality_tier": inv["criticality_tier"] if inv else None,
                    "decisions": int(cnt),
                    "max_risk": round(float(max_risk or 0.0), 4),
                    "open_incidents": 0,
                    "sim_states": [],
                }

        if _table_exists(conn, "incidents"):
            for comp, cnt in conn.execute(
                "SELECT computer, COUNT(*) FROM incidents WHERE status = 'OPEN' AND computer IS NOT NULL GROUP BY computer"
            ).fetchall():
                cid = str(comp)
                if cid in by_asset:
                    by_asset[cid]["open_incidents"] = int(cnt)
                else:
                    inv = ASSET_INVENTORY.get(cid)
                    by_asset[cid] = {
                        "asset_id": cid,
                        "role": inv["role"] if inv else None,
                        "criticality_tier": inv["criticality_tier"] if inv else None,
                        "decisions": 0,
                        "max_risk": 0.0,
                        "open_incidents": int(cnt),
                        "sim_states": [],
                    }

        if _table_exists(conn, "sim_entities"):
            for etype, eid, st in conn.execute(
                "SELECT entity_type, entity_id, state FROM sim_entities"
            ).fetchall():
                eid_str = str(eid)
                comp = None
                if "|" in eid_str:
                    comp = eid_str.split("|", 1)[0]
                elif "@" in eid_str:
                    comp = eid_str.split("@", 1)[1]
                if comp and comp in by_asset:
                    by_asset[comp]["sim_states"].append({"entity_type": etype, "entity_id": eid_str, "state": st})

    return {"window": window, "assets": list(by_asset.values())}

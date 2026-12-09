"""Triage Priority Scoring & Grouping Module (Phase 2A).

Computes deterministic analyst-queue priority scores:
    priority = 50*risk_score + 15*asset_tier + 10*blast_radius
               + 10*(risk_level == HIGH) + min(age_minutes, 60)/6
Ties are broken by older first. Also provides `group_key(row)` for queue grouping.
"""

from datetime import datetime, timezone
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from modules.asset_inventory import get_asset

# Single-source priority weights
WEIGHT_RISK_SCORE: float = 50.0
WEIGHT_ASSET_TIER: float = 15.0
WEIGHT_BLAST_RADIUS: float = 10.0
WEIGHT_HIGH_RISK_LEVEL: float = 10.0
AGE_CAP_MINUTES: float = 60.0
AGE_DIVISOR: float = 6.0


def group_key(row: Dict[str, Any]) -> str:
    """Returns a stable grouping key for an audit/triage row."""
    campaign_id = row.get("campaign_id")
    if campaign_id:
        return f"campaign:{campaign_id}"

    computer = row.get("computer") or row.get("target_computer")
    if computer:
        return f"computer:{computer}"

    target = str(row.get("target_entity") or "")
    if target:
        if "|" in target:
            return f"computer:{target.split('|', 1)[0]}"
        if "@" in target:
            return f"computer:{target.split('@', 1)[1]}"
        return f"entity:{target}"

    asset_id = row.get("asset_id")
    if asset_id:
        return f"computer:{asset_id}"

    return f"event:{row.get('event_id', row.get('id', 'unknown'))}"


def _parse_ts(ts_str: Optional[str]) -> Optional[datetime]:
    if not ts_str:
        return None
    try:
        dt = datetime.fromisoformat(str(ts_str))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def _resolve_age_minutes(row: Dict[str, Any], now: Optional[datetime] = None) -> float:
    if row.get("age_minutes") is not None:
        return max(0.0, float(row["age_minutes"]))
    dt = _parse_ts(row.get("timestamp"))
    if dt is None:
        return 0.0
    from modules.clock import utc_now

    ref = now or utc_now()
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    return max(0.0, (ref - dt).total_seconds() / 60.0)


def compute_priority(row: Dict[str, Any], *, now: Optional[datetime] = None) -> float:
    """Computes the triage priority score for an audit/incident row."""
    risk_score = float(row.get("risk_score") or 0.0)

    asset_tier = row.get("asset_tier")
    blast_radius = row.get("blast_radius")
    if asset_tier is None or blast_radius is None:
        asset_id = row.get("asset_id")
        asset = get_asset(str(asset_id)) if asset_id else None
        if asset_tier is None:
            asset_tier = int(asset["criticality_tier"]) if asset else 0
        if blast_radius is None:
            blast_radius = float(asset["blast_radius_norm"]) if asset else 0.0

    is_high = 1.0 if str(row.get("risk_level", "")).upper() == "HIGH" else 0.0
    age_minutes = _resolve_age_minutes(row, now=now)

    score = (
        WEIGHT_RISK_SCORE * risk_score
        + WEIGHT_ASSET_TIER * float(asset_tier)
        + WEIGHT_BLAST_RADIUS * float(blast_radius)
        + WEIGHT_HIGH_RISK_LEVEL * is_high
        + min(age_minutes, AGE_CAP_MINUTES) / AGE_DIVISOR
    )
    return round(score, 6)


def rank_triage_queue(
    rows: List[Dict[str, Any]],
    *,
    now: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """Ranks rows by descending priority, breaking ties older-first."""
    from modules.clock import utc_now

    ref_now = now or utc_now()
    enriched: List[Tuple[Tuple[float, float, int], Dict[str, Any]]] = []
    for idx, row in enumerate(rows):
        item = dict(row)
        prio = compute_priority(item, now=ref_now)
        age = _resolve_age_minutes(item, now=ref_now)
        item["priority"] = prio
        item["group_key"] = group_key(item)
        row_id = int(item.get("id", idx))
        # Sort key: highest priority first (-prio), oldest first (-age), lowest id first
        enriched.append(((-prio, -age, row_id), item))

    enriched.sort(key=lambda pair: pair[0])
    return [item for _, item in enriched]

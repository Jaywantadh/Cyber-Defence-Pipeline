"""Synthetic Asset Inventory & Network Topology Graph Module.

SYNTHETIC DATA NOTICE:
----------------------
This module defines a synthetic, deterministic asset inventory and adjacency graph
for PC-0001 through PC-0050. Criticality tiers, roles, and neighbor connections are
modelling judgments for prototype evaluation, NOT ground truth from a live CMDB.
"""

from typing import Any, Dict, List, Optional
import numpy as np

CRITICALITY_TIERS: Dict[int, str] = {
    0: "STANDARD",
    1: "IMPORTANT",
    2: "CRITICAL",
}


def _build_synthetic_inventory(random_state: int = 42) -> Dict[str, Dict[str, Any]]:
    """Builds a deterministic 50-asset inventory (PC-0001..PC-0050) and seeded neighbor graph."""
    rng = np.random.default_rng(random_state)

    assets: Dict[str, Dict[str, Any]] = {}
    server_ids: List[str] = []
    workstation_ids: List[str] = []

    for i in range(1, 51):
        asset_id = f"PC-{i:04d}"
        if i == 1:
            role = "DOMAIN_CONTROLLER"
            tier = 2
            server_ids.append(asset_id)
        elif i == 2:
            role = "DATABASE_SERVER"
            tier = 2
            server_ids.append(asset_id)
        elif 3 <= i <= 8:
            role = "FILE_SERVER" if i % 2 == 1 else "APP_SERVER"
            tier = 1
            server_ids.append(asset_id)
        else:
            role = "WORKSTATION"
            tier = 0
            workstation_ids.append(asset_id)

        assets[asset_id] = {
            "asset_id": asset_id,
            "role": role,
            "criticality_tier": tier,
            "neighbors": set(),
        }

    # Connect each workstation to 2-3 other workstations + 1 server/critical asset
    for ws in workstation_ids:
        other_ws = [w for w in workstation_ids if w != ws]
        n_peer_links = int(rng.choice([2, 3]))
        peers = rng.choice(other_ws, size=n_peer_links, replace=False)
        for p in peers:
            assets[ws]["neighbors"].add(str(p))
            assets[str(p)]["neighbors"].add(ws)

        srv = str(rng.choice(server_ids))
        assets[ws]["neighbors"].add(srv)
        assets[srv]["neighbors"].add(ws)

    # Connect tier-1 servers to the tier-2 critical infrastructure (DC & DB)
    for srv in server_ids:
        if srv not in ("PC-0001", "PC-0002"):
            assets[srv]["neighbors"].add("PC-0001")
            assets["PC-0001"]["neighbors"].add(srv)
            assets[srv]["neighbors"].add("PC-0002")
            assets["PC-0002"]["neighbors"].add(srv)

    max_degree = max(len(a["neighbors"]) for a in assets.values()) or 1

    final_inventory: Dict[str, Dict[str, Any]] = {}
    for asset_id, data in assets.items():
        neighbors_sorted = sorted(data["neighbors"])
        degree = len(neighbors_sorted)
        blast_radius_norm = round(float(degree) / float(max_degree), 4)
        final_inventory[asset_id] = {
            "asset_id": asset_id,
            "role": data["role"],
            "criticality_tier": data["criticality_tier"],
            "neighbors": neighbors_sorted,
            "degree": degree,
            "blast_radius_norm": blast_radius_norm,
        }

    return final_inventory


ASSET_INVENTORY: Dict[str, Dict[str, Any]] = _build_synthetic_inventory(random_state=42)


def get_asset(asset_id: Optional[str]) -> Optional[Dict[str, Any]]:
    """Returns asset metadata dict for `asset_id`, or None if absent/unknown."""
    if not asset_id:
        return None
    entry = ASSET_INVENTORY.get(str(asset_id))
    if entry is None:
        return None
    return {
        "asset_id": entry["asset_id"],
        "role": entry["role"],
        "criticality_tier": entry["criticality_tier"],
        "neighbors": list(entry["neighbors"]),
        "degree": entry["degree"],
        "blast_radius_norm": entry["blast_radius_norm"],
    }

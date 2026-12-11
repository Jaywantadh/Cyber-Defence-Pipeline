"use client";

import type { EChartsCoreOption } from "echarts/core";
import { useMemo } from "react";
import { EChartCanvas } from "./EChartCanvas";

export interface AssetNodeItem {
  asset_id: string;
  role: string;
  criticality_tier: number;
  neighbors: string[];
  degree: number;
  blast_radius_norm: number;
  max_risk: number;
  open_incidents: number;
  sim_state: string | null;
}

function riskFillColor(maxRisk: number): string {
  if (maxRisk >= 0.7) return "#ef4444";
  if (maxRisk >= 0.35) return "#f59e0b";
  if (maxRisk > 0) return "#38bdf8";
  return "#22c55e";
}

function tierBorderColor(tier: number): string {
  if (tier === 2) return "#f59e0b";
  if (tier === 1) return "#38bdf8";
  return "#64748b";
}

/** Deterministic seeded polar coordinates so topology layout never jumps on re-render */
function seededPosition(assetId: string, tier: number, index: number, total: number): [number, number] {
  if (assetId === "PC-0001") return [360, 210];
  if (assetId === "PC-0002") return [440, 210];
  const radius = tier === 2 ? 75 : tier === 1 ? 155 : 245;
  const angle = ((index * 137.5) % 360) * (Math.PI / 180) + (total > 0 ? 0 : 0);
  return [400 + radius * Math.cos(angle), 220 + radius * Math.sin(angle) * 0.78];
}

export function AssetTopologyGraph({
  assets,
  viewKey,
  onSelectAsset,
}: {
  assets: AssetNodeItem[];
  viewKey: number;
  onSelectAsset: (assetId: string) => void;
}) {
  const option = useMemo<EChartsCoreOption>(() => {
    const visibleIds = new Set(assets.map((a) => a.asset_id));
    const nodes = assets.map((a, idx) => {
      const [x, y] = seededPosition(a.asset_id, a.criticality_tier, idx, assets.length);
      const simTag = a.sim_state ? ` [${a.sim_state}]` : "";
      return {
        id: a.asset_id,
        name: a.asset_id,
        x,
        y,
        value: a.max_risk,
        symbolSize: Math.round(14 + a.blast_radius_norm * 22),
        itemStyle: {
          color: riskFillColor(a.max_risk),
          borderColor: tierBorderColor(a.criticality_tier),
          borderWidth: a.criticality_tier === 2 ? 3.5 : a.criticality_tier === 1 ? 2.5 : 1.5,
        },
        label: {
          show: a.criticality_tier >= 1 || Boolean(a.sim_state),
          color: "#e2e8f0",
          fontSize: 10,
          formatter: `${a.asset_id}${simTag}`,
        },
        tooltip: {
          formatter: () =>
            `<strong>${a.asset_id}</strong> (${a.role})<br/>Tier: ${a.criticality_tier} · Blast: ${a.blast_radius_norm.toFixed(2)}<br/>Max risk: ${a.max_risk.toFixed(3)} · Open incidents: ${a.open_incidents}<br/>Sim state: ${a.sim_state || "NORMAL"}`,
        },
      };
    });

    const edgeSet = new Set<string>();
    const links: Array<{ source: string; target: string }> = [];
    for (const a of assets) {
      for (const n of a.neighbors) {
        if (!visibleIds.has(n)) continue;
        const pair = a.asset_id < n ? `${a.asset_id}|${n}` : `${n}|${a.asset_id}`;
        if (!edgeSet.has(pair)) {
          edgeSet.add(pair);
          links.push({ source: a.asset_id, target: n });
        }
      }
    }

    return {
      tooltip: { trigger: "item" },
      series: [
        {
          type: "graph",
          layout: "none",
          roam: true,
          emphasis: { focus: "adjacency" },
          lineStyle: { color: "rgba(148,163,184,0.22)", width: 1 },
          data: nodes,
          links,
        },
      ],
    };
  }, [assets]);

  return (
    <EChartCanvas
      key={viewKey}
      option={option}
      height={460}
      testId="chart-asset-topology"
      onChartClick={(p) => {
        if (p.name) onSelectAsset(p.name);
      }}
    />
  );
}

"use client";

import { AppShell } from "@/components/AppShell";
import type { AssetNodeItem } from "@/components/charts/AssetTopologyGraph";
import { useSmoothScroll } from "@/components/scroll/SmoothScrollProvider";
import { RiskBadge } from "@/components/ui/Badges";
import {
  ConfirmDialog,
  EmptyState,
  ErrorState,
  PageHeader,
  Panel,
  Skeleton,
  useToast,
} from "@/components/ui/LayoutPrimitives";
import {
  useAnalyticsAssetsRisk,
  useAssets,
  useDecisions,
  useMe,
  useResetSimState,
} from "@/lib/api/hooks";
import type { DecisionRow } from "@/lib/api/types";
import { RotateCcw, Table2, Trash2, X } from "lucide-react";
import dynamic from "next/dynamic";
import Link from "next/link";
import { useEffect, useMemo, useState } from "react";

const AssetTopologyGraph = dynamic(
  () => import("@/components/charts/AssetTopologyGraph").then((m) => m.AssetTopologyGraph),
  { ssr: false, loading: () => <Skeleton height="460px" withLogo label="Loading asset topology…" /> }
);

export default function AssetsPage() {
  const { pushToast } = useToast();
  const { stop, start } = useSmoothScroll();
  const me = useMe();
  const assetsQuery = useAssets();
  const riskQuery = useAnalyticsAssetsRisk("30d");
  const recentDecisions = useDecisions(100);
  const resetSim = useResetSimState();

  const [tierFilter, setTierFilter] = useState<string>("ALL");
  const [simFilter, setSimFilter] = useState<string>("ALL");
  const [tableMode, setTableMode] = useState(false);
  const [viewKey, setViewKey] = useState(0);
  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null);
  const [resetOpen, setResetOpen] = useState(false);

  const isAdmin = (me.data?.role || "").toUpperCase() === "ADMIN";

  useEffect(() => {
    if (selectedAssetId !== null) {
      stop();
      return () => start();
    }
    return undefined;
  }, [selectedAssetId, stop, start]);

  const nodes: AssetNodeItem[] = useMemo(() => {
    const rawAssets = assetsQuery.data?.assets ?? [];
    const riskById = new Map((riskQuery.data?.assets ?? []).map((r) => [r.asset_id, r]));
    const simEntities = ((assetsQuery.data?.sim_state as { entities?: Array<Record<string, unknown>> } | undefined)?.entities ?? []);

    return rawAssets.map((a) => {
      const aid = String(a.asset_id);
      const rk = riskById.get(aid);
      const simHit = simEntities.find((e) => String(e.entity_id || "").includes(aid));
      return {
        asset_id: aid,
        role: String(a.role || "WORKSTATION"),
        criticality_tier: Number(a.criticality_tier ?? 0),
        neighbors: Array.isArray(a.neighbors) ? (a.neighbors as string[]) : [],
        degree: Number(a.degree ?? 0),
        blast_radius_norm: Number(a.blast_radius_norm ?? 0),
        max_risk: Number(rk?.max_risk ?? 0),
        open_incidents: Number(rk?.open_incidents ?? 0),
        sim_state: simHit ? String(simHit.state || "") : null,
      };
    });
  }, [assetsQuery.data, riskQuery.data]);

  const filteredNodes = useMemo(
    () =>
      nodes.filter((n) => {
        if (tierFilter !== "ALL" && String(n.criticality_tier) !== tierFilter) return false;
        if (simFilter === "SIM_ACTIVE" && !n.sim_state) return false;
        if (simFilter === "NORMAL" && n.sim_state) return false;
        return true;
      }),
    [nodes, tierFilter, simFilter]
  );

  const selectedNode = useMemo(
    () => nodes.find((n) => n.asset_id === selectedAssetId) || null,
    [nodes, selectedAssetId]
  );

  const selectedIncidents = useMemo(
    () =>
      (assetsQuery.data?.open_incidents ?? []).filter(
        (inc) => String(inc.computer || "") === selectedAssetId
      ),
    [assetsQuery.data, selectedAssetId]
  );

  const selectedDecisions = useMemo(() => {
    if (!selectedAssetId) return [];
    const rows = (recentDecisions.data?.items ?? []) as unknown as DecisionRow[];
    return rows
      .filter(
        (r) =>
          String(r.asset_id || "") === selectedAssetId ||
          String(r.target_entity || "").includes(selectedAssetId)
      )
      .slice(0, 8);
  }, [recentDecisions.data, selectedAssetId]);

  const simEntities = ((assetsQuery.data?.sim_state as { entities?: Array<Record<string, unknown>> } | undefined)?.entities ?? []);

  return (
    <AppShell>
      <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
        <PageHeader
          title="Assets & Simulation State"
          summary="Interactive map of all 50 simulated computers and servers, their risk level, and contained state."
          guide={{
            title: "Assets & Simulation State",
            whatItIs: "Shows every machine in the simulated network. Larger circles have a wider blast radius; colors show highest open risk.",
            howItWorks: "Click any machine in the graph or table to open its detail drawer with recent alerts, neighbors, and active containment state.",
            buttons: [
              { label: "Reset view", effect: "Re-centers the network graph zoom and layout." },
              { label: "Table view", effect: "Switches between the visual map and a searchable table." },
              { label: "Reset simulation state", effect: "Clears simulated blocks/isolations (never touches the audit log)." },
            ],
          }}
        />
        <Panel
          title="Asset Topology & Simulation State"
          subtitle="50-asset synthetic inventory (size = blast radius · fill = highest risk · ring = criticality tier)"
          actions={
            <div style={{ display: "flex", gap: "0.45rem", flexWrap: "wrap" }}>
              <button
                type="button"
                onClick={() => setViewKey((k) => k + 1)}
                className="t-12"
                style={{ display: "inline-flex", alignItems: "center", gap: 4, padding: "0.3rem 0.6rem", borderRadius: "0.375rem", border: "1px solid var(--border-subtle)", backgroundColor: "transparent", color: "var(--text-primary)", cursor: "pointer" }}
              >
                <RotateCcw size={12} /> Reset view
              </button>
              <button
                type="button"
                onClick={() => setTableMode((t) => !t)}
                className="t-12"
                style={{ display: "inline-flex", alignItems: "center", gap: 4, padding: "0.3rem 0.6rem", borderRadius: "0.375rem", border: "1px solid var(--border-subtle)", backgroundColor: tableMode ? "var(--bg-raised)" : "transparent", color: "var(--text-primary)", cursor: "pointer" }}
              >
                <Table2 size={12} /> {tableMode ? "Graph view" : "Table view"}
              </button>
            </div>
          }
        >
          {/* Filters & Node Count */}
          <div style={{ display: "flex", gap: "0.6rem", flexWrap: "wrap", alignItems: "center" }} className="t-12">
            <select
              aria-label="Filter criticality tier"
              data-testid="asset-tier-filter"
              value={tierFilter}
              onChange={(e) => setTierFilter(e.target.value)}
              className="rounded border border-slate-700 bg-[#070b14] px-2.5 py-1 text-xs"
            >
              <option value="ALL">All tiers (0/1/2)</option>
              <option value="2">Tier 2 (Critical)</option>
              <option value="1">Tier 1 (Important)</option>
              <option value="0">Tier 0 (Standard)</option>
            </select>
            <select
              aria-label="Filter simulation state"
              value={simFilter}
              onChange={(e) => setSimFilter(e.target.value)}
              className="rounded border border-slate-700 bg-[#070b14] px-2.5 py-1 text-xs"
            >
              <option value="ALL">All sim states</option>
              <option value="SIM_ACTIVE">Active containment</option>
              <option value="NORMAL">Normal</option>
            </select>
            <span data-testid="asset-visible-count" className="mono" style={{ color: "var(--text-info)" }}>
              Showing {filteredNodes.length} / {nodes.length} assets
            </span>
          </div>

          {assetsQuery.isLoading ? (
            <Skeleton height="460px" />
          ) : assetsQuery.isError ? (
            <ErrorState message={assetsQuery.error?.message || "Failed to load assets."} onRetry={() => void assetsQuery.refetch()} />
          ) : tableMode ? (
            <div data-lenis-prevent style={{ maxHeight: "460px", overflow: "auto", border: "1px solid var(--border-hairline)", borderRadius: "0.375rem" }}>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "12px" }}>
                <thead style={{ position: "sticky", top: 0, backgroundColor: "var(--bg-raised)" }}>
                  <tr>
                    <th style={{ textAlign: "left", padding: "0.45rem 0.65rem" }}>Asset</th>
                    <th style={{ textAlign: "left", padding: "0.45rem 0.65rem" }}>Role</th>
                    <th style={{ textAlign: "left", padding: "0.45rem 0.65rem" }}>Tier</th>
                    <th style={{ textAlign: "left", padding: "0.45rem 0.65rem" }}>Max Risk</th>
                    <th style={{ textAlign: "left", padding: "0.45rem 0.65rem" }}>Sim State</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredNodes.map((n) => (
                    <tr
                      key={n.asset_id}
                      onClick={() => setSelectedAssetId(n.asset_id)}
                      style={{ borderBottom: "1px solid var(--border-hairline)", cursor: "pointer" }}
                    >
                      <td className="mono" style={{ padding: "0.42rem 0.65rem", color: "var(--accent)" }}>{n.asset_id}</td>
                      <td style={{ padding: "0.42rem 0.65rem" }}>{n.role}</td>
                      <td className="mono" style={{ padding: "0.42rem 0.65rem" }}>T{n.criticality_tier}</td>
                      <td className="mono tabular" style={{ padding: "0.42rem 0.65rem" }}>{n.max_risk.toFixed(3)}</td>
                      <td className="mono" style={{ padding: "0.42rem 0.65rem" }}>{n.sim_state || "NORMAL"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <AssetTopologyGraph
              assets={filteredNodes}
              viewKey={viewKey}
              onSelectAsset={(id) => setSelectedAssetId(id)}
            />
          )}
        </Panel>

        {/* Simulation State Panel */}
        <Panel
          title="Simulated Sandbox Entities"
          subtitle="Active containment states in sim_entities (audit_log is immutable and separate)"
          actions={
            <button
              type="button"
              data-testid="reset-sim-btn"
              disabled={!isAdmin || resetSim.isPending}
              title={isAdmin ? "Reset simulated entity states" : "Requires ADMIN role"}
              onClick={() => setResetOpen(true)}
              className="t-12"
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 4,
                padding: "0.34rem 0.7rem",
                borderRadius: "0.375rem",
                border: "1px solid rgba(239,68,68,0.45)",
                backgroundColor: isAdmin ? "rgba(239,68,68,0.14)" : "transparent",
                color: isAdmin ? "var(--text-danger)" : "var(--text-muted)",
                cursor: isAdmin ? "pointer" : "not-allowed",
                fontWeight: 600,
              }}
            >
              <Trash2 size={12} /> Reset simulation state
            </button>
          }
        >
          {simEntities.length === 0 ? (
            <EmptyState title="No active sandbox state" description="Executed simulated actions will appear here." />
          ) : (
            <div style={{ display: "grid", gap: "0.4rem" }} className="t-12 mono">
              {simEntities.slice(0, 20).map((e, i) => (
                <div key={i} style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: "0.5rem", padding: "0.45rem 0.65rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-raised)" }}>
                  <span>{String(e.entity_type)} · {String(e.entity_id)}</span>
                  <span style={{ color: "var(--text-warning)" }}>{String(e.state)}</span>
                </div>
              ))}
            </div>
          )}
        </Panel>
      </div>

      {/* Node Detail Drawer */}
      {selectedNode && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label={`Asset ${selectedNode.asset_id} detail`}
          data-testid="asset-detail-drawer"
          onClick={() => setSelectedAssetId(null)}
          style={{ position: "fixed", inset: 0, zIndex: 70, backgroundColor: "rgba(3,7,18,0.68)", display: "flex", justifyContent: "flex-end" }}
        >
          <div
            data-lenis-prevent
            onClick={(e) => e.stopPropagation()}
            style={{ width: "min(520px, 95vw)", height: "100%", backgroundColor: "var(--bg-ink)", borderLeft: "1px solid var(--border-subtle)", padding: "1.2rem", overflowY: "auto", display: "flex", flexDirection: "column", gap: "0.9rem" }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <h2 className="t-20 mono" style={{ margin: 0 }}>{selectedNode.asset_id}</h2>
              <button type="button" aria-label="Close asset drawer" onClick={() => setSelectedAssetId(null)} style={{ background: "transparent", border: "none", color: "var(--text-secondary)", cursor: "pointer" }}>
                <X size={18} />
              </button>
            </div>
            <div className="t-13" style={{ display: "grid", gap: "0.35rem", color: "var(--text-secondary)" }}>
              <div>Role: <strong style={{ color: "var(--text-primary)" }}>{selectedNode.role}</strong> · Tier: <strong className="mono">T{selectedNode.criticality_tier}</strong></div>
              <div>Blast radius: <strong className="mono">{selectedNode.blast_radius_norm.toFixed(2)}</strong> · Sim state: <strong className="mono">{selectedNode.sim_state || "NORMAL"}</strong></div>
              <div>Neighbors ({selectedNode.neighbors.length}): <span className="mono t-12">{selectedNode.neighbors.join(", ") || "—"}</span></div>
            </div>

            <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }} className="t-12">
              <Link href={`/queue?asset=${selectedNode.asset_id}`} style={{ padding: "0.34rem 0.7rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-raised)", border: "1px solid var(--border-subtle)", color: "var(--text-info)", textDecoration: "none" }}>
                Open filtered queue →
              </Link>
              <Link href={`/decisions?asset=${selectedNode.asset_id}`} style={{ padding: "0.34rem 0.7rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-raised)", border: "1px solid var(--border-subtle)", color: "var(--text-info)", textDecoration: "none" }}>
                Open filtered decisions →
              </Link>
            </div>

            <div>
              <h3 className="t-14" style={{ margin: "0 0 0.4rem" }}>Open Incidents ({selectedIncidents.length})</h3>
              {selectedIncidents.length === 0 ? (
                <div className="t-12" style={{ color: "var(--text-secondary)" }}>None</div>
              ) : (
                selectedIncidents.map((inc) => (
                  <Link key={String(inc.incident_id)} href={`/incidents/${String(inc.incident_id)}`} className="t-12 mono" style={{ display: "block", color: "var(--accent)" }}>
                    INC-{String(inc.incident_id)} ({String(inc.group_key)})
                  </Link>
                ))
              )}
            </div>

            <div>
              <h3 className="t-14" style={{ margin: "0 0 0.4rem" }}>Recent Decisions ({selectedDecisions.length})</h3>
              {selectedDecisions.length === 0 ? (
                <div className="t-12" style={{ color: "var(--text-secondary)" }}>No recent decisions for this asset.</div>
              ) : (
                <div style={{ display: "grid", gap: "0.35rem" }}>
                  {selectedDecisions.map((d) => (
                    <div key={d.id} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "0.4rem 0.6rem", borderRadius: "0.35rem", backgroundColor: "var(--bg-raised)" }} className="t-12">
                      <Link href={`/decisions/${d.id}`} className="mono" style={{ color: "var(--accent)" }}>#{d.id}</Link>
                      <RiskBadge level={d.risk_level} />
                      <span className="mono">{d.final_action}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={resetOpen}
        title="Reset Simulation State"
        message="This clears simulated entity states in sim_entities only. The audit log and hash chain (audit_log / audit_chain) are never touched."
        confirmLabel="Reset Sim State"
        onCancel={() => setResetOpen(false)}
        onConfirm={() => {
          setResetOpen(false);
          resetSim.mutate(undefined, {
            onSuccess: (r) => pushToast(`Cleared ${r.cleared} simulated entities`, "success"),
            onError: (e) => pushToast(e.message, "error"),
          });
        }}
      />
    </AppShell>
  );
}

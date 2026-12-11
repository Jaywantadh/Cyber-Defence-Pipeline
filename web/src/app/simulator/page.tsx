"use client";

import { AppShell } from "@/components/AppShell";
import type { SimSample } from "@/components/charts/SimulatorCharts";
import { DecisionBadge, RiskBadge, SourceBadge, TierBadge } from "@/components/ui/Badges";
import {
  ConfirmDialog,
  EmptyState,
  ErrorState,
  PageHeader,
  Panel,
  RelativeTime,
  Skeleton,
  useToast,
} from "@/components/ui/LayoutPrimitives";
import { ApiClientError } from "@/lib/api/client";
import {
  useBurstSimulator,
  useDecisions,
  useIncidents,
  useMe,
  useOverview,
  usePauseSimulator,
  useResumeSimulator,
  useSimulatorStatus,
  useStartSimulator,
  useStopSimulator,
} from "@/lib/api/hooks";
import type { DecisionRow } from "@/lib/api/types";
import { Pause, Play, RotateCcw, Square, Zap } from "lucide-react";
import dynamic from "next/dynamic";
import Link from "next/link";
import { useEffect, useMemo, useRef, useState } from "react";

const SimulatorLiveCharts = dynamic(
  () => import("@/components/charts/SimulatorCharts").then((m) => m.SimulatorLiveCharts),
  { ssr: false, loading: () => <Skeleton height="230px" withLogo label="Loading simulator charts…" /> }
);

export default function SimulatorPage() {
  const { pushToast } = useToast();
  const me = useMe();
  const sim = useSimulatorStatus();
  const overview = useOverview();
  const recent = useDecisions(10);
  const incidents = useIncidents();

  const startMut = useStartSimulator();
  const pauseMut = usePauseSimulator();
  const resumeMut = useResumeSimulator();
  const stopMut = useStopSimulator();
  const burstMut = useBurstSimulator();

  const role = (me.data?.role || "VIEWER").toUpperCase();
  const canControl = role === "ANALYST" || role === "ADMIN";
  const maxRate = Number(sim.data?.max_rate ?? 8);

  const [mode, setMode] = useState<"replay" | "campaign">("replay");
  const [rate, setRate] = useState<number>(2);
  const [wNet, setWNet] = useState<number>(0.4);
  const [wHost, setWHost] = useState<number>(0.3);
  const [wIam, setWIam] = useState<number>(0.3);
  const [attackRatio, setAttackRatio] = useState<number>(0.05);
  const [seed, setSeed] = useState<number>(2026);
  const [stageDelay, setStageDelay] = useState<number>(1.0);
  const [formErr, setFormErr] = useState<string | null>(null);

  const [burstDomain, setBurstDomain] = useState<"NETWORK" | "HOST" | "IAM">("HOST");
  const [burstCount, setBurstCount] = useState<number>(5);
  const [burstOpen, setBurstOpen] = useState(false);

  const [samples, setSamples] = useState<SimSample[]>([]);
  const lastEmittedRef = useRef<number | null>(null);
  const lastSampleTsRef = useRef<number>(0);

  const stateStr = sim.data?.state || "IDLE";
  const emitted = Number(sim.data?.events_emitted ?? 0);
  const targetRate = Number((sim.data?.config as { rate?: number } | undefined)?.rate ?? rate);

  // Append throttled sample at most every 500ms (<= 2 redraws/s)
  useEffect(() => {
    const now = Date.now();
    if (now - lastSampleTsRef.current < 500) return;
    lastSampleTsRef.current = now;

    const prev = lastEmittedRef.current;
    const delta = prev === null ? 0 : Math.max(0, emitted - prev);
    lastEmittedRef.current = emitted;

    const ts = new Date().toISOString().slice(11, 19);
    setSamples((s) => [
      ...s.slice(-59),
      {
        ts,
        throughput: stateStr === "RUNNING" ? delta : 0,
        targetRate: stateStr === "RUNNING" ? targetRate : 0,
        queueDepth: Number(sim.data?.queue_depth ?? 0),
      },
    ]);
  }, [emitted, stateStr, targetRate, sim.data?.queue_depth]);

  const tierCounts = useMemo(() => {
    const c = overview.data?.counts_by_tier || {};
    return {
      OBSERVE: Number(c.OBSERVE ?? 0),
      ASSIST: Number(c.ASSIST ?? 0),
      ACT: Number(c.ACT ?? 0),
    };
  }, [overview.data]);

  const recentRows = useMemo(
    () => ((recent.data?.items ?? []) as unknown as DecisionRow[]),
    [recent.data]
  );

  const campaignSteps = useMemo(
    () =>
      recentRows.filter((r) => {
        const cid = r.campaign_id || "";
        return cid === "INTRUSION-01" || cid === "NORMALDAY-01";
      }),
    [recentRows]
  );

  const latestCampaignIncident = useMemo(
    () =>
      (incidents.data?.items ?? []).find(
        (i) => i.campaign_id === "INTRUSION-01" || i.campaign_id === "NORMALDAY-01"
      ),
    [incidents.data]
  );

  const handleStartReplay = () => {
    setFormErr(null);
    startMut.mutate(
      {
        mode,
        ...(mode === "replay"
          ? {
              rate: Math.min(rate, maxRate),
              domain_weights: { NETWORK: wNet, HOST: wHost, IAM: wIam },
              attack_ratio: attackRatio,
              seed,
            }
          : {
              campaign: "INTRUSION-01",
              stage_delay_seconds: stageDelay,
            }),
      },
      {
        onSuccess: () => pushToast(`Simulator started (${mode})`, "success"),
        onError: (e) => {
          setFormErr(e.message);
          pushToast(e.message, "error", e instanceof ApiClientError ? e.requestId : null);
        },
      }
    );
  };

  const launchCampaign = (campaign: "INTRUSION-01" | "NORMALDAY-01") => {
    setFormErr(null);
    startMut.mutate(
      { mode: "campaign", campaign, stage_delay_seconds: stageDelay },
      {
        onSuccess: () => pushToast(`Campaign ${campaign} started`, "success"),
        onError: (e) => {
          setFormErr(e.message);
          pushToast(e.message, "error");
        },
      }
    );
  };

  return (
    <AppShell>
      <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
        <PageHeader
          title="Telemetry Simulator"
          summary="Generate safe, synthetic network, computer, and login events to test how IRIS reacts."
          guide={{
            title: "Telemetry Simulator",
            whatItIs: "A built-in traffic generator that feeds realistic events through the AI pipeline without touching real systems.",
            howItWorks: "Pick a speed (events/sec) and attack ratio, then click Start. Or launch a multi-stage Campaign to watch a full attack unfold step by step.",
            buttons: [
              { label: "Start / Pause / Resume / Stop", effect: "Controls the background event stream." },
              { label: "Attack Burst", effect: "Injects a short wave of attack events in your chosen domain." },
              { label: "INTRUSION-01 / NORMALDAY-01", effect: "Plays a scripted multi-step attack or normal workday sequence." },
            ],
          }}
        />
        {!canControl && (
          <div
            data-testid="sim-readonly-notice"
            className="t-12"
            style={{
              padding: "0.55rem 0.9rem",
              borderRadius: "0.375rem",
              backgroundColor: "rgba(56,189,248,0.12)",
              border: "1px solid rgba(56,189,248,0.35)",
              color: "var(--text-info)",
            }}
          >
            Read-only mode: ANALYST or ADMIN role required to start, pause, stop, or burst the simulator.
          </div>
        )}

        {/* Status Panel */}
        <Panel
          title="Telemetry Simulator"
          subtitle="Controlled synthetic replay & campaign injector (no real infrastructure touched)"
        >
          {sim.isLoading ? (
            <Skeleton height="72px" />
          ) : sim.isError ? (
            <ErrorState message={sim.error?.message || "Failed to load simulator status."} onRetry={() => void sim.refetch()} />
          ) : (
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 t-12">
              <div style={{ padding: "0.6rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-raised)" }}>
                <div style={{ color: "var(--text-secondary)" }}>State</div>
                <div data-testid="sim-state" className="t-16 mono" style={{ fontWeight: 700, color: stateStr === "RUNNING" ? "var(--text-success)" : stateStr === "PAUSED" ? "var(--text-warning)" : "var(--text-secondary)" }}>
                  {stateStr}
                </div>
              </div>
              <div style={{ padding: "0.6rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-raised)" }}>
                <div style={{ color: "var(--text-secondary)" }}>Processed</div>
                <div className="t-16 mono tabular" style={{ fontWeight: 700 }}>{emitted}</div>
              </div>
              <div style={{ padding: "0.6rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-raised)" }}>
                <div style={{ color: "var(--text-secondary)" }}>Uptime</div>
                <div className="t-16 mono tabular" style={{ fontWeight: 700 }}>{Number(sim.data?.uptime_seconds ?? 0).toFixed(1)}s</div>
              </div>
              <div style={{ padding: "0.6rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-raised)" }}>
                <div style={{ color: "var(--text-secondary)" }}>Rate Cap</div>
                <div data-testid="sim-max-rate" className="t-16 mono tabular" style={{ fontWeight: 700 }}>{maxRate} ev/s</div>
              </div>
              <div style={{ padding: "0.6rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-raised)" }}>
                <div style={{ color: "var(--text-secondary)" }}>Queue Depth</div>
                <div className="t-16 mono tabular" style={{ fontWeight: 700 }}>{sim.data?.queue_depth ?? 0}</div>
              </div>
            </div>
          )}

          {/* Controls & Replay Config */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4" style={{ marginTop: "0.4rem" }}>
            <div style={{ display: "grid", gap: "0.6rem", padding: "0.85rem", borderRadius: "0.5rem", backgroundColor: "var(--bg-ink)", border: "1px solid var(--border-hairline)" }}>
              <div style={{ display: "flex", gap: "0.6rem", flexWrap: "wrap", alignItems: "center" }} className="t-12">
                <label>
                  Mode:
                  <select
                    aria-label="Simulator mode"
                    value={mode}
                    disabled={!canControl}
                    onChange={(e) => setMode(e.target.value as "replay" | "campaign")}
                    className="ml-2 rounded border border-slate-700 bg-[#0c1322] px-2 py-1 text-xs"
                  >
                    <option value="replay">replay</option>
                    <option value="campaign">campaign</option>
                  </select>
                </label>

                <label style={{ flex: 1, minWidth: "180px" }}>
                  Rate ({rate} / {maxRate} ev/s):
                  <input
                    aria-label="Rate slider"
                    data-testid="sim-rate-slider"
                    type="range"
                    min={0.2}
                    max={maxRate}
                    step={0.2}
                    disabled={!canControl}
                    value={Math.min(rate, maxRate)}
                    onChange={(e) => setRate(Number(e.target.value))}
                    className="w-full"
                  />
                </label>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 t-12">
                <label>
                  Net wt
                  <input type="number" step="0.1" min={0} disabled={!canControl} value={wNet} onChange={(e) => setWNet(Number(e.target.value))} className="w-full rounded border border-slate-700 bg-[#0c1322] px-2 py-1 text-xs" />
                </label>
                <label>
                  Host wt
                  <input type="number" step="0.1" min={0} disabled={!canControl} value={wHost} onChange={(e) => setWHost(Number(e.target.value))} className="w-full rounded border border-slate-700 bg-[#0c1322] px-2 py-1 text-xs" />
                </label>
                <label>
                  IAM wt
                  <input type="number" step="0.1" min={0} disabled={!canControl} value={wIam} onChange={(e) => setWIam(Number(e.target.value))} className="w-full rounded border border-slate-700 bg-[#0c1322] px-2 py-1 text-xs" />
                </label>
                <label>
                  Attack ratio
                  <input type="number" step="0.01" min={0} max={0.2} disabled={!canControl} value={attackRatio} onChange={(e) => setAttackRatio(Number(e.target.value))} className="w-full rounded border border-slate-700 bg-[#0c1322] px-2 py-1 text-xs" />
                </label>
                <label>
                  Seed
                  <input type="number" disabled={!canControl} value={seed} onChange={(e) => setSeed(Number(e.target.value))} className="w-full rounded border border-slate-700 bg-[#0c1322] px-2 py-1 text-xs" />
                </label>
              </div>

              {formErr && (
                <div className="t-12" style={{ color: "var(--text-danger)" }}>{formErr}</div>
              )}

              <div style={{ display: "flex", gap: "0.45rem", flexWrap: "wrap" }}>
                <button
                  type="button"
                  data-testid="sim-start-btn"
                  disabled={!canControl || startMut.isPending}
                  onClick={handleStartReplay}
                  className="t-12"
                  style={{ display: "inline-flex", alignItems: "center", gap: 4, padding: "0.36rem 0.7rem", borderRadius: "0.375rem", border: "none", backgroundColor: canControl ? "#22c55e" : "#334155", color: canControl ? "#070b14" : "#94a3b8", fontWeight: 700, cursor: canControl ? "pointer" : "not-allowed" }}
                >
                  <Play size={12} /> Start
                </button>
                <button
                  type="button"
                  data-testid="sim-pause-btn"
                  disabled={!canControl || pauseMut.isPending}
                  onClick={() => pauseMut.mutate(undefined, { onError: (e) => pushToast(e.message, "error") })}
                  className="t-12"
                  style={{ display: "inline-flex", alignItems: "center", gap: 4, padding: "0.36rem 0.7rem", borderRadius: "0.375rem", border: "1px solid var(--border-subtle)", backgroundColor: "transparent", color: canControl ? "var(--text-primary)" : "#64748b", cursor: canControl ? "pointer" : "not-allowed" }}
                >
                  <Pause size={12} /> Pause
                </button>
                <button
                  type="button"
                  data-testid="sim-resume-btn"
                  disabled={!canControl || resumeMut.isPending}
                  onClick={() => resumeMut.mutate(undefined, { onError: (e) => pushToast(e.message, "error") })}
                  className="t-12"
                  style={{ display: "inline-flex", alignItems: "center", gap: 4, padding: "0.36rem 0.7rem", borderRadius: "0.375rem", border: "1px solid var(--border-subtle)", backgroundColor: "transparent", color: canControl ? "var(--text-primary)" : "#64748b", cursor: canControl ? "pointer" : "not-allowed" }}
                >
                  <RotateCcw size={12} /> Resume
                </button>
                <button
                  type="button"
                  data-testid="sim-stop-btn"
                  disabled={!canControl || stopMut.isPending}
                  onClick={() => stopMut.mutate(undefined, { onError: (e) => pushToast(e.message, "error") })}
                  className="t-12"
                  style={{ display: "inline-flex", alignItems: "center", gap: 4, padding: "0.36rem 0.7rem", borderRadius: "0.375rem", border: "1px solid rgba(239,68,68,0.45)", backgroundColor: "rgba(239,68,68,0.12)", color: canControl ? "var(--text-danger)" : "var(--text-muted)", cursor: canControl ? "pointer" : "not-allowed" }}
                >
                  <Square size={12} /> Stop
                </button>
              </div>
            </div>

            {/* Attack Burst + Campaigns */}
            <div style={{ display: "grid", gap: "0.65rem", padding: "0.85rem", borderRadius: "0.5rem", backgroundColor: "var(--bg-ink)", border: "1px solid var(--border-hairline)" }}>
              <div style={{ display: "flex", gap: "0.5rem", alignItems: "center", flexWrap: "wrap" }} className="t-12">
                <strong>Attack Burst:</strong>
                <select aria-label="Burst domain" disabled={!canControl} value={burstDomain} onChange={(e) => setBurstDomain(e.target.value as "NETWORK" | "HOST" | "IAM")} className="rounded border border-slate-700 bg-[#0c1322] px-2 py-1 text-xs">
                  <option value="NETWORK">NETWORK</option>
                  <option value="HOST">HOST</option>
                  <option value="IAM">IAM</option>
                </select>
                <input aria-label="Burst count" type="number" min={1} max={100} disabled={!canControl} value={burstCount} onChange={(e) => setBurstCount(Number(e.target.value))} className="w-20 rounded border border-slate-700 bg-[#0c1322] px-2 py-1 text-xs" />
                <button
                  type="button"
                  data-testid="sim-burst-btn"
                  disabled={!canControl}
                  onClick={() => setBurstOpen(true)}
                  className="t-12"
                  style={{ display: "inline-flex", alignItems: "center", gap: 4, padding: "0.34rem 0.7rem", borderRadius: "0.375rem", border: "1px solid rgba(245,158,11,0.5)", backgroundColor: "rgba(245,158,11,0.14)", color: canControl ? "var(--text-warning)" : "var(--text-muted)", fontWeight: 700, cursor: canControl ? "pointer" : "not-allowed" }}
                >
                  <Zap size={12} /> Attack burst
                </button>
              </div>

              <div style={{ display: "flex", gap: "0.5rem", alignItems: "center", flexWrap: "wrap" }} className="t-12">
                <label>
                  Stage delay (s):
                  <input
                    aria-label="Stage delay seconds"
                    data-testid="campaign-stage-delay"
                    type="number"
                    min={0}
                    max={60}
                    step={0.5}
                    disabled={!canControl}
                    value={stageDelay}
                    onChange={(e) => setStageDelay(Number(e.target.value))}
                    className="ml-2 w-20 rounded border border-slate-700 bg-[#0c1322] px-2 py-1 text-xs"
                  />
                </label>
                <button
                  type="button"
                  data-testid="campaign-intrusion-btn"
                  disabled={!canControl}
                  onClick={() => launchCampaign("INTRUSION-01")}
                  className="t-12"
                  style={{ padding: "0.34rem 0.65rem", borderRadius: "0.375rem", border: "1px solid var(--border-subtle)", backgroundColor: "var(--bg-raised)", color: canControl ? "var(--text-info)" : "var(--text-muted)", cursor: canControl ? "pointer" : "not-allowed" }}
                >
                  Play INTRUSION-01
                </button>
                <button
                  type="button"
                  data-testid="campaign-normal-btn"
                  disabled={!canControl}
                  onClick={() => launchCampaign("NORMALDAY-01")}
                  className="t-12"
                  style={{ padding: "0.34rem 0.65rem", borderRadius: "0.375rem", border: "1px solid var(--border-subtle)", backgroundColor: "var(--bg-raised)", color: canControl ? "var(--text-primary)" : "#64748b", cursor: canControl ? "pointer" : "not-allowed" }}
                >
                  Play NORMALDAY-01
                </button>
              </div>
            </div>
          </div>
        </Panel>

        {/* Live Charts */}
        <Panel title="Live Telemetry & Tier Throughput" subtitle="Throttled <= 2x/s over sliding window">
          <SimulatorLiveCharts samples={samples} tierCounts={tierCounts} />
        </Panel>

        {/* Campaign Stepper & Live Event Ticker */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <Panel title="Campaign Stage Stepper" subtitle="Stages observed from INTRUSION-01 and NORMALDAY-01">
            {campaignSteps.length === 0 ? (
              <EmptyState title="No campaign stages yet" description="Launch INTRUSION-01 or NORMALDAY-01 to step through stages." />
            ) : (
              <div data-testid="campaign-stepper" style={{ display: "grid", gap: "0.45rem" }}>
                {campaignSteps.slice(0, 6).map((st, idx) => (
                  <div key={st.id} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.5rem", padding: "0.45rem 0.65rem", borderRadius: "0.375rem", backgroundColor: "var(--bg-raised)" }} className="t-12">
                    <span className="mono">Stage {idx + 1}: #{st.id}</span>
                    <SourceBadge source={st.source_agent} />
                    <TierBadge tier={st.autonomy_tier} />
                    <DecisionBadge decision={st.human_decision} />
                  </div>
                ))}
                {latestCampaignIncident && (
                  <Link href={`/incidents/${latestCampaignIncident.incident_id}`} className="t-12 mono" style={{ color: "var(--accent)", textDecoration: "underline" }}>
                    View correlated incident INC-{latestCampaignIncident.incident_id} ({latestCampaignIncident.combined_decision || latestCampaignIncident.status}) →
                  </Link>
                )}
              </div>
            )}
          </Panel>

          <Panel title="Live Event Ticker" subtitle="Latest 10 processed events">
            {recentRows.length === 0 ? (
              <EmptyState title="No events yet" description="Start replay or trigger a burst." />
            ) : (
              <div data-lenis-prevent style={{ maxHeight: "240px", overflowY: "auto", display: "grid", gap: "0.35rem" }}>
                {recentRows.map((r) => (
                  <div key={r.id} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.5rem", padding: "0.38rem 0.6rem", borderRadius: "0.35rem", backgroundColor: "var(--bg-ink)" }} className="t-12">
                    <Link href={`/decisions/${r.id}`} className="mono" style={{ color: "var(--accent)" }}>#{r.id}</Link>
                    <SourceBadge source={r.source_agent} />
                    <RiskBadge level={r.risk_level} />
                    <span className="mono" style={{ color: "var(--text-secondary)" }}>{r.final_action}</span>
                    <RelativeTime iso={r.timestamp} />
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      </div>

      <ConfirmDialog
        open={burstOpen}
        title="Confirm Attack Burst"
        message={`Inject ${burstCount} simulated ${burstDomain} attack events through process_event? (Simulation only; no real infrastructure is touched.)`}
        confirmLabel="Launch Burst"
        onCancel={() => setBurstOpen(false)}
        onConfirm={() => {
          setBurstOpen(false);
          burstMut.mutate(
            { domain: burstDomain, count: burstCount, seed },
            {
              onSuccess: () => pushToast(`Injected ${burstCount} ${burstDomain} attack events`, "success"),
              onError: (e) => pushToast(e.message, "error"),
            }
          );
        }}
      />
    </AppShell>
  );
}

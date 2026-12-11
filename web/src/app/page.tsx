"use client";

import type { IrisState } from "@/brand";
import { AppShell } from "@/components/AppShell";
import { IrisMark } from "@/components/brand/IrisMark";
import type { QueryCardState } from "@/components/charts/CommandCenterCharts";
import {
  DecisionBadge,
  RiskBadge,
  SourceBadge,
  TierBadge,
} from "@/components/ui/Badges";
import { DataTable } from "@/components/ui/DataTable";
import { InfoPopover } from "@/components/ui/InfoPopover";
import {
  CopyableMono,
  EmptyState,
  ErrorState,
  Panel,
  RelativeTime,
  Skeleton,
  StatCard,
  useToast,
} from "@/components/ui/LayoutPrimitives";
import { ApiClientError } from "@/lib/api/client";
import {
  useAnalyticsAttackMatrix,
  useAnalyticsFunnel,
  useAnalyticsHeatmap,
  useAnalyticsOutcomes,
  useAnalyticsResponseTimes,
  useAnalyticsRiskDistribution,
  useAnalyticsSummary,
  useAnalyticsTimeseries,
  useAuditHead,
  useAutonomy,
  useDecisions,
  useOverview,
  useSimulatorStatus,
  useToggleSimulator,
  useVerifyAudit,
} from "@/lib/api/hooks";
import type { AnalyticsWindow, AuditVerifyResponse, DecisionRow } from "@/lib/api/types";
import { useEventStream } from "@/lib/sse/EventStreamProvider";
import type { UseQueryResult } from "@tanstack/react-query";
import type { ColumnDef } from "@tanstack/react-table";
import { Play, ShieldCheck, Square } from "lucide-react";
import dynamic from "next/dynamic";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Suspense, useMemo, useState } from "react";

const ActivityChartCard = dynamic(
  () => import("@/components/charts/CommandCenterCharts").then((m) => m.ActivityChartCard),
  { ssr: false, loading: () => <Skeleton height="310px" withLogo label="Loading chart…" /> }
);
const FunnelChartCard = dynamic(
  () => import("@/components/charts/CommandCenterCharts").then((m) => m.FunnelChartCard),
  { ssr: false, loading: () => <Skeleton height="310px" withLogo label="Loading chart…" /> }
);
const RiskDistributionCard = dynamic(
  () => import("@/components/charts/CommandCenterCharts").then((m) => m.RiskDistributionCard),
  { ssr: false, loading: () => <Skeleton height="280px" withLogo label="Loading chart…" /> }
);
const HeatmapCard = dynamic(
  () => import("@/components/charts/CommandCenterCharts").then((m) => m.HeatmapCard),
  { ssr: false, loading: () => <Skeleton height="280px" withLogo label="Loading chart…" /> }
);
const AttackMatrixCard = dynamic(
  () => import("@/components/charts/CommandCenterCharts").then((m) => m.AttackMatrixCard),
  { ssr: false, loading: () => <Skeleton height="280px" withLogo label="Loading chart…" /> }
);
const OutcomesTrendCard = dynamic(
  () => import("@/components/charts/CommandCenterCharts").then((m) => m.OutcomesTrendCard),
  { ssr: false, loading: () => <Skeleton height="280px" withLogo label="Loading chart…" /> }
);
const ResponseTimesCard = dynamic(
  () => import("@/components/charts/CommandCenterCharts").then((m) => m.ResponseTimesCard),
  { ssr: false, loading: () => <Skeleton height="280px" withLogo label="Loading chart…" /> }
);
const AutonomyGaugeCard = dynamic(
  () => import("@/components/charts/CommandCenterCharts").then((m) => m.AutonomyGaugeCard),
  { ssr: false, loading: () => <Skeleton height="260px" withLogo label="Loading chart…" /> }
);

const WINDOWS: AnalyticsWindow[] = ["1h", "24h", "7d", "30d"];

function toCardState<T>(q: UseQueryResult<T, Error>): QueryCardState<T> {
  const err = q.error instanceof ApiClientError ? q.error : null;
  return {
    data: q.data,
    isLoading: q.isLoading,
    isError: q.isError,
    errorMsg: q.error?.message,
    requestId: err?.requestId ?? null,
    refetch: () => void q.refetch(),
  };
}

function CommandCenterContent() {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const rawWin = searchParams.get("window");
  const windowParam: AnalyticsWindow =
    rawWin === "1h" || rawWin === "24h" || rawWin === "7d" || rawWin === "30d" ? rawWin : "24h";

  const { pushToast } = useToast();
  const { status: sseStatus } = useEventStream();
  const overview = useOverview();
  const summary = useAnalyticsSummary(windowParam);
  const timeseries = useAnalyticsTimeseries(windowParam, "tier");
  const funnel = useAnalyticsFunnel(windowParam);
  const riskDist = useAnalyticsRiskDistribution(windowParam, 20);
  const heatmap = useAnalyticsHeatmap(windowParam);
  const attackMatrix = useAnalyticsAttackMatrix(windowParam);
  const outcomes = useAnalyticsOutcomes(windowParam);
  const responseTimes = useAnalyticsResponseTimes(windowParam);
  const autonomy = useAutonomy();
  const auditHead = useAuditHead();
  const decisions = useDecisions(15);
  const sim = useSimulatorStatus();
  const toggleSim = useToggleSimulator();
  const verifyAudit = useVerifyAudit();
  const [lastVerify, setLastVerify] = useState<AuditVerifyResponse | null>(null);

  const setWindow = (w: AnalyticsWindow) => {
    const next = new URLSearchParams(searchParams.toString());
    next.set("window", w);
    router.replace(`${pathname}?${next.toString()}`);
  };

  const columns = useMemo<ColumnDef<DecisionRow, unknown>[]>(
    () => [
      {
        accessorKey: "id",
        header: "ID",
        cell: (ctx) => (
          <Link
            href={`/decisions/${ctx.row.original.id}`}
            className="mono tabular"
            style={{ color: "var(--accent)", textDecoration: "none", fontWeight: 600 }}
          >
            #{ctx.row.original.id}
          </Link>
        ),
      },
      {
        accessorKey: "source_agent",
        header: "Domain",
        cell: (ctx) => <SourceBadge source={ctx.row.original.source_agent} />,
      },
      {
        accessorKey: "risk_level",
        header: "Risk",
        cell: (ctx) => <RiskBadge level={ctx.row.original.risk_level} />,
      },
      {
        accessorKey: "autonomy_tier",
        header: "Tier",
        cell: (ctx) => <TierBadge tier={ctx.row.original.autonomy_tier} />,
      },
      {
        accessorKey: "final_action",
        header: "Action",
        cell: (ctx) => <span className="mono t-12">{ctx.row.original.final_action || "—"}</span>,
      },
      {
        accessorKey: "human_decision",
        header: "Status",
        cell: (ctx) => <DecisionBadge decision={ctx.row.original.human_decision} />,
      },
      {
        accessorKey: "timestamp",
        header: "Time",
        cell: (ctx) => <RelativeTime iso={ctx.row.original.timestamp} />,
      },
    ],
    []
  );

  const sum = summary.data;
  const aut = autonomy.data;
  const head = auditHead.data;
  const isSimRunning = sim.data?.state === "RUNNING";
  const irisState: IrisState =
    sseStatus === "offline"
      ? "OFFLINE"
      : aut?.circuit_breaker_open
        ? "BREAKER_TRIPPED"
        : aut?.allow_autonomous_act
          ? "ON"
          : "OFF";

  const statusSentence =
    sseStatus === "offline"
      ? "Telemetry stream offline; queued decisions await reconnection."
      : aut?.circuit_breaker_open
        ? "Circuit breaker tripped — autonomous ACT suspended pending analyst review."
        : aut?.allow_autonomous_act
          ? `Autonomous ACT active (${aut.autonomous_last_hour}/${aut.autonomous_max_per_hour} hourly cap used).`
          : `Human-in-the-loop mode active; ${overview.data?.pending_count ?? 0} ASSIST items awaiting triage.`;

  const summaryErr = summary.error instanceof ApiClientError ? summary.error : null;

  return (
    <AppShell>
      <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
        {/* 1. Hero Strip + Window Selector */}
        <section
          style={{
            backgroundColor: "var(--bg-panel)",
            border: "1px solid var(--border-hairline)",
            borderRadius: "0.875rem",
            boxShadow: "var(--shadow-card)",
            padding: "0.95rem 1.15rem",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: "1rem",
            flexWrap: "wrap",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "0.85rem", minWidth: 0 }}>
            <IrisMark size={38} state={irisState} />
            <div>
              <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
                <h1 className="t-20" style={{ margin: 0, fontWeight: 700, letterSpacing: "-0.02em" }}>
                  IRIS Command Center
                </h1>
                <InfoPopover
                  align="left"
                  label="How Command Center works"
                  guide={{
                    title: "Command Center",
                    whatItIs:
                      "Your live overview of security events across network traffic, computers (hosts), and user logins (IAM). Every chart and counter updates automatically.",
                    howItWorks:
                      "Switch the time window (1h, 24h, 7d, 30d) to zoom in or out. Click any chart's (i) icon to see what it shows, or click a funnel stage to jump straight to those decisions.",
                    buttons: [
                      { label: "1h / 24h / 7d / 30d", effect: "Changes how far back all charts and KPIs look." },
                      { label: "Open Queue", effect: "Opens alerts waiting for a human decision." },
                      { label: "Start / Stop Simulator", effect: "Generates safe, synthetic security events for testing." },
                      { label: "Verify now", effect: "Checks every audit log entry for tampering using SHA-256." },
                    ],
                  }}
                />
              </div>
              <p className="t-13" style={{ margin: "0.15rem 0 0", color: "var(--text-secondary)" }}>
                {statusSentence}
              </p>
            </div>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", flexWrap: "wrap" }}>
            <div
              role="group"
              aria-label="Analytics time window"
              data-testid="window-selector"
              style={{
                display: "inline-flex",
                backgroundColor: "var(--bg-raised)",
                border: "1px solid var(--border-subtle)",
                borderRadius: "0.375rem",
                padding: "0.18rem",
                gap: "2px",
              }}
            >
              {WINDOWS.map((w) => (
                <button
                  key={w}
                  type="button"
                  data-testid={`window-${w}`}
                  aria-pressed={windowParam === w}
                  onClick={() => setWindow(w)}
                  className="t-12 mono"
                  style={{
                    padding: "0.28rem 0.68rem",
                    borderRadius: "0.375rem",
                    border: "none",
                    backgroundColor: windowParam === w ? "var(--accent)" : "transparent",
                    color: windowParam === w ? "var(--accent-contrast)" : "var(--text-secondary)",
                    fontWeight: 600,
                    cursor: "pointer",
                    transition: "background-color 140ms ease, color 140ms ease",
                  }}
                >
                  {w}
                </button>
              ))}
            </div>

            <Link
              href="/queue"
              className="iris-pill"
              style={{
                textDecoration: "none",
              }}
            >
              Open Queue
            </Link>

            <button
              type="button"
              onClick={() =>
                toggleSim.mutate(isSimRunning ? "stop" : "start", {
                  onSuccess: () =>
                    pushToast(isSimRunning ? "Simulator stopped" : "Simulator started", "success"),
                  onError: (e) => pushToast(e.message, "error"),
                })
              }
              className="t-12"
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "0.3rem",
                padding: "0.4rem 0.75rem",
                borderRadius: "0.375rem",
                border: "1px solid var(--border-subtle)",
                backgroundColor: "transparent",
                color: "var(--text-primary)",
                cursor: "pointer",
                fontWeight: 600,
              }}
            >
              {isSimRunning ? <Square size={12} /> : <Play size={12} />}
              {isSimRunning ? "Stop Sim" : "Start Sim"}
            </button>
          </div>
        </section>

        {/* 2. 6 KPI Cards */}
        {summary.isError ? (
          <ErrorState
            message={summary.error?.message || "Failed to load KPI summary."}
            requestId={summaryErr?.requestId}
            onRetry={() => void summary.refetch()}
          />
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3">
            {summary.isLoading ? (
              Array.from({ length: 6 }).map((_, i) => <Skeleton key={i} height="104px" />)
            ) : (
              <>
                <StatCard
                  label="Pending Review"
                  value={Math.round(sum?.pending_review.value ?? 0)}
                  numericValue={sum?.pending_review.value ?? 0}
                  delta={sum?.pending_review.delta}
                  sparkline={sum?.pending_review.sparkline}
                  accent="var(--text-warning)"
                  hint={`Prev: ${Math.round(sum?.pending_review.previous_period ?? 0)}`}
                />
                <StatCard
                  label={`Decisions (${windowParam})`}
                  value={Math.round(sum?.decisions.value ?? 0)}
                  numericValue={sum?.decisions.value ?? 0}
                  delta={sum?.decisions.delta}
                  sparkline={sum?.decisions.sparkline}
                  hint={`Prev: ${Math.round(sum?.decisions.previous_period ?? 0)}`}
                />
                <StatCard
                  label="Autonomous Actions"
                  value={Math.round(sum?.autonomous_actions.value ?? 0)}
                  numericValue={sum?.autonomous_actions.value ?? 0}
                  delta={sum?.autonomous_actions.delta}
                  sparkline={sum?.autonomous_actions.sparkline}
                  accent="var(--text-lime)"
                  hint={`Prev: ${Math.round(sum?.autonomous_actions.previous_period ?? 0)}`}
                />
                <StatCard
                  label="False Action Rate"
                  value={`${((sum?.false_action_rate.value ?? 0) * 100).toFixed(1)}%`}
                  numericValue={(sum?.false_action_rate.value ?? 0) * 100}
                  formatNumeric={(n) => `${n.toFixed(1)}%`}
                  delta={(sum?.false_action_rate.delta ?? 0) * 100}
                  deltaUnit="%"
                  sparkline={sum?.false_action_rate.sparkline}
                  accent="var(--text-danger)"
                />
                <StatCard
                  label="Mean Response"
                  value={`${(sum?.mean_seconds_to_respond.value ?? 0).toFixed(1)}s`}
                  numericValue={sum?.mean_seconds_to_respond.value ?? 0}
                  formatNumeric={(n) => `${n.toFixed(1)}s`}
                  delta={sum?.mean_seconds_to_respond.delta}
                  deltaUnit="s"
                  sparkline={sum?.mean_seconds_to_respond.sparkline}
                />
                <StatCard
                  label="Analyst Accuracy"
                  value={`${((sum?.analyst_accuracy.value ?? 0) * 100).toFixed(1)}%`}
                  numericValue={(sum?.analyst_accuracy.value ?? 0) * 100}
                  formatNumeric={(n) => `${n.toFixed(1)}%`}
                  delta={(sum?.analyst_accuracy.delta ?? 0) * 100}
                  deltaUnit="%"
                  sparkline={sum?.analyst_accuracy.sparkline}
                  accent="var(--text-success)"
                />
              </>
            )}
          </div>
        )}

        {/* 3. Activity (C1) | Funnel (C2) */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <ActivityChartCard query={toCardState(timeseries)} />
          <FunnelChartCard query={toCardState(funnel)} />
        </div>

        {/* 4. Risk Distribution (C3) | Heatmap (C4) | ATT&CK Tactics (C5) */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <RiskDistributionCard query={toCardState(riskDist)} />
          <HeatmapCard query={toCardState(heatmap)} />
          <AttackMatrixCard query={toCardState(attackMatrix)} />
        </div>

        {/* 5. Outcomes Trend (C6) | Response Times (C7) */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <OutcomesTrendCard query={toCardState(outcomes)} />
          <ResponseTimesCard query={toCardState(responseTimes)} />
        </div>

        {/* 6. Autonomy Panel (C8) | Audit Integrity Panel */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <AutonomyGaugeCard query={toCardState(autonomy)} />

          <Panel
            title="Audit Integrity"
            subtitle="SHA-256 append-only verification over audit_chain"
            actions={
              <button
                type="button"
                data-testid="verify-now-btn"
                disabled={verifyAudit.isPending}
                onClick={() =>
                  verifyAudit.mutate(undefined, {
                    onSuccess: (res) => {
                      setLastVerify(res);
                      pushToast(
                        res.ok ? `Chain verified (${res.events} events)` : "Chain verification FAILED",
                        res.ok ? "success" : "error"
                      );
                    },
                    onError: (err) => {
                      const rid = err instanceof ApiClientError ? err.requestId : null;
                      pushToast(err.message, "error", rid);
                    },
                  })
                }
                className="t-12"
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "0.35rem",
                  padding: "0.38rem 0.85rem",
                  borderRadius: "0.375rem",
                  border: "none",
                  backgroundColor: "var(--accent)",
                  color: "var(--accent-contrast)",
                  fontWeight: 700,
                  cursor: verifyAudit.isPending ? "wait" : "pointer",
                }}
              >
                <ShieldCheck size={13} />
                {verifyAudit.isPending ? "Verifying…" : "Verify now"}
              </button>
            }
          >
            {auditHead.isLoading ? (
              <Skeleton height="5rem" />
            ) : (
              <div style={{ display: "grid", gap: "0.55rem" }} className="t-13">
                <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", flexWrap: "wrap" }}>
                  <span style={{ color: "var(--text-secondary)" }}>Head hash:</span>
                  {head?.hash ? <CopyableMono value={head.hash} truncate={20} /> : <span>—</span>}
                </div>
                <div className="mono tabular" style={{ color: "var(--text-primary)" }}>
                  Events: {head?.events ?? 0} (seq {head?.seq ?? 0})
                </div>
                <div className="t-12" style={{ color: "var(--text-secondary)" }}>
                  Governance controls:{" "}
                  <Link href="/autonomy" style={{ color: "var(--accent)", textDecoration: "underline" }}>
                    Autonomy &amp; Policy
                  </Link>
                </div>
              </div>
            )}
            {lastVerify && (
              <div
                data-testid="verify-result"
                className="mono t-12"
                style={{
                  padding: "0.55rem 0.75rem",
                  borderRadius: "0.375rem",
                  backgroundColor: lastVerify.ok ? "rgba(34, 197, 94, 0.14)" : "rgba(239, 68, 68, 0.14)",
                  border: lastVerify.ok
                    ? "1px solid rgba(34, 197, 94, 0.4)"
                    : "1px solid rgba(239, 68, 68, 0.4)",
                  color: lastVerify.ok ? "var(--text-success)" : "var(--text-danger)",
                }}
              >
                {lastVerify.ok
                  ? `OK — ${lastVerify.events} events verified`
                  : `FAILED: ${lastVerify.reason || "hash mismatch"}`}
              </div>
            )}
          </Panel>
        </div>

        {/* 7. Live Feed (latest 15 decisions) */}
        <Panel
          title="Live Decision Feed"
          subtitle="Latest 15 events processed by pipeline_core (auto-updates via SSE)"
        >
          <div aria-live="polite" data-testid="live-feed">
            {decisions.isLoading ? (
              <Skeleton height="220px" />
            ) : decisions.isError ? (
              <ErrorState
                message={decisions.error?.message || "Failed to load decisions."}
                onRetry={() => void decisions.refetch()}
              />
            ) : (decisions.data?.items?.length ?? 0) === 0 ? (
              <EmptyState
                title="No events yet: start the simulator"
                description="Run a replay batch or POST an event to /api/events to populate the live feed."
              />
            ) : (
              <DataTable
                data={(decisions.data?.items ?? []) as unknown as DecisionRow[]}
                columns={columns}
                maxHeight={340}
                onRowActivate={(row) => router.push(`/decisions/${row.id}`)}
              />
            )}
          </div>
        </Panel>
      </div>
    </AppShell>
  );
}

export default function CommandCenterPage() {
  return (
    <Suspense
      fallback={
        <AppShell>
          <div style={{ display: "grid", gap: "1rem" }}>
            <Skeleton height="72px" />
            <Skeleton height="280px" />
          </div>
        </AppShell>
      }
    >
      <CommandCenterContent />
    </Suspense>
  );
}

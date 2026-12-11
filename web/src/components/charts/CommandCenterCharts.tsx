"use client";

import type {
  AnalyticsAttackMatrixResponse,
  AnalyticsFunnelResponse,
  AnalyticsHeatmapResponse,
  AnalyticsOutcomesResponse,
  AnalyticsResponseTimesResponse,
  AnalyticsRiskDistributionResponse,
  AnalyticsTimeseriesResponse,
  AutonomyStatusResponse,
} from "@/lib/api/types";
import type { EChartsCoreOption } from "echarts/core";
import { useRouter } from "next/navigation";
import { useMemo } from "react";
import { ChartCard } from "./ChartCard";
import { EChartCanvas } from "./EChartCanvas";

export interface QueryCardState<T> {
  data?: T;
  isLoading: boolean;
  isError: boolean;
  errorMsg?: string;
  requestId?: string | null;
  refetch: () => void;
}

/** C1: Stacked activity by tier over time + brush zoom + annotation markers */
export function ActivityChartCard({ query }: { query: QueryCardState<AnalyticsTimeseriesResponse> }) {
  const points = useMemo(() => query.data?.points ?? [], [query.data]);
  const annotations = useMemo(() => query.data?.annotations ?? [], [query.data]);

  const option = useMemo<EChartsCoreOption>(() => {
    const xData = points.map((p) => p.bucket);
    const markLines = (xData.length > 0 ? annotations : [])
      .slice(0, 12)
      .map((a) => ({
        xAxis: xData.find((b) => b >= a.ts.slice(0, b.length)) ?? xData[0],
        name: a.type,
        label: { formatter: a.type, color: "#fcd34d", fontSize: 10 },
        lineStyle: { color: "#f59e0b", type: "dashed" as const, width: 1 },
      }));

    return {
      tooltip: { trigger: "axis", axisPointer: { type: "cross" } },
      legend: { top: 0, selectedMode: true },
      dataZoom: [
        { type: "inside", xAxisIndex: 0 },
        { type: "slider", xAxisIndex: 0, height: 16, bottom: 4 },
      ],
      grid: { top: 34, left: 44, right: 16, bottom: 38 },
      xAxis: { type: "category", data: xData },
      yAxis: { type: "value" },
      series: [
        {
          name: "OBSERVE",
          type: "bar",
          stack: "tier",
          color: "#64748b",
          data: points.map((p) => p.counts.OBSERVE ?? 0),
          markLine: markLines.length > 0 ? { symbol: "none", data: markLines } : undefined,
        },
        {
          name: "ASSIST",
          type: "bar",
          stack: "tier",
          color: "#bae6fd",
          data: points.map((p) => p.counts.ASSIST ?? 0),
        },
        {
          name: "ACT",
          type: "bar",
          stack: "tier",
          color: "#a3e635",
          data: points.map((p) => p.counts.ACT ?? 0),
        },
      ],
    };
  }, [points, annotations]);

  const rows = useMemo(
    () =>
      points.map((p) => ({
        bucket: p.bucket,
        OBSERVE: p.counts.OBSERVE ?? 0,
        ASSIST: p.counts.ASSIST ?? 0,
        ACT: p.counts.ACT ?? 0,
      })),
    [points]
  );

  return (
    <ChartCard
      title="Decision Activity by Autonomy Tier"
      subtitle="Stacked event volume over time with brush zoom and governance markers"
      guide={{
        title: "Decision Activity",
        whatItIs: "Shows how many security events arrived over time, grouped by how much control the AI had: OBSERVE (watch only), ASSIST (human approval needed), or ACT (auto-contained).",
        howItWorks: "Drag the bottom slider to zoom into a time range, or click legend labels to hide/show a tier. Dashed vertical lines show policy or safety-breaker events.",
        buttons: [
          { label: "View as table", effect: "Switches the chart into an accessible spreadsheet table." },
          { label: "CSV", effect: "Downloads the chart's numbers as a CSV file." },
        ],
      }}
      isLoading={query.isLoading}
      isError={query.isError}
      errorMessage={query.errorMsg}
      requestId={query.requestId}
      onRetry={query.refetch}
      isEmpty={points.length === 0}
      columns={[
        { key: "bucket", label: "Bucket" },
        { key: "OBSERVE", label: "OBSERVE" },
        { key: "ASSIST", label: "ASSIST" },
        { key: "ACT", label: "ACT" },
      ]}
      rows={rows}
      csvFilename="iris-activity-timeseries.csv"
    >
      <EChartCanvas option={option} height={270} testId="chart-activity" />
    </ChartCard>
  );
}

/** C2: Pipeline funnel Sankey */
export function FunnelChartCard({ query }: { query: QueryCardState<AnalyticsFunnelResponse> }) {
  const router = useRouter();
  const nodes = useMemo(() => query.data?.nodes ?? [], [query.data]);
  const links = useMemo(() => query.data?.links ?? [], [query.data]);

  const option = useMemo<EChartsCoreOption>(
    () => ({
      tooltip: { trigger: "item", triggerOn: "mousemove" },
      series: [
        {
          type: "sankey",
          emphasis: { focus: "adjacency" },
          nodeAlign: "justify",
          lineStyle: { color: "gradient", curveness: 0.45, opacity: 0.45 },
          label: { color: "#e2e8f0", fontSize: 11, formatter: "{b}" },
          data: nodes.map((n) => ({
            name: n.id,
            itemStyle: {
              color: n.id.includes("HIGH") || n.id.includes("REJECTED")
                ? "#ef4444"
                : n.id.includes("ACT") || n.id.includes("APPROVED") || n.id.includes("AUTONOMOUS")
                  ? "#22c55e"
                  : n.id.includes("ASSIST") || n.id.includes("PENDING")
                    ? "#38bdf8"
                    : "#818cf8",
            },
          })),
          links: links.map((l) => ({
            source: l.source,
            target: l.target,
            value: l.value,
          })),
        },
      ],
    }),
    [nodes, links]
  );

  const rows = useMemo(
    () => links.map((l) => ({ source: l.source, target: l.target, value: l.value })),
    [links]
  );

  return (
    <ChartCard
      title="Pipeline Decision Funnel"
      subtitle="Flow from telemetry events through verdict, tier, and analyst outcome (click node to filter)"
      guide={{
        title: "Decision Funnel",
        whatItIs: "Traces every event from raw alert -> Threat vs Safe verdict -> Autonomy tier -> Final human or automatic outcome.",
        howItWorks: "Click any colored block (such as ASSIST or APPROVED) to open the Decisions list filtered to those exact records.",
      }}
      isLoading={query.isLoading}
      isError={query.isError}
      errorMessage={query.errorMsg}
      requestId={query.requestId}
      onRetry={query.refetch}
      isEmpty={(query.data?.total_events ?? 0) === 0}
      columns={[
        { key: "source", label: "Source Stage" },
        { key: "target", label: "Target Stage" },
        { key: "value", label: "Events" },
      ]}
      rows={rows}
      csvFilename="iris-funnel.csv"
    >
      <EChartCanvas
        option={option}
        height={270}
        testId="chart-funnel"
        onChartClick={(p) => {
          if (!p.name) return;
          const n = p.name.toUpperCase();
          if (n.includes("OBSERVE") || n.includes("ASSIST") || n.includes("ACT")) {
            router.push(`/decisions?tier=${n.split(":").pop()}`);
          } else if (
            n.includes("APPROVED") ||
            n.includes("REJECTED") ||
            n.includes("OVERRIDDEN") ||
            n.includes("PENDING")
          ) {
            router.push(`/decisions?human_decision=${n.split(":").pop()}`);
          } else {
            router.push(`/decisions?filter=${encodeURIComponent(p.name)}`);
          }
        }}
      />
    </ChartCard>
  );
}

/** C3: Risk-score histogram per domain */
export function RiskDistributionCard({
  query,
}: {
  query: QueryCardState<AnalyticsRiskDistributionResponse>;
}) {
  const edges = useMemo(() => query.data?.edges ?? [], [query.data]);
  const bySource = useMemo(() => query.data?.by_source ?? {}, [query.data]);

  const labels = useMemo(() => {
    const out: string[] = [];
    for (let i = 0; i < edges.length - 1; i++) {
      out.push(`${edges[i].toFixed(2)}–${edges[i + 1].toFixed(2)}`);
    }
    return out;
  }, [edges]);

  const totalCount = useMemo(
    () =>
      Object.values(bySource).reduce(
        (acc, arr) => acc + arr.reduce((s, n) => s + n, 0),
        0
      ),
    [bySource]
  );

  const option = useMemo<EChartsCoreOption>(
    () => ({
      tooltip: { trigger: "axis" },
      legend: { top: 0 },
      grid: { top: 32, left: 42, right: 16, bottom: 32 },
      xAxis: { type: "category", data: labels, axisLabel: { interval: 3 } },
      yAxis: { type: "value" },
      series: [
        { name: "NETWORK", type: "bar", color: "#818cf8", data: bySource.NETWORK ?? [] },
        { name: "HOST", type: "bar", color: "#c084fc", data: bySource.HOST ?? [] },
        { name: "IAM", type: "bar", color: "#2dd4bf", data: bySource.IAM ?? [] },
      ],
    }),
    [labels, bySource]
  );

  const rows = useMemo(
    () =>
      labels.map((bin, i) => ({
        bin,
        NETWORK: bySource.NETWORK?.[i] ?? 0,
        HOST: bySource.HOST?.[i] ?? 0,
        IAM: bySource.IAM?.[i] ?? 0,
      })),
    [labels, bySource]
  );

  return (
    <ChartCard
      title="Risk Score Distribution"
      subtitle="Binned risk scores segmented by telemetry domain"
      guide={{
        title: "Risk Score Distribution",
        whatItIs: "Groups alerts by how risky they scored (0.00 = safe, 1.00 = critical) across Network, Host (computer), and IAM (identity/logins).",
        howItWorks: "Events below 0.30 stay in OBSERVE; higher scores escalate to ASSIST for human review.",
      }}
      isLoading={query.isLoading}
      isError={query.isError}
      errorMessage={query.errorMsg}
      requestId={query.requestId}
      onRetry={query.refetch}
      isEmpty={totalCount === 0}
      columns={[
        { key: "bin", label: "Risk Bin" },
        { key: "NETWORK", label: "NETWORK" },
        { key: "HOST", label: "HOST" },
        { key: "IAM", label: "IAM" },
      ]}
      rows={rows}
      csvFilename="iris-risk-distribution.csv"
    >
      <EChartCanvas option={option} height={240} testId="chart-risk-dist" />
    </ChartCard>
  );
}

const HEATMAP_SOURCES = ["NETWORK", "HOST", "IAM"] as const;

/** C4: Activity Heatmap */
export function HeatmapCard({ query }: { query: QueryCardState<AnalyticsHeatmapResponse> }) {
  const cells = useMemo(() => query.data?.cells ?? [], [query.data]);
  const xKeys = useMemo(
    () => Array.from(new Set(cells.map((c) => c.x))).sort(),
    [cells]
  );

  const option = useMemo<EChartsCoreOption>(() => {
    const maxVal = Math.max(1, ...cells.map((c) => c.count));
    const data = cells.map((c) => [
      xKeys.indexOf(c.x),
      HEATMAP_SOURCES.indexOf(c.source as (typeof HEATMAP_SOURCES)[number]),
      c.count,
    ]);
    return {
      tooltip: { position: "top" },
      grid: { top: 20, left: 72, right: 20, bottom: 38 },
      xAxis: { type: "category", data: xKeys },
      yAxis: { type: "category", data: [...HEATMAP_SOURCES] },
      visualMap: {
        min: 0,
        max: maxVal,
        calculable: false,
        orient: "horizontal",
        left: "center",
        bottom: 0,
        inRange: { color: ["#0c1322", "#1e3a8a", "#38bdf8", "#a3e635"] },
        textStyle: { color: "#94a3b8", fontSize: 10 },
      },
      series: [
        {
          name: "Events",
          type: "heatmap",
          data,
          label: { show: xKeys.length <= 16, color: "#e2e8f0", fontSize: 10 },
        },
      ],
    };
  }, [cells, xKeys]);

  const rows = useMemo(
    () => cells.map((c) => ({ bucket: c.x, source: c.source, count: c.count })),
    [cells]
  );

  return (
    <ChartCard
      title="Temporal Domain Heatmap"
      guide={{
        title: "Activity Heatmap",
        whatItIs: "Shows which hours or days had the heaviest alert traffic for Network, Host, and IAM.",
        howItWorks: "Brighter cells mean more alerts during that time slot. Hover any cell to see exact counts.",
      }}
      subtitle={`Event density across domains by ${query.data?.x_axis || "hour"}`}
      isLoading={query.isLoading}
      isError={query.isError}
      errorMessage={query.errorMsg}
      requestId={query.requestId}
      onRetry={query.refetch}
      isEmpty={cells.length === 0}
      columns={[
        { key: "bucket", label: "Time" },
        { key: "source", label: "Domain" },
        { key: "count", label: "Events" },
      ]}
      rows={rows}
      csvFilename="iris-heatmap.csv"
    >
      <EChartCanvas option={option} height={240} testId="chart-heatmap" />
    </ChartCard>
  );
}

/** C5: ATT&CK tactic bars sorted by count */
export function AttackMatrixCard({
  query,
}: {
  query: QueryCardState<AnalyticsAttackMatrixResponse>;
}) {
  const techniques = useMemo(
    () => [...(query.data?.techniques ?? [])].sort((a, b) => b.count - a.count).slice(0, 10),
    [query.data]
  );

  const option = useMemo<EChartsCoreOption>(
    () => ({
      tooltip: { trigger: "axis" },
      grid: { top: 16, left: 130, right: 36, bottom: 24 },
      xAxis: { type: "value" },
      yAxis: {
        type: "category",
        inverse: true,
        data: techniques.map((t) => `${t.tactic} (${t.technique_id})`),
      },
      series: [
        {
          name: "Detections",
          type: "bar",
          color: "#f59e0b",
          data: techniques.map((t) => t.count),
          label: { show: true, position: "right", color: "#fcd34d", fontSize: 11 },
        },
      ],
    }),
    [techniques]
  );

  const rows = useMemo(
    () =>
      techniques.map((t) => ({
        technique_id: t.technique_id,
        technique_name: t.technique_name,
        tactic: t.tactic,
        count: t.count,
      })),
    [techniques]
  );

  return (
    <ChartCard
      title="ATT&CK Technique Distribution"
      subtitle="Top inferred techniques sorted by detection frequency"
      guide={{
        title: "ATT&CK Techniques",
        whatItIs: "Lists the most common attack patterns (like Brute Force or Pass-the-Hash) inferred from agent rules.",
        howItWorks: "These labels come from detection rules (not ground-truth labels) so analysts can spot patterns faster.",
      }}
      badge="inferred, not ground truth"
      isLoading={query.isLoading}
      isError={query.isError}
      errorMessage={query.errorMsg}
      requestId={query.requestId}
      onRetry={query.refetch}
      isEmpty={techniques.length === 0}
      columns={[
        { key: "technique_id", label: "ID" },
        { key: "technique_name", label: "Technique" },
        { key: "tactic", label: "Tactic" },
        { key: "count", label: "Count" },
      ]}
      rows={rows}
      csvFilename="iris-attack-matrix.csv"
    >
      <EChartCanvas option={option} height={240} testId="chart-attack-matrix" />
    </ChartCard>
  );
}

/** C6: Outcomes trend */
export function OutcomesTrendCard({
  query,
}: {
  query: QueryCardState<AnalyticsOutcomesResponse>;
}) {
  const series = useMemo(() => query.data?.series ?? [], [query.data]);

  const option = useMemo<EChartsCoreOption>(
    () => ({
      tooltip: { trigger: "axis" },
      legend: { top: 0 },
      grid: { top: 34, left: 42, right: 44, bottom: 26 },
      xAxis: { type: "category", data: series.map((s) => s.bucket) },
      yAxis: [
        { type: "value", name: "Count" },
        { type: "value", name: "FP %", max: 100, axisLabel: { formatter: "{value}%" } },
      ],
      series: [
        {
          name: "Contained",
          type: "bar",
          stack: "out",
          color: "#22c55e",
          data: series.map((s) => s.counts.CONTAINED_TRUE_THREAT ?? 0),
        },
        {
          name: "Dismissed",
          type: "bar",
          stack: "out",
          color: "#38bdf8",
          data: series.map((s) => s.counts.CORRECTLY_DISMISSED ?? 0),
        },
        {
          name: "FP Disruption",
          type: "bar",
          stack: "out",
          color: "#ef4444",
          data: series.map((s) => s.counts.FALSE_POSITIVE_DISRUPTION ?? 0),
        },
        {
          name: "Missed",
          type: "bar",
          stack: "out",
          color: "#f59e0b",
          data: series.map((s) => s.counts.MISSED_CONTAINMENT ?? 0),
        },
        {
          name: "False Action Rate %",
          type: "line",
          yAxisIndex: 1,
          color: "#fca5a5",
          data: series.map((s) => {
            const fp = s.counts.FALSE_POSITIVE_DISRUPTION ?? 0;
            const exec = fp + (s.counts.CONTAINED_TRUE_THREAT ?? 0);
            return exec > 0 ? Number(((fp / exec) * 100).toFixed(1)) : 0;
          }),
        },
      ],
    }),
    [series]
  );

  const rows = useMemo(
    () =>
      series.map((s) => ({
        bucket: s.bucket,
        CONTAINED_TRUE_THREAT: s.counts.CONTAINED_TRUE_THREAT ?? 0,
        CORRECTLY_DISMISSED: s.counts.CORRECTLY_DISMISSED ?? 0,
        FALSE_POSITIVE_DISRUPTION: s.counts.FALSE_POSITIVE_DISRUPTION ?? 0,
        MISSED_CONTAINMENT: s.counts.MISSED_CONTAINMENT ?? 0,
      })),
    [series]
  );

  return (
    <ChartCard
      title="Containment Outcomes Trend"
      subtitle="Outcome breakdown and false-action rate over time"
      guide={{
        title: "Containment Outcomes",
        whatItIs: "Tracks whether actions stopped real threats (Contained), disrupted safe activity (False-Positive), or missed a threat.",
        howItWorks: "Only available in research/simulation mode because it compares decisions against the dataset's known labels.",
      }}
      badge="research mode: uses dataset labels"
      isLoading={query.isLoading}
      isError={query.isError}
      errorMessage={query.errorMsg}
      requestId={query.requestId}
      onRetry={query.refetch}
      isEmpty={series.length === 0}
      columns={[
        { key: "bucket", label: "Bucket" },
        { key: "CONTAINED_TRUE_THREAT", label: "Contained" },
        { key: "CORRECTLY_DISMISSED", label: "Dismissed" },
        { key: "FALSE_POSITIVE_DISRUPTION", label: "FP Disruption" },
        { key: "MISSED_CONTAINMENT", label: "Missed" },
      ]}
      rows={rows}
      csvFilename="iris-outcomes-trend.csv"
    >
      <EChartCanvas option={option} height={240} testId="chart-outcomes" />
    </ChartCard>
  );
}

/** C7: Response-time distribution with p50/p90/p95 markers */
export function ResponseTimesCard({
  query,
}: {
  query: QueryCardState<AnalyticsResponseTimesResponse>;
}) {
  const stats = query.data?.time_to_decision;
  const hist = useMemo(() => stats?.histogram ?? {}, [stats]);
  const buckets = Object.keys(hist);

  const option = useMemo<EChartsCoreOption>(
    () => ({
      tooltip: { trigger: "axis" },
      grid: { top: 28, left: 42, right: 20, bottom: 28 },
      xAxis: { type: "category", data: buckets },
      yAxis: { type: "value" },
      series: [
        {
          name: "Decisions",
          type: "bar",
          color: "#38bdf8",
          data: buckets.map((b) => hist[b] ?? 0),
          label: { show: true, position: "top", color: "#7dd3fc", fontSize: 10 },
        },
      ],
    }),
    [buckets, hist]
  );

  const rows = useMemo(
    () => buckets.map((b) => ({ bucket: b, count: hist[b] ?? 0 })),
    [buckets, hist]
  );

  const markerSummary = stats
    ? `p50=${stats.p50?.toFixed(1) ?? "—"}s · p90=${stats.p90?.toFixed(1) ?? "—"}s · p95=${stats.p95?.toFixed(1) ?? "—"}s`
    : undefined;

  return (
    <ChartCard
      title="Analyst Response Times"
      subtitle="Time-to-decision distribution with percentile markers"
      guide={{
        title: "Response Times",
        whatItIs: "Measures how quickly operators review and execute alerts (p50 = median, p90/p95 = slowest 10%/5%).",
        howItWorks: "Lower times mean alerts spend less time waiting in the queue.",
      }}
      badge={markerSummary}
      isLoading={query.isLoading}
      isError={query.isError}
      errorMessage={query.errorMsg}
      requestId={query.requestId}
      onRetry={query.refetch}
      isEmpty={(stats?.count ?? 0) === 0}
      columns={[
        { key: "bucket", label: "Latency Bucket" },
        { key: "count", label: "Decisions" },
      ]}
      rows={rows}
      csvFilename="iris-response-times.csv"
    >
      <EChartCanvas option={option} height={240} testId="chart-response-times" />
    </ChartCard>
  );
}

/** C8: Autonomy gauge */
export function AutonomyGaugeCard({ query }: { query: QueryCardState<AutonomyStatusResponse> }) {
  const d = query.data;
  const used = d?.autonomous_last_hour ?? 0;
  const cap = Math.max(1, d?.autonomous_max_per_hour ?? 20);
  const tripped = Boolean(d?.circuit_breaker_open);

  const option = useMemo<EChartsCoreOption>(
    () => ({
      series: [
        {
          type: "gauge",
          min: 0,
          max: cap,
          progress: { show: true, width: 12 },
          axisLine: { lineStyle: { width: 12, color: [[1, "rgba(148,163,184,0.16)"]] } },
          axisTick: { show: false },
          splitLine: { length: 8, lineStyle: { width: 1.5, color: "#64748b" } },
          axisLabel: { color: "#94a3b8", fontSize: 10 },
          pointer: { itemStyle: { color: tripped ? "#ef4444" : "#38bdf8" } },
          detail: {
            valueAnimation: true,
            formatter: `{value} / ${cap}`,
            color: "#f1f5f9",
            fontSize: 15,
            offsetCenter: [0, "62%"],
          },
          data: [{ value: used, name: tripped ? "BREAKER TRIPPED" : d?.allow_autonomous_act ? "ACT ACTIVE" : "ACT OFF" }],
          title: { color: tripped ? "#fca5a5" : "#94a3b8", fontSize: 11, offsetCenter: [0, "85%"] },
        },
      ],
    }),
    [used, cap, tripped, d?.allow_autonomous_act]
  );

  return (
    <ChartCard
      title="Autonomy Hourly Cap & Breaker"
      subtitle="Autonomous ACT executions in the last 60 minutes vs configured cap"
      guide={{
        title: "Autonomy Gauge",
        whatItIs: "Shows how many automatic actions ran in the last hour compared to the safety limit, and whether the circuit breaker is open.",
        howItWorks: "If too many false-positive auto-actions happen, the breaker trips and stops all automation until an admin resets it.",
      }}
      isLoading={query.isLoading}
      isError={query.isError}
      errorMessage={query.errorMsg}
      requestId={query.requestId}
      onRetry={query.refetch}
      isEmpty={false}
      columns={[
        { key: "metric", label: "Metric" },
        { key: "value", label: "Value" },
      ]}
      rows={[
        { metric: "executions_last_hour", value: used },
        { metric: "max_per_hour", value: cap },
        { metric: "circuit_breaker_open", value: String(tripped) },
      ]}
      csvFilename="iris-autonomy-gauge.csv"
    >
      <EChartCanvas option={option} height={220} testId="chart-autonomy-gauge" />
    </ChartCard>
  );
}

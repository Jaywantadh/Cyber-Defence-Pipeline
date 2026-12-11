"use client";

import type { EChartsCoreOption } from "echarts/core";
import { useMemo } from "react";
import { EChartCanvas } from "./EChartCanvas";

export function EvaluationLatencyChart({
  domains,
}: {
  domains: Array<{ domain: string; p50: number; p95: number; p99: number }>;
}) {
  const option = useMemo<EChartsCoreOption>(
    () => ({
      tooltip: { trigger: "axis" },
      legend: { top: 0 },
      grid: { top: 32, left: 48, right: 16, bottom: 26 },
      xAxis: { type: "category", data: domains.map((d) => d.domain) },
      yAxis: { type: "value", name: "ms" },
      series: [
        { name: "p50", type: "bar", color: "#38bdf8", data: domains.map((d) => d.p50) },
        { name: "p95", type: "bar", color: "#f59e0b", data: domains.map((d) => d.p95) },
        { name: "p99", type: "bar", color: "#ef4444", data: domains.map((d) => d.p99) },
      ],
    }),
    [domains]
  );

  return <EChartCanvas option={option} height={240} testId="chart-eval-latency" />;
}

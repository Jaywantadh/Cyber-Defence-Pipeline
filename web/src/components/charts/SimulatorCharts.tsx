"use client";

import type { EChartsCoreOption } from "echarts/core";
import { useMemo } from "react";
import { EChartCanvas } from "./EChartCanvas";

export interface SimSample {
  ts: string;
  throughput: number;
  targetRate: number;
  queueDepth: number;
}

export function SimulatorLiveCharts({
  samples,
  tierCounts,
}: {
  samples: SimSample[];
  tierCounts: { OBSERVE: number; ASSIST: number; ACT: number };
}) {
  const throughputOpt = useMemo<EChartsCoreOption>(
    () => ({
      tooltip: { trigger: "axis" },
      legend: { top: 0 },
      grid: { top: 30, left: 42, right: 42, bottom: 26 },
      xAxis: { type: "category", data: samples.map((s) => s.ts) },
      yAxis: [
        { type: "value", name: "ev/s" },
        { type: "value", name: "depth" },
      ],
      series: [
        {
          name: "Throughput",
          type: "line",
          smooth: true,
          color: "#38bdf8",
          data: samples.map((s) => s.throughput),
        },
        {
          name: "Target Rate",
          type: "line",
          lineStyle: { type: "dashed" },
          color: "#94a3b8",
          data: samples.map((s) => s.targetRate),
        },
        {
          name: "Queue Depth",
          type: "bar",
          yAxisIndex: 1,
          color: "#f59e0b",
          data: samples.map((s) => s.queueDepth),
        },
      ],
    }),
    [samples]
  );

  const tierOpt = useMemo<EChartsCoreOption>(
    () => ({
      tooltip: { trigger: "axis" },
      grid: { top: 20, left: 42, right: 16, bottom: 26 },
      xAxis: { type: "category", data: ["OBSERVE", "ASSIST", "ACT"] },
      yAxis: { type: "value" },
      series: [
        {
          name: "Events",
          type: "bar",
          barWidth: 36,
          data: [
            { value: tierCounts.OBSERVE, itemStyle: { color: "#64748b" } },
            { value: tierCounts.ASSIST, itemStyle: { color: "#bae6fd" } },
            { value: tierCounts.ACT, itemStyle: { color: "#a3e635" } },
          ],
          label: { show: true, position: "top", color: "#e2e8f0", fontSize: 11 },
        },
      ],
    }),
    [tierCounts]
  );

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <EChartCanvas option={throughputOpt} height={230} testId="chart-sim-throughput" />
      <EChartCanvas option={tierOpt} height={230} testId="chart-sim-tiers" />
    </div>
  );
}

"use client";

import type { EChartsCoreOption } from "echarts/core";
import { useMemo } from "react";
import { EChartCanvas } from "./EChartCanvas";

export function AuditCharts({
  typeCounts,
  hourlyCounts,
}: {
  typeCounts: Array<{ name: string; value: number }>;
  hourlyCounts: Array<{ bucket: string; count: number }>;
}) {
  const donutOpt = useMemo<EChartsCoreOption>(
    () => ({
      tooltip: { trigger: "item" },
      series: [
        {
          type: "pie",
          radius: ["45%", "72%"],
          label: { color: "#e2e8f0", fontSize: 11, formatter: "{b}: {c}" },
          data: typeCounts,
        },
      ],
    }),
    [typeCounts]
  );

  const timeOpt = useMemo<EChartsCoreOption>(
    () => ({
      tooltip: { trigger: "axis" },
      grid: { top: 20, left: 42, right: 16, bottom: 28 },
      xAxis: { type: "category", data: hourlyCounts.map((h) => h.bucket) },
      yAxis: { type: "value" },
      series: [
        {
          name: "Chain Events",
          type: "bar",
          color: "#38bdf8",
          data: hourlyCounts.map((h) => h.count),
        },
      ],
    }),
    [hourlyCounts]
  );

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <EChartCanvas option={donutOpt} height={220} testId="chart-audit-donut" />
      <EChartCanvas option={timeOpt} height={220} testId="chart-audit-timeline" />
    </div>
  );
}

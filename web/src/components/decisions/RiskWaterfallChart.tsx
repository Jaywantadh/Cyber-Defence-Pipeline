"use client";

import { EChartCanvas } from "@/components/charts/EChartCanvas";
import { HIGH_RISK_BAND, OBSERVE_THRESHOLD } from "@/config";
import type { EChartsCoreOption } from "echarts/core";
import { useMemo } from "react";

export function RiskWaterfallChart({
  confidence,
  assetFactor,
  finalScore,
}: {
  confidence: number;
  assetFactor: number;
  finalScore: number;
}) {
  const option = useMemo<EChartsCoreOption>(() => {
    const c = Math.max(0, Math.min(1, confidence));
    const afterAsset = Math.min(1, c * assetFactor);
    return {
      tooltip: { trigger: "axis" },
      grid: { top: 24, left: 48, right: 24, bottom: 28 },
      xAxis: {
        type: "category",
        data: ["Detection Conf", "Asset Weighted", "Final Risk Score"],
      },
      yAxis: { type: "value", min: 0, max: 1 },
      series: [
        {
          name: "Score",
          type: "bar",
          barWidth: 38,
          data: [
            { value: Number(c.toFixed(3)), itemStyle: { color: "#818cf8" } },
            { value: Number(afterAsset.toFixed(3)), itemStyle: { color: "#c084fc" } },
            {
              value: Number(finalScore.toFixed(3)),
              itemStyle: {
                color: finalScore >= HIGH_RISK_BAND ? "#ef4444" : finalScore >= OBSERVE_THRESHOLD ? "#f59e0b" : "#38bdf8",
              },
            },
          ],
          label: { show: true, position: "top", color: "#e2e8f0", fontSize: 11 },
          markLine: {
            symbol: "none",
            data: [
              {
                yAxis: OBSERVE_THRESHOLD,
                name: "OBSERVE",
                label: { formatter: `OBSERVE (${OBSERVE_THRESHOLD})`, color: "#94a3b8", fontSize: 10 },
                lineStyle: { color: "#64748b", type: "dashed" },
              },
              {
                yAxis: HIGH_RISK_BAND,
                name: "HIGH",
                label: { formatter: `HIGH (${HIGH_RISK_BAND})`, color: "#fca5a5", fontSize: 10 },
                lineStyle: { color: "#ef4444", type: "dashed" },
              },
            ],
          },
        },
      ],
    };
  }, [confidence, assetFactor, finalScore]);

  return <EChartCanvas option={option} height={220} testId="chart-risk-waterfall" />;
}

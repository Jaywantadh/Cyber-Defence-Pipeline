"use client";

import { usePreferences } from "@/lib/preferences";
import type { EChartsCoreOption, EChartsType } from "echarts/core";
import { useEffect, useRef } from "react";
import { ensureECharts } from "./echartsSetup";

export function EChartCanvas({
  option,
  height = 250,
  onChartClick,
  testId,
}: {
  option: EChartsCoreOption;
  height?: number;
  onChartClick?: (params: { name?: string; seriesName?: string; data?: unknown }) => void;
  testId?: string;
}) {
  const { theme } = usePreferences();
  const containerRef = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<EChartsType | null>(null);
  const redrawsRef = useRef(0);
  const clickRef = useRef(onChartClick);
  clickRef.current = onChartClick;

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const echarts = ensureECharts();
    const chart = echarts.init(el, theme === "dark" ? "iris-dark" : "iris-light");
    chartRef.current = chart;
    redrawsRef.current = 0;
    el.dataset.redraws = "0";
    chart.setOption(option, { notMerge: true });

    chart.on("click", (params) => {
      clickRef.current?.({
        name: typeof params.name === "string" ? params.name : undefined,
        seriesName: typeof params.seriesName === "string" ? params.seriesName : undefined,
        data: params.data,
      });
    });

    const ro = new ResizeObserver(() => {
      chart.resize();
    });
    ro.observe(el);

    return () => {
      ro.disconnect();
      chart.dispose();
      chartRef.current = null;
    };
    // Re-init chart when theme toggles so ECharts axes & tooltips match light/dark
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [theme]);

  useEffect(() => {
    const chart = chartRef.current;
    const el = containerRef.current;
    if (!chart || !el) return;
    chart.setOption(option, { notMerge: true });
    redrawsRef.current += 1;
    el.dataset.redraws = String(redrawsRef.current);
  }, [option]);

  return (
    <div
      ref={containerRef}
      data-testid={testId}
      style={{ width: "100%", height: `${height}px` }}
    />
  );
}

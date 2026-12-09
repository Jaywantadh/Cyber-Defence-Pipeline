"use client";

import type { EChartsCoreOption } from "echarts/core";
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
  const containerRef = useRef<HTMLDivElement | null>(null);
  const clickRef = useRef(onChartClick);
  clickRef.current = onChartClick;

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const echarts = ensureECharts();
    const chart = echarts.init(el, "iris");
    chart.setOption(option, { notMerge: true });

    if (clickRef.current) {
      chart.on("click", (params) => {
        clickRef.current?.({
          name: typeof params.name === "string" ? params.name : undefined,
          seriesName: typeof params.seriesName === "string" ? params.seriesName : undefined,
          data: params.data,
        });
      });
    }

    const ro = new ResizeObserver(() => {
      chart.resize();
    });
    ro.observe(el);

    return () => {
      ro.disconnect();
      chart.dispose();
    };
  }, [option]);

  return (
    <div
      ref={containerRef}
      data-testid={testId}
      style={{ width: "100%", height: `${height}px` }}
    />
  );
}

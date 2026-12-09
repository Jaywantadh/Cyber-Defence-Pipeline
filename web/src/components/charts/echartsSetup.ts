import {
  BarChart,
  GaugeChart,
  HeatmapChart,
  LineChart,
  SankeyChart,
} from "echarts/charts";
import {
  BrushComponent,
  DataZoomComponent,
  GridComponent,
  LegendComponent,
  MarkLineComponent,
  MarkPointComponent,
  TitleComponent,
  TooltipComponent,
  VisualMapComponent,
} from "echarts/components";
import * as echarts from "echarts/core";
import { CanvasRenderer } from "echarts/renderers";

let registered = false;

export function ensureECharts() {
  if (registered) return echarts;
  echarts.use([
    BarChart,
    LineChart,
    SankeyChart,
    HeatmapChart,
    GaugeChart,
    TooltipComponent,
    LegendComponent,
    GridComponent,
    VisualMapComponent,
    DataZoomComponent,
    BrushComponent,
    MarkLineComponent,
    MarkPointComponent,
    TitleComponent,
    CanvasRenderer,
  ]);

  echarts.registerTheme("iris", {
    backgroundColor: "transparent",
    textStyle: {
      color: "#94a3b8",
      fontFamily: "var(--font-geist-sans), system-ui, sans-serif",
      fontSize: 12,
    },
    title: {
      textStyle: { color: "#f1f5f9", fontSize: 14, fontWeight: 600 },
      subtextStyle: { color: "#94a3b8", fontSize: 12 },
    },
    legend: {
      textStyle: { color: "#cbd5e1", fontSize: 12 },
    },
    tooltip: {
      backgroundColor: "#111a2e",
      borderColor: "rgba(148,163,184,0.28)",
      borderWidth: 1,
      textStyle: { color: "#f1f5f9", fontSize: 12 },
    },
    categoryAxis: {
      axisLine: { lineStyle: { color: "rgba(148,163,184,0.2)" } },
      axisTick: { show: false },
      axisLabel: { color: "#94a3b8", fontSize: 11 },
      splitLine: { show: false },
    },
    valueAxis: {
      axisLine: { show: false },
      axisTick: { show: false },
      axisLabel: { color: "#94a3b8", fontSize: 11 },
      splitLine: { lineStyle: { color: "rgba(148,163,184,0.1)", type: "dashed" } },
    },
  });

  registered = true;
  return echarts;
}
